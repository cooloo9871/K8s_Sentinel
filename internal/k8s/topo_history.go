package k8s

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// The Network Topology shows what is happening now, and a connection that has
// stopped leaves it within a quarter of an hour. A denial nobody was watching
// for is gone by the time anyone looks. So every connection is also kept by the
// hour, on disk, for as many days as the retention says, and the graph can be
// drawn for a stretch of the past.
//
// What is kept is the live buffer's own entry, one per pair, port and verdict
// for each hour, with how many flows it stood for and when the last one was.
// Names are the ones the flow had when it arrived, so a pod that has since been
// deleted is still there under its name.

const (
	topoHistoryBucket = time.Hour
	// The files are written this often, so a restart loses about this much.
	topoHistoryFlush = time.Minute
	// A bucket stops taking new pairs past this: a scan across the cluster in
	// one hour is not to fill the disk. What it already holds goes on counting.
	topoHistoryMaxEntries = 50000

	topoHistoryFileLayout = "20060102T15"
	topoHistoryFileSuffix = ".json.gz"

	// TopoHistoryDefaultDays and the limits a setting is held to.
	TopoHistoryDefaultDays = 7
	TopoHistoryMinDays     = 1
	TopoHistoryMaxDays     = 7
)

type topoHistory struct {
	dir string

	mu   sync.Mutex
	hour time.Time
	cur  map[string]*CiliumTopoEntry
	// Hours that have ended and are not on disk in their final form yet.
	closed map[time.Time]map[string]*CiliumTopoEntry
	dirty  bool
	days   int
	full   bool
}

// TopoHistoryConfig is the setting kept beside the history.
type TopoHistoryConfig struct {
	Days int `json:"days"`
}

func newTopoHistory(dir string) *topoHistory {
	h := &topoHistory{dir: dir, cur: map[string]*CiliumTopoEntry{}, closed: map[time.Time]map[string]*CiliumTopoEntry{}, days: TopoHistoryDefaultDays}
	if data, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
		var cfg TopoHistoryConfig
		if json.Unmarshal(data, &cfg) == nil && cfg.Days >= TopoHistoryMinDays && cfg.Days <= TopoHistoryMaxDays {
			h.days = cfg.Days
		}
	}
	return h
}

// add counts one flow, already made into the entry the live buffer keeps.
func (h *topoHistory) add(e CiliumTopoEntry, now time.Time) {
	hour := now.UTC().Truncate(topoHistoryBucket)
	h.mu.Lock()
	defer h.mu.Unlock()
	if !hour.Equal(h.hour) {
		if len(h.cur) > 0 {
			h.closed[h.hour] = h.cur
		}
		// A restart inside the hour goes on with what was written of it.
		h.hour, h.cur, h.full = hour, h.load(hour), false
	}
	got := h.cur[e.Key]
	if got == nil {
		if len(h.cur) >= topoHistoryMaxEntries {
			if !h.full {
				h.full = true
				log.Printf("topology-history: %s holds %d connections and takes no new ones", hour.Format(topoHistoryFileLayout), len(h.cur))
			}
			return
		}
		kept := e
		kept.Count = 0
		got = &kept
		h.cur[e.Key] = got
	}
	// Whatever the later flow knows better: a policy name, an L7 detail.
	count := got.Count + 1
	policy, direction := got.PolicyName, got.Direction
	*got = e
	got.Count, got.LastSeen = count, now
	if got.PolicyName == "" {
		got.PolicyName = policy
	}
	if got.Direction == "" {
		got.Direction = direction
	}
	h.dirty = true
}

func (h *topoHistory) path(hour time.Time) string {
	return filepath.Join(h.dir, hour.UTC().Format(topoHistoryFileLayout)+topoHistoryFileSuffix)
}

// load reads one hour from disk, or nothing if it was never written.
func (h *topoHistory) load(hour time.Time) map[string]*CiliumTopoEntry {
	out := map[string]*CiliumTopoEntry{}
	f, err := os.Open(h.path(hour))
	if err != nil {
		return out
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return out
	}
	var entries []CiliumTopoEntry
	if err := json.NewDecoder(zr).Decode(&entries); err != nil {
		log.Printf("topology-history: %s is unreadable and is left out: %v", filepath.Base(h.path(hour)), err)
		return out
	}
	for i := range entries {
		out[entries[i].Key] = &entries[i]
	}
	return out
}

func (h *topoHistory) write(hour time.Time, entries []CiliumTopoEntry) error {
	if err := os.MkdirAll(h.dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(h.dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	zw := gzip.NewWriter(tmp)
	if err := json.NewEncoder(zw).Encode(entries); err != nil {
		tmp.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), h.path(hour))
}

func entryList(m map[string]*CiliumTopoEntry) []CiliumTopoEntry {
	out := make([]CiliumTopoEntry, 0, len(m))
	for _, e := range m {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// flush writes what has changed, and drops the hours past the retention.
// settle is given each entry before it is written, to add what is only known
// while the pods still exist: the policy behind a denial, and whether the
// connection was the kubelet's probe.
func (h *topoHistory) flush(now time.Time, settle func(*CiliumTopoEntry)) {
	h.mu.Lock()
	batches := map[time.Time][]CiliumTopoEntry{}
	for hour, m := range h.closed {
		batches[hour] = entryList(m)
	}
	if h.dirty {
		batches[h.hour] = entryList(h.cur)
		h.dirty = false
	}
	days := h.days
	h.mu.Unlock()

	for hour, entries := range batches {
		if settle != nil {
			for i := range entries {
				settle(&entries[i])
			}
		}
		if err := h.write(hour, entries); err != nil {
			log.Printf("topology-history: %v", err)
			continue
		}
		h.mu.Lock()
		// What settle added is kept for the next write of the same hour.
		target := h.closed[hour]
		if hour.Equal(h.hour) {
			target = h.cur
		}
		for i := range entries {
			if got := target[entries[i].Key]; got != nil {
				got.PolicyName, got.HealthProbe = entries[i].PolicyName, entries[i].HealthProbe
			}
		}
		delete(h.closed, hour)
		h.mu.Unlock()
	}

	cutoff := now.UTC().Add(-time.Duration(days) * 24 * time.Hour).Truncate(topoHistoryBucket)
	files, _ := os.ReadDir(h.dir)
	for _, f := range files {
		name := f.Name()
		if !strings.HasSuffix(name, topoHistoryFileSuffix) {
			continue
		}
		hour, err := time.Parse(topoHistoryFileLayout, strings.TrimSuffix(name, topoHistoryFileSuffix))
		if err == nil && hour.Before(cutoff) {
			_ = os.Remove(filepath.Join(h.dir, name))
		}
	}
}

// read returns every connection seen between from and now, one entry per pair,
// port and verdict, with the counts of each hour added up. The first hour is
// read whole, so what it holds that was last seen before from is left out:
// "the last hour" otherwise reached back nearly two.
func (h *topoHistory) read(from, now time.Time) []CiliumTopoEntry {
	merged := map[string]*CiliumTopoEntry{}
	take := func(m map[string]*CiliumTopoEntry) {
		for key, e := range m {
			got := merged[key]
			if got == nil {
				kept := *e
				merged[key] = &kept
				continue
			}
			count := got.Count + e.Count
			policy := got.PolicyName
			probe := got.HealthProbe || e.HealthProbe
			if e.LastSeen.After(got.LastSeen) {
				*got = *e
			}
			got.Count, got.HealthProbe = count, probe
			if got.PolicyName == "" {
				got.PolicyName = policy
			}
		}
	}
	for hour := from.UTC().Truncate(topoHistoryBucket); !hour.After(now.UTC()); hour = hour.Add(topoHistoryBucket) {
		h.mu.Lock()
		var held map[string]*CiliumTopoEntry
		if hour.Equal(h.hour) {
			held = h.cur
		} else if m, ok := h.closed[hour]; ok {
			held = m
		}
		if held != nil {
			take(held)
			h.mu.Unlock()
			continue
		}
		h.mu.Unlock()
		take(h.load(hour))
	}
	for key, e := range merged {
		if e.LastSeen.Before(from) {
			delete(merged, key)
		}
	}
	return entryList(merged)
}

// TopoHour is what there is of one hour of the history.
type TopoHour struct {
	Hour time.Time
	// Something was written for the hour. Without it nothing is known of the
	// hour, which is not the same as nothing having happened in it.
	Recorded bool
	// The hour reached topoHistoryMaxEntries and took no new connections after
	// that: what it holds is not all there was.
	Full bool
	// It has connections and none says what owned its pods: it was written
	// before owners were kept, and what its replaced pods did cannot be given
	// to a workload.
	Unowned bool
}

// each hands fn the entries kept in the hours from from to to that name
// namespace at either end, hour by hour and oldest first, and reports what
// there is of each hour. An entry is handed over as it is read and is not kept,
// and one of another namespace is passed over without being decoded, so a week
// of full hours is neither held in memory nor decoded whole. It stops at the
// hour ctx ends in, and the hours it reports are the ones it finished. fn is
// not to call back into the history.
func (h *topoHistory) each(ctx context.Context, from, to time.Time, namespace string, fn func(hour time.Time, e *CiliumTopoEntry)) []TopoHour {
	var hours []TopoHour
	for hour := from.UTC().Truncate(topoHistoryBucket); !hour.After(to.UTC()); hour = hour.Add(topoHistoryBucket) {
		if ctx.Err() != nil {
			return hours
		}
		h.mu.Lock()
		held, ok := h.closed[hour]
		if hour.Equal(h.hour) {
			held, ok = h.cur, true
		}
		if ok {
			owned := false
			for _, e := range held {
				owned = owned || e.SrcOwner != "" || e.DstOwner != ""
				if e.SrcNs == namespace || e.DstNs == namespace {
					fn(hour, e)
				}
			}
			hours = append(hours, TopoHour{Hour: hour, Recorded: true, Full: len(held) >= topoHistoryMaxEntries, Unowned: len(held) > 0 && !owned})
			h.mu.Unlock()
			continue
		}
		h.mu.Unlock()
		n, owned, ok := h.scan(ctx, hour, namespace, fn)
		if ctx.Err() != nil {
			return hours
		}
		hours = append(hours, TopoHour{Hour: hour, Recorded: ok, Full: n >= topoHistoryMaxEntries, Unowned: ok && n > 0 && !owned})
	}
	return hours
}

// first is the earliest hour there is a file for, or zero.
func (h *topoHistory) first() time.Time {
	names, _ := os.ReadDir(h.dir)
	var first time.Time
	for _, n := range names {
		if !strings.HasSuffix(n.Name(), topoHistoryFileSuffix) {
			continue
		}
		t, err := time.Parse(topoHistoryFileLayout, strings.TrimSuffix(n.Name(), topoHistoryFileSuffix))
		if err == nil && (first.IsZero() || t.Before(first)) {
			first = t
		}
	}
	return first
}

// scan reads one hour's file an entry at a time. It reports how many entries
// there were, whether any said what owned a pod, and false for an hour with no
// file or one that cannot be read to its end.
//
// The file is one array of objects. It is cut into its objects by their braces
// alone, which costs a fraction of decoding them, and only an object that has
// the namespace in it is decoded.
func (h *topoHistory) scan(ctx context.Context, hour time.Time, namespace string, fn func(hour time.Time, e *CiliumTopoEntry)) (n int, owned, ok bool) {
	f, err := os.Open(h.path(hour))
	if err != nil {
		return 0, false, false
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return 0, false, false
	}
	needle, owner := []byte(`"`+namespace+`"`), []byte(`Owner":"`)
	var (
		chunk         = make([]byte, 64<<10)
		object        []byte
		depth         int
		quoted, slash bool
	)
	for {
		got, err := zr.Read(chunk)
		for _, c := range chunk[:got] {
			if depth > 0 {
				object = append(object, c)
			}
			switch {
			case slash:
				slash = false
			case quoted:
				slash, quoted = c == '\\', c != '"'
			case c == '"':
				quoted = true
			case c == '{':
				if depth == 0 {
					object = append(object[:0], c)
				}
				depth++
			case c == '}':
				if depth--; depth != 0 {
					continue
				}
				n++
				owned = owned || bytes.Contains(object, owner)
				if !bytes.Contains(object, needle) {
					continue
				}
				var e CiliumTopoEntry
				if json.Unmarshal(object, &e) != nil {
					return n, owned, false
				}
				if e.SrcNs == namespace || e.DstNs == namespace {
					fn(hour, &e)
				}
			}
		}
		if err == io.EOF {
			return n, owned, depth == 0
		}
		if err != nil || ctx.Err() != nil {
			return n, owned, false
		}
	}
}

// EachTopologyHour hands fn the connections kept from from to to with
// namespace at either end, hour by hour; see topoHistory.each. Nothing where
// the history is not kept.
func (s *Store) EachTopologyHour(ctx context.Context, from, to time.Time, namespace string, fn func(hour time.Time, e *CiliumTopoEntry)) []TopoHour {
	h, _ := s.topoHistory.Load().(*topoHistory)
	if h == nil {
		return nil
	}
	return h.each(ctx, from, to, namespace, fn)
}

// TopologyHistoryStart is the earliest hour the history has a file for.
func (s *Store) TopologyHistoryStart() time.Time {
	h, _ := s.topoHistory.Load().(*topoHistory)
	if h == nil {
		return time.Time{}
	}
	return h.first()
}

// StartTopologyHistory keeps every connection by the hour under dir.
func (s *Store) StartTopologyHistory(ctx context.Context, dir string) {
	h := newTopoHistory(dir)
	s.topoHistory.Store(h)
	settle := func(e *CiliumTopoEntry) {
		if e.Verdict == "dropped" && e.PolicyName == "" {
			e.PolicyName = s.AttributeFlowDenial(ctx, e.SrcNs, e.SrcPod, e.DstNs, e.DstPod, e.Direction)
		}
		if !e.HealthProbe && e.SrcPod == "" && e.DstPod != "" {
			node := s.CachedNodeIPMap(ctx).IPToName[e.SrcIP]
			e.HealthProbe = s.IsHealthProbe(ctx, node, e.DstNs, e.DstPod, e.Port)
		}
	}
	go func() {
		t := time.NewTicker(topoHistoryFlush)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				// What the last minute held, written before the process ends.
				h.flush(time.Now(), nil)
				return
			case <-t.C:
				h.flush(time.Now(), settle)
			}
		}
	}()
}

// TopologyHistory returns the connections seen since from. Nothing where the
// history is not kept.
func (s *Store) TopologyHistory(from time.Time) []CiliumTopoEntry {
	h, _ := s.topoHistory.Load().(*topoHistory)
	if h == nil {
		return nil
	}
	return h.read(from, time.Now())
}

// TopologyHistoryConfig is how many days of connections are kept.
func (s *Store) TopologyHistoryConfig() TopoHistoryConfig {
	h, _ := s.topoHistory.Load().(*topoHistory)
	if h == nil {
		return TopoHistoryConfig{Days: TopoHistoryDefaultDays}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return TopoHistoryConfig{Days: h.days}
}

// SetTopologyHistoryConfig changes how many days are kept. Hours past the new
// limit go at the next write.
func (s *Store) SetTopologyHistoryConfig(cfg TopoHistoryConfig) error {
	h, _ := s.topoHistory.Load().(*topoHistory)
	if h == nil {
		return nil
	}
	data, _ := json.Marshal(cfg)
	if err := os.MkdirAll(h.dir, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(h.dir, "config.json"), data, 0o600); err != nil {
		return err
	}
	h.mu.Lock()
	h.days = cfg.Days
	h.mu.Unlock()
	return nil
}
