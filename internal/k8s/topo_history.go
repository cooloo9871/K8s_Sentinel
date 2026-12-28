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
	"strconv"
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

// cutObjects hands fn each object of a JSON array as its bytes, cut out by its
// braces alone, which costs a fraction of decoding it. It reports false for an
// array that does not end, a read that fails, a fn that gives up, or ctx
// ending.
func cutObjects(ctx context.Context, r io.Reader, fn func(object []byte) bool) bool {
	var (
		chunk         = make([]byte, 64<<10)
		object        []byte
		depth         int
		quoted, slash bool
	)
	for {
		got, err := r.Read(chunk)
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
				if depth--; depth == 0 && !fn(object) {
					return false
				}
			}
		}
		if err == io.EOF {
			return depth == 0
		}
		if err != nil || ctx.Err() != nil {
			return false
		}
	}
}

func (h *topoHistory) open(name string) (io.Reader, func(), bool) {
	f, err := os.Open(filepath.Join(h.dir, name))
	if err != nil {
		return nil, nil, false
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, nil, false
	}
	return zr, func() { f.Close() }, true
}

// scan reads one hour's file an entry at a time. It reports how many entries
// there were, whether any said what owned a pod, and false for an hour with no
// file or one that cannot be read to its end. Only an entry that has the
// namespace in it is decoded; with no namespace, every one is.
func (h *topoHistory) scan(ctx context.Context, hour time.Time, namespace string, fn func(hour time.Time, e *CiliumTopoEntry)) (n int, owned, ok bool) {
	r, done, ok := h.open(filepath.Base(h.path(hour)))
	if !ok {
		return 0, false, false
	}
	defer done()
	needle, owner := []byte(`"`+namespace+`"`), []byte(`Owner":"`)
	ok = cutObjects(ctx, r, func(object []byte) bool {
		n++
		owned = owned || bytes.Contains(object, owner)
		if namespace != "" && !bytes.Contains(object, needle) {
			return true
		}
		var e CiliumTopoEntry
		if json.Unmarshal(object, &e) != nil {
			return false
		}
		if namespace == "" || e.SrcNs == namespace || e.DstNs == namespace {
			fn(hour, &e)
		}
		return true
	})
	return n, owned, ok
}

// Which connections there have been, and since when.
//
// Whether a connection is new is asked of the whole history, and reading a
// week of it to answer for a day is most of what a proposal would cost. So
// each hour, once it is over, is taken into one small file: a connection
// between two workloads on a port, the first hour it was in and the last. A
// pod is its workload there, so a rollout adds nothing to it.
const (
	topoSeenFile = "first-seen.json.gz"
	// It stops taking new connections past this, and says so for as long as
	// the hours it left some out of are kept.
	topoSeenMax = 50000
	// How long one pass spends taking hours in. A history that was there
	// before the file takes several passes.
	topoSeenBudget = 20 * time.Second
)

// topoSeenHead is the first object of the file: the hour files taken in, each
// with its size and when it was written, and the last hour a connection was
// left out of for want of room.
type topoSeenHead struct {
	Hours map[string]string
	Over  time.Time
}

type topoSeen struct {
	First, Last time.Time
	Entry       CiliumTopoEntry
}

// seenShape is an entry as the file keeps it, and the key it is kept under:
// its pods by what owns them, without the addresses and counts of one hour.
func seenShape(e *CiliumTopoEntry) (string, CiliumTopoEntry) {
	slim := CiliumTopoEntry{
		SrcNs: e.SrcNs, SrcPod: e.SrcPod, SrcOwner: e.SrcOwner, SrcEntity: e.SrcEntity, SrcIsWorld: e.SrcIsWorld,
		DstNs: e.DstNs, DstPod: e.DstPod, DstOwner: e.DstOwner, DstEntity: e.DstEntity,
		Port: e.Port, Protocol: e.Protocol,
	}
	end := func(ns, pod, owner, ip, entity string, keep *string) string {
		switch {
		case owner != "":
			return ns + "/" + owner
		case pod != "":
			return ns + "/" + pod
		}
		*keep = ip
		return "ext:" + ip + "/" + entity
	}
	key := end(e.SrcNs, e.SrcPod, e.SrcOwner, e.SrcIP, e.SrcEntity, &slim.SrcIP) + "|" +
		end(e.DstNs, e.DstPod, e.DstOwner, e.DstIP, e.DstEntity, &slim.DstIP) + "|" + e.Port + "|" + e.Protocol
	return key, slim
}

// seen reads the file: fn gets the head, then each connection that has the
// namespace in it, or every one with no namespace.
func (h *topoHistory) seen(ctx context.Context, namespace string, fn func(*topoSeen)) (topoSeenHead, bool) {
	head := topoSeenHead{Hours: map[string]string{}}
	r, done, ok := h.open(topoSeenFile)
	if !ok {
		return head, false
	}
	defer done()
	needle, first := []byte(`"`+namespace+`"`), true
	ok = cutObjects(ctx, r, func(object []byte) bool {
		if first {
			first = false
			return json.Unmarshal(object, &head) == nil && head.Hours != nil
		}
		if fn == nil {
			return false
		}
		if namespace != "" && !bytes.Contains(object, needle) {
			return true
		}
		var s topoSeen
		if json.Unmarshal(object, &s) != nil {
			return false
		}
		fn(&s)
		return true
	})
	if !ok && fn != nil {
		return topoSeenHead{Hours: map[string]string{}}, false
	}
	return head, head.Hours != nil
}

// index takes into the file the hours that are over and not in it yet, or
// were written again since, and drops what the retention has passed.
func (h *topoHistory) index(ctx context.Context, now time.Time) {
	h.mu.Lock()
	days := h.days
	h.mu.Unlock()
	current := now.UTC().Truncate(topoHistoryBucket)
	cutoff := now.UTC().Add(-time.Duration(days) * 24 * time.Hour).Truncate(topoHistoryBucket)

	on := map[string]string{}
	files, _ := os.ReadDir(h.dir)
	for _, f := range files {
		name := f.Name()
		if !strings.HasSuffix(name, topoHistoryFileSuffix) || name == topoSeenFile {
			continue
		}
		hour, err := time.Parse(topoHistoryFileLayout, strings.TrimSuffix(name, topoHistoryFileSuffix))
		info, ierr := f.Info()
		if err != nil || ierr != nil || !hour.Before(current) || hour.Before(cutoff) {
			continue
		}
		on[name] = strconv.FormatInt(info.Size(), 10) + "-" + strconv.FormatInt(info.ModTime().UnixNano(), 10)
	}
	head, _ := h.seen(ctx, "", nil)
	var todo []string
	for name, sig := range on {
		if head.Hours[name] != sig {
			todo = append(todo, name)
		}
	}
	gone := false
	for name := range head.Hours {
		if _, still := on[name]; !still {
			gone = true
		}
	}
	if len(todo) == 0 && !gone {
		return
	}

	all := map[string]*topoSeen{}
	head, _ = h.seen(ctx, "", func(s *topoSeen) {
		key, _ := seenShape(&s.Entry)
		all[key] = s
	})
	if head.Over.Before(cutoff) {
		head.Over = time.Time{}
	}
	// The newest first: they are the ones a proposal asks about.
	sort.Sort(sort.Reverse(sort.StringSlice(todo)))
	deadline := time.Now().Add(topoSeenBudget)
	for _, name := range todo {
		if ctx.Err() != nil || time.Now().After(deadline) {
			break
		}
		hour, _ := time.Parse(topoHistoryFileLayout, strings.TrimSuffix(name, topoHistoryFileSuffix))
		_, _, ok := h.scan(ctx, hour, "", func(_ time.Time, e *CiliumTopoEntry) {
			key, slim := seenShape(e)
			got := all[key]
			switch {
			case got == nil && len(all) >= topoSeenMax:
				if hour.After(head.Over) {
					head.Over = hour
				}
			case got == nil:
				all[key] = &topoSeen{First: hour, Last: hour, Entry: slim}
			default:
				if hour.Before(got.First) {
					got.First = hour
				}
				if hour.After(got.Last) {
					got.Last = hour
				}
			}
		})
		if ok || ctx.Err() == nil {
			// One that cannot be read is not tried every minute.
			head.Hours[name] = on[name]
		}
	}
	for name := range head.Hours {
		if _, still := on[name]; !still {
			delete(head.Hours, name)
		}
	}
	keys := make([]string, 0, len(all))
	for key, s := range all {
		if !s.Last.Before(cutoff) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)

	tmp, err := os.CreateTemp(h.dir, ".tmp-*")
	if err != nil {
		log.Printf("topology-history: %v", err)
		return
	}
	defer os.Remove(tmp.Name())
	zw := gzip.NewWriter(tmp)
	enc := json.NewEncoder(zw)
	_, _ = zw.Write([]byte("["))
	err = enc.Encode(head)
	for _, key := range keys {
		if err != nil {
			break
		}
		_, _ = zw.Write([]byte(","))
		err = enc.Encode(all[key])
	}
	_, _ = zw.Write([]byte("]"))
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(h.dir, topoSeenFile))
	}
	if err != nil {
		log.Printf("topology-history: %v", err)
	}
}

// seenBefore hands fn every connection with the namespace at either end that
// was first seen before an hour, from the file. It reports the hours the file
// has taken in, and whether it left connections out, so that one it does not
// have cannot be called new.
func (h *topoHistory) seenBefore(ctx context.Context, namespace string, before time.Time, fn func(e *CiliumTopoEntry)) (covered map[time.Time]bool, over bool) {
	head, _ := h.seen(ctx, namespace, func(s *topoSeen) {
		if s.First.Before(before) && (s.Entry.SrcNs == namespace || s.Entry.DstNs == namespace) {
			fn(&s.Entry)
		}
	})
	covered = map[time.Time]bool{}
	for name := range head.Hours {
		if hour, err := time.Parse(topoHistoryFileLayout, strings.TrimSuffix(name, topoHistoryFileSuffix)); err == nil {
			covered[hour] = true
		}
	}
	return covered, !head.Over.IsZero()
}

// TopologySeenBefore is topoHistory.seenBefore. Nothing where the history is
// not kept.
func (s *Store) TopologySeenBefore(ctx context.Context, namespace string, before time.Time, fn func(e *CiliumTopoEntry)) (map[time.Time]bool, bool) {
	h, _ := s.topoHistory.Load().(*topoHistory)
	if h == nil {
		return nil, false
	}
	return h.seenBefore(ctx, namespace, before, fn)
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
				h.index(ctx, time.Now())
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
