package k8s

import (
	"encoding/json"
	"os"
	"sort"
	"sync"
	"time"
)

// IngestionHealth tracks whether Sentinel is actually receiving events from
// each ingestion source, as opposed to whether the source's pod is merely
// running. A Tetragon agent's pod can be Ready while Sentinel cannot reach its
// gRPC stream at all — the worst failure mode for a security product is looking
// like it is monitoring while it is blind — so this records, per source, the
// live connection state and the last time an event actually arrived.
//
// Sources are keyed by node for Tetragon (one agent per node) and a single
// entry for Hubble (one aggregated relay stream). All methods are safe for
// concurrent use and safe to call on a nil receiver, so wiring them into the
// stream paths never needs a guard.
type IngestionHealth struct {
	mu       sync.Mutex
	tetragon map[string]*sourceHealth
	hubble   *sourceHealth
	// What the flow entry is called: "hubble", or "agent" where the flows
	// come from Sentinel's flow agents instead.
	flowName string
	// The audit forwarders, by node: on a cluster that has them, each one's
	// word is the only sign its node's audit log is being read.
	audit        map[string]*auditSource
	auditPath    string
	auditSavedAt time.Time
	// The API server's audit webhook: when a batch last got in, how far apart
	// its batches have been, and the posts refused for their token.
	webhook        webhookSource
	webhookPath    string
	webhookSavedAt time.Time
	// Which API server each batch is from, where the batches say.
	apiServers apiServerSources
	// When this Sentinel began to listen: its own time down is not the audit
	// log's silence.
	started time.Time
	now     func() time.Time
}

type webhookSource struct {
	receivedAt time.Time
	// Whether receivedAt is of this start: the gap to a batch from before it
	// has Sentinel's time down in it and is not learnt.
	heard bool
	// The two longest gaps between batches of each of the last days.
	gaps []webhookGaps
	// The refusals now going on: when they began and the last of them.
	refusedSince time.Time
	refusedAt    time.Time
	noToken      bool // the last refusal was for want of a token here
}

// webhookGaps is the two longest gaps between batches that ended on a day.
type webhookGaps struct {
	Day     time.Time     `json:"day"`
	Longest time.Duration `json:"longest"`
	Second  time.Duration `json:"second,omitempty"`
}

const (
	// An API server posts when it has audit events, so how long it may be
	// quiet is taken from how it has been posting: three times its usual
	// gap, between these two bounds. Quiet beyond that, an audit log that was
	// arriving has stopped.
	webhookQuietFactor = 3
	webhookQuietMin    = 5 * time.Minute
	// Its usual gap is the second longest of these days: a gap counts once it
	// has come twice. The nights of a cluster that is only worked on by day
	// do, and are remembered over a week with a long weekend in it; the one
	// time its audit log was cut off does not, however long that was.
	webhookGapDays = 8
	// After a day without a batch it is a cluster that sends no audit log.
	webhookQuietAfter = 24 * time.Hour
	// An API server that is refused comes back within the minute. Refusals
	// older than this are over.
	webhookRefusalsEnd = 5 * time.Minute
	// A post anything in the cluster made is refused as the API server's is.
	// So refusals count against the audit log only once no batch got in for
	// longer than batches are apart here anyway: at least this long, and at
	// most the two minutes below, since an API server gives a refused batch up
	// after 80 seconds and one that posts seldom is then not heard refused
	// again until its next.
	webhookRefusedAfter    = 30 * time.Second
	webhookRefusedAfterMax = 2 * time.Minute
)

// webhookSaved is what is kept of the audit webhook over a restart.
type webhookSaved struct {
	ReceivedAt time.Time     `json:"receivedAt"`
	Gaps       []webhookGaps `json:"gaps,omitempty"`
	// When each API server's own lease renewal was last in a batch.
	Servers map[string]time.Time `json:"servers,omitempty"`
}

// LoadAuditWebhook reads when the API server last got a batch in and how far
// apart its batches were, and keeps writing them there: after a restart a
// quiet API server is still one that was heard from, and is allowed the
// quiet it had before.
func (h *IngestionHealth) LoadAuditWebhook(path string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.webhookPath = path
	h.started = h.now()
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var saved webhookSaved
	if json.Unmarshal(data, &saved) == nil {
		w := &h.webhook
		w.receivedAt, w.gaps = saved.ReceivedAt, saved.Gaps
		// What was heard is of API servers that were listed then, and is
		// held until they have been off the list for a day.
		if n := len(saved.Servers); n > 0 && n <= maxSavedServers {
			h.apiServers.heard, h.apiServers.known = saved.Servers, map[string]time.Time{}
			for id := range saved.Servers {
				h.apiServers.known[id] = h.started
			}
		}
	}
}

// AuditWebhookReceived records a batch from the API server, whatever was in
// it.
func (h *IngestionHealth) AuditWebhookReceived() {
	if h == nil {
		return
	}
	h.mu.Lock()
	now := h.now()
	w := &h.webhook
	// The gap this batch ends, before anything of the days is dropped. Not
	// one in which it was being refused: that is not how it posts.
	refused := w.refusedSince.After(w.receivedAt) && now.Sub(w.refusedAt) < webhookRefusalsEnd
	if w.heard && !refused {
		w.learn(now, min(now.Sub(w.receivedAt), webhookQuietAfter))
	}
	w.receivedAt, w.heard = now, true
	path, save := h.webhookPath, h.webhookPath != "" && now.Sub(h.webhookSavedAt) >= time.Minute
	if save {
		h.webhookSavedAt = now
	}
	saved := webhookSaved{ReceivedAt: now.UTC()}
	if save {
		saved.Gaps = append(saved.Gaps, w.gaps...)
		for id, at := range h.apiServers.heard {
			if now.Sub(at) < webhookQuietAfter {
				if saved.Servers == nil {
					saved.Servers = map[string]time.Time{}
				}
				saved.Servers[id] = at.UTC()
			}
		}
	}
	h.mu.Unlock()
	// Written outside the lock, which every reader of the page waits for.
	if save {
		if data, err := json.Marshal(saved); err == nil {
			tmp := path + ".tmp"
			if os.WriteFile(tmp, data, 0600) == nil {
				os.Rename(tmp, path)
			}
		}
	}
}

// AuditWebhookRefused records a post that was refused: for a wrong or missing
// token, or because Sentinel has none to compare it with.
func (h *IngestionHealth) AuditWebhookRefused(noToken bool) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	w := &h.webhook
	// They begin anew after a pause, and after a batch that got in.
	if w.refusedSince.IsZero() || now.Sub(w.refusedAt) >= webhookRefusalsEnd || w.receivedAt.After(w.refusedSince) {
		w.refusedSince = now
	}
	w.refusedAt, w.noToken = now, noToken
}

// learn takes a gap that ended now into the day's two longest, and drops
// the days that are too old.
func (w *webhookSource) learn(now time.Time, gap time.Duration) {
	day := now.UTC().Truncate(24 * time.Hour)
	for len(w.gaps) > 0 && day.Sub(w.gaps[0].Day) >= webhookGapDays*24*time.Hour {
		w.gaps = w.gaps[1:]
	}
	if n := len(w.gaps); n == 0 || !w.gaps[n-1].Day.Equal(day) {
		w.gaps = append(w.gaps, webhookGaps{Day: day})
	}
	g := &w.gaps[len(w.gaps)-1]
	switch {
	case gap > g.Longest:
		g.Longest, g.Second = gap, g.Longest
	case gap > g.Second:
		g.Second = gap
	}
}

// usual is the second longest gap between batches of the last days.
func (w webhookSource) usual(now time.Time) time.Duration {
	var longest, second time.Duration
	for _, g := range w.gaps {
		if now.Sub(g.Day) >= (webhookGapDays+1)*24*time.Hour {
			continue
		}
		for _, gap := range []time.Duration{g.Longest, g.Second} {
			switch {
			case gap > longest:
				longest, second = gap, longest
			case gap > second:
				second = gap
			}
		}
	}
	return second
}

// quiet is how long this API server may be quiet between two batches.
func (w webhookSource) quiet(now time.Time) time.Duration {
	return min(max(webhookQuietFactor*w.usual(now), webhookQuietMin), webhookQuietAfter)
}

// webhookStatus is the API server's audit webhook as Event Sources shows it.
func (h *IngestionHealth) webhookStatus(now time.Time) SourceStatus {
	w := h.webhook
	st := SourceStatus{
		Kind:        "audit-webhook",
		Name:        "kube-apiserver",
		State:       "none",
		LastEventAt: rfc3339(w.receivedAt),
	}
	if now.Sub(w.refusedAt) < webhookQuietAfter {
		st.LastRefusedAt = rfc3339(w.refusedAt)
	}
	// Since the last batch, or since this Sentinel could have been sent one.
	silent := now.Sub(w.receivedAt)
	if h.started.After(w.receivedAt) {
		silent = now.Sub(h.started)
	}
	refusedFor := min(max(w.usual(now), webhookRefusedAfter), webhookRefusedAfterMax)
	switch {
	case !w.refusedAt.IsZero() && now.Sub(w.refusedAt) < webhookRefusalsEnd &&
		!w.receivedAt.After(w.refusedSince) && now.Sub(w.refusedSince) >= refusedFor:
		st.State = "refused"
		st.LastError = "Every post is refused: the token is wrong or missing"
		if w.noToken {
			st.LastError = "Every post is refused: Sentinel has no audit webhook token"
		}
		st.LastErrorAt = rfc3339(w.refusedAt)
	case w.receivedAt.IsZero() || silent >= webhookQuietAfter:
	case silent >= w.quiet(now):
		st.State = "stopped"
		st.LastError = "The API server has stopped sending its audit log"
		st.LastErrorAt = rfc3339(now.Add(-silent).Add(w.quiet(now)))
	default:
		st.State = "receiving"
		st.Connected = true
	}
	return st
}

// auditSource is one node's audit forwarder as it last reported.
type auditSource struct {
	heardAt    time.Time
	readTo     string // the time of the last audit event it has passed on
	lost       uint64
	lastLostAt time.Time
}

const (
	// A forwarder says it is there every quarter of a minute.
	auditSilentAfter = 90 * time.Second
	// One not heard from in a day is of a node that is gone.
	auditForgetAfter = 24 * time.Hour
)

// LoadAuditPositions reads how far each forwarder had got when Sentinel last
// wrote it down, and keeps writing it there: a forwarder that starts again is
// told where to go on from, by a Sentinel that may have started again too.
func (h *IngestionHealth) LoadAuditPositions(path string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.auditPath = path
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var positions map[string]string
	if json.Unmarshal(data, &positions) != nil {
		return
	}
	for node, readTo := range positions {
		h.audit[node] = &auditSource{readTo: readTo}
	}
}

// AuditPosition is how far a node's forwarder is known to have read.
func (h *IngestionHealth) AuditPosition(node string) string {
	if h == nil {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if a := h.audit[node]; a != nil {
		return a.readTo
	}
	return ""
}

// AuditHeard records a forwarder's report: that it is there, how far it has
// read, and how many events it had to drop since it last got through.
func (h *IngestionHealth) AuditHeard(node, readTo string, dropped uint64) {
	if h == nil || node == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.audit[node]
	if a == nil {
		a = &auditSource{}
		h.audit[node] = a
	}
	now := h.now()
	a.heardAt = now
	if dropped > 0 {
		a.lost += dropped
		a.lastLostAt = now
	}
	if readTo > a.readTo {
		a.readTo = readTo
		if h.auditPath != "" && now.Sub(h.auditSavedAt) >= 10*time.Second {
			h.auditSavedAt = now
			positions := make(map[string]string, len(h.audit))
			for n, src := range h.audit {
				positions[n] = src.readTo
			}
			if data, err := json.Marshal(positions); err == nil {
				tmp := h.auditPath + ".tmp"
				if os.WriteFile(tmp, data, 0600) == nil {
					os.Rename(tmp, h.auditPath)
				}
			}
		}
	}
}

type sourceHealth struct {
	connected           bool
	consecutiveFailures int
	eventCount          uint64
	lastConnectAt       time.Time
	lastEventAt         time.Time
	lastError           string
	lastErrorAt         time.Time
	// Events the source says it had and did not deliver, and when it last
	// said so. A stream that is connected and losing events looks healthy by
	// everything above.
	lost       uint64
	lastLostAt time.Time
	// Hubble only: the nodes Relay reads from, and those it cannot reach. The
	// stream stays up without them, with their flows missing from it.
	nodesConnected   int
	nodesUnavailable int
	unavailableNames []string
}

// SourceStatus is the outward, JSON-friendly snapshot of one source's health.
type SourceStatus struct {
	Kind string `json:"kind"` // "tetragon" | "hubble" | "audit" | "audit-webhook" | "audit-apiserver"
	Name string `json:"name"` // node name for Tetragon, "hubble" for Hubble
	// The audit webhook only: "receiving", "stopped", "none" or "refused",
	// and the last post refused for its token, whatever the state.
	State               string `json:"state,omitempty"`
	LastRefusedAt       string `json:"lastRefusedAt,omitempty"`
	Connected           bool   `json:"connected"`
	ConsecutiveFailures int    `json:"consecutiveFailures"`
	EventCount          uint64 `json:"eventCount"`
	LastConnectAt       string `json:"lastConnectAt,omitempty"`
	LastEventAt         string `json:"lastEventAt,omitempty"`
	LastError           string `json:"lastError,omitempty"`
	LastErrorAt         string `json:"lastErrorAt,omitempty"`
	Lost                uint64 `json:"lost,omitempty"`
	LastLostAt          string `json:"lastLostAt,omitempty"`
	// Hubble only. Relay names ten unavailable nodes at most, so the count can
	// be higher than the names.
	ConnectedNodes       int      `json:"connectedNodes,omitempty"`
	UnavailableNodes     int      `json:"unavailableNodes,omitempty"`
	UnavailableNodeNames []string `json:"unavailableNodeNames,omitempty"`
}

func NewIngestionHealth() *IngestionHealth {
	return &IngestionHealth{
		tetragon: make(map[string]*sourceHealth),
		hubble:   &sourceHealth{},
		audit:    make(map[string]*auditSource),
		flowName: "hubble",
		now:      time.Now,
	}
}

// tetragonSource returns the per-node record, creating it on first use so a
// node whose very first connection attempt fails is still recorded.
func (h *IngestionHealth) tetragonSource(node string) *sourceHealth {
	s := h.tetragon[node]
	if s == nil {
		s = &sourceHealth{}
		h.tetragon[node] = s
	}
	return s
}

// markConnected records a successful stream establishment: connected, and the
// failure streak cleared. Kept as a helper so Tetragon and Hubble share it.
func markConnected(s *sourceHealth, at time.Time) {
	s.connected = true
	s.consecutiveFailures = 0
	s.lastConnectAt = at
}

func markError(s *sourceHealth, err error, at time.Time) {
	s.connected = false
	s.consecutiveFailures++
	if err != nil {
		s.lastError = err.Error()
		s.lastErrorAt = at
	}
}

func markEvent(s *sourceHealth, at time.Time) {
	s.eventCount++
	s.lastEventAt = at
	// A stream delivering events is connected even if MarkConnected was missed
	// (e.g. Hubble, whose connect point is the first flow), and clears any stale
	// failure streak so a recovered source never shows connected-yet-failing.
	s.connected = true
	s.consecutiveFailures = 0
}

func (h *IngestionHealth) MarkTetragonConnected(node string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	markConnected(h.tetragonSource(node), h.now())
}

func (h *IngestionHealth) MarkTetragonError(node string, err error) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	markError(h.tetragonSource(node), err, h.now())
}

// MarkTetragonClosed records that the node's stream was closed here, with its
// agent's pod gone: not connected, and not a failure of anything.
func (h *IngestionHealth) MarkTetragonClosed(node string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if s := h.tetragon[node]; s != nil {
		s.connected = false
	}
}

func (h *IngestionHealth) MarkTetragonEvent(node string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	markEvent(h.tetragonSource(node), h.now())
}

// AddTetragonLost records events a node's agent, or Sentinel after it, had and
// dropped. Only for a node already known: the count belongs to a stream.
func (h *IngestionHealth) AddTetragonLost(node string, n uint64) {
	if h == nil || n == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if s := h.tetragon[node]; s != nil {
		s.lost += n
		s.lastLostAt = h.now()
	}
}

// AddHubbleLost records flows the flow source says were lost before they
// reached Sentinel.
func (h *IngestionHealth) AddHubbleLost(n uint64) {
	if h == nil || n == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hubble.lost += n
	h.hubble.lastLostAt = h.now()
}

// SetFlowSource names the flow entry after the source in use.
func (h *IngestionHealth) SetFlowSource(name string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.flowName = name
	h.mu.Unlock()
}

func (h *IngestionHealth) MarkHubbleConnected() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	markConnected(h.hubble, h.now())
}

func (h *IngestionHealth) MarkHubbleError(err error) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	markError(h.hubble, err, h.now())
	h.hubble.nodesConnected, h.hubble.nodesUnavailable, h.hubble.unavailableNames = 0, 0, nil
}

// SetRelayNodes records how many nodes Hubble Relay reads from and which it
// cannot reach. Only while its stream is up: a late answer says nothing about
// a stream that has since failed.
func (h *IngestionHealth) SetRelayNodes(connected, unavailable int, names []string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.hubble.connected {
		return
	}
	h.hubble.nodesConnected, h.hubble.nodesUnavailable, h.hubble.unavailableNames = connected, unavailable, names
}

// UnavailableNodes is how many nodes' flows are missing from the stream, and
// the names that are known.
func (h *IngestionHealth) UnavailableNodes() (int, []string) {
	if h == nil {
		return 0, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hubble.nodesUnavailable, h.hubble.unavailableNames
}

func (h *IngestionHealth) MarkHubbleEvent() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	markEvent(h.hubble, h.now())
}

// TetragonStatus returns the recorded health for one node, and whether any was
// recorded. Used to fold ingestion state into the per-agent view.
func (h *IngestionHealth) TetragonStatus(node string) (SourceStatus, bool) {
	if h == nil {
		return SourceStatus{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.tetragon[node]
	if s == nil {
		return SourceStatus{}, false
	}
	return s.snapshot("tetragon", node), true
}

// PruneTetragon drops recorded nodes that are no longer present, so a cluster
// that scales down does not leave dead nodes showing as permanently blind and
// the map does not grow without bound. `alive` is the set of node keys that
// currently exist.
func (h *IngestionHealth) PruneTetragon(alive map[string]bool) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for node := range h.tetragon {
		if !alive[node] {
			delete(h.tetragon, node)
		}
	}
}

// Snapshot returns every source's status, Tetragon nodes sorted by name then
// the Hubble entry, so the order is stable for display and tests.
func (h *IngestionHealth) Snapshot() []SourceStatus {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	nodes := make([]string, 0, len(h.tetragon))
	for node := range h.tetragon {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)

	out := make([]SourceStatus, 0, len(nodes)+1)
	for _, node := range nodes {
		out = append(out, h.tetragon[node].snapshot("tetragon", node))
	}
	out = append(out, h.hubble.snapshot("hubble", h.flowName))

	now := h.now()
	nodes = nodes[:0]
	for node, a := range h.audit {
		switch {
		case a.heardAt.IsZero():
			// Only a position from before this start: not a source until its
			// forwarder is heard from.
		case now.Sub(a.heardAt) > auditForgetAfter:
			delete(h.audit, node)
		default:
			nodes = append(nodes, node)
		}
	}
	sort.Strings(nodes)
	for _, node := range nodes {
		a := h.audit[node]
		st := SourceStatus{
			Kind:        "audit",
			Name:        node,
			Connected:   now.Sub(a.heardAt) < auditSilentAfter,
			LastEventAt: rfc3339(a.heardAt),
			Lost:        a.lost,
			LastLostAt:  rfc3339(a.lastLostAt),
		}
		if !st.Connected {
			st.LastError = "The audit forwarder on this node has stopped reporting"
			st.LastErrorAt = rfc3339(a.heardAt.Add(auditSilentAfter))
		}
		out = append(out, st)
	}
	// The API server's own webhook, on every cluster. Beside forwarders, which
	// are there because the API server cannot be given a webhook, only while
	// its batches arrive: the audit log comes by the forwarders there, and a
	// post that was refused says nothing against that.
	if st := h.webhookStatus(now); len(nodes) == 0 || st.State == "receiving" {
		// Each API server by itself where the batches say whose they are,
		// while some get in: otherwise it is the audit log as a whole that
		// there is something to say of.
		var servers []SourceStatus
		if len(nodes) == 0 && st.State == "receiving" {
			servers = h.apiServerStatuses(now)
		}
		if servers != nil {
			out = append(out, servers...)
		} else {
			out = append(out, st)
		}
	}
	return out
}

func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (s *sourceHealth) snapshot(kind, name string) SourceStatus {
	return SourceStatus{
		Kind:                kind,
		Name:                name,
		Connected:           s.connected,
		ConsecutiveFailures: s.consecutiveFailures,
		EventCount:          s.eventCount,
		LastConnectAt:       rfc3339(s.lastConnectAt),
		LastEventAt:         rfc3339(s.lastEventAt),
		LastError:           s.lastError,
		LastErrorAt:         rfc3339(s.lastErrorAt),
		Lost:                s.lost,
		LastLostAt:          rfc3339(s.lastLostAt),

		ConnectedNodes:       s.nodesConnected,
		UnavailableNodes:     s.nodesUnavailable,
		UnavailableNodeNames: s.unavailableNames,
	}
}
