package rsyslog

import (
	"context"
	"fmt"
	"log"
	gosyslog "log/syslog"
	"strings"
	"sync"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/delivery"
	"github.com/cooloo9871/K8s_Sentinel/internal/eventloss"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
)

// Dispatcher streams Tetragon events and forwards matching ones to rsyslog servers.
type Dispatcher struct {
	store *Store
	// The security store rather than the raw broadcast, so forwarded volume
	// matches the events list. See alert.Dispatcher for the reasoning.
	events   *security.Store
	admStore *admission.Store
	mu       sync.Mutex
	writers  map[string]cachedWriter // keyed by config ID
	// The messages wait here, each server's apart from the others', and are
	// sent to it one at a time, in order.
	outbox *delivery.Outbox[message]
	// Whether each config's messages reached its server.
	health delivery.Tracker
	// Messages given up because too many waited, for the log.
	notSent *eventloss.Counter
}

// message is one line on its way to one server.
type message struct {
	id       string // the config's: the config itself is read when the line is sent
	line     string
	critical bool
	kind     string // "" | "admission ", for log labels
	// What the config was asked of the event, to ask it again then.
	eventType, severity, namespace, policy string
}

// What may wait for one server: some thousands of messages. One that has
// stopped reading holds up its own and no others, and past this warnings are
// given up for criticals and counted against the config.
const maxWaitingBytes = 4 << 20

// Delivery reports whether a config's messages have been reaching its server.
func (d *Dispatcher) Delivery(configID string) *delivery.Status { return d.health.Get(configID) }

// cachedWriter remembers where its connection goes, so a config edited to
// point somewhere else is noticed.
type cachedWriter struct {
	w      *gosyslog.Writer
	target string
}

func NewDispatcher(store *Store, events *security.Store, admStore *admission.Store) *Dispatcher {
	d := &Dispatcher{
		store:    store,
		events:   events,
		admStore: admStore,
		writers:  make(map[string]cachedWriter),
		notSent:  eventloss.New("syslog messages not sent"),
	}
	d.outbox = delivery.NewOutbox(maxWaitingBytes, func(_ context.Context, _ string, m message) { d.send(m) })
	return d
}

func (d *Dispatcher) Run(ctx context.Context) {
	d.outbox.Start(ctx)
	go d.runAdmission(ctx)
	go d.runTetragon(ctx)
}

func (d *Dispatcher) runTetragon(ctx context.Context) {
	ch, unsub := d.events.SubscribeFirstSightings()
	defer unsub()
	for {
		select {
		case <-ctx.Done():
			return
		case evt, ok := <-ch:
			if !ok {
				return
			}
			d.dispatch(evt)
		}
	}
}

func (d *Dispatcher) dispatch(evt k8s.TetragonEvent) {
	severity := evt.Severity()
	for _, cfg := range d.store.EnabledConfigs() {
		if !cfg.MatchesEventType("security") {
			continue
		}
		if !cfg.Matches(severity, evt.Namespace, evt.PolicyName) {
			continue
		}
		d.queue(message{id: cfg.ID, line: oneLine(buildMessage(evt, severity)), critical: severity == "critical",
			eventType: "security", severity: severity, namespace: evt.Namespace, policy: evt.PolicyName})
	}
}

// queue puts a message in its server's queue and returns at once: neither the
// event path nor memory waits on a syslog server. What is given up for want of
// room is counted against its config.
func (d *Dispatcher) queue(m message) {
	for _, lost := range d.outbox.Put(m.id, m, m.critical, len(m.line)+256) {
		severity := "warning"
		if lost.critical {
			severity = "critical"
		}
		d.notSent.Add("", severity, 1, "more waited for a syslog server than there is room for")
		d.health.Failed(lost.id, "More messages than could be sent: the send queue was full")
	}
}

func (d *Dispatcher) writer(cfg Config) (*gosyslog.Writer, error) {
	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	target := fmt.Sprintf("%s://%s#%d", cfg.Protocol, addr, cfg.Facility)

	d.mu.Lock()
	c, ok := d.writers[cfg.ID]
	if ok && c.target != target {
		c.w.Close()
		delete(d.writers, cfg.ID)
		ok = false
	}
	d.mu.Unlock()
	if ok {
		return c.w, nil
	}

	// Dialled without the lock: a destination that does not answer would
	// otherwise hold up delivery to every other one.
	priority := gosyslog.Priority(cfg.Facility*8) | gosyslog.LOG_WARNING
	w, err := gosyslog.Dial(cfg.Protocol, addr, priority, "sentinel")
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if c, ok := d.writers[cfg.ID]; ok && c.target == target {
		w.Close() // another send connected first
		return c.w, nil
	}
	d.writers[cfg.ID] = cachedWriter{w: w, target: target}
	return w, nil
}

// invalidate drops the writer that failed. Only that one: by now another send
// may have replaced it with a connection that works.
func (d *Dispatcher) invalidate(id string, w *gosyslog.Writer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c, ok := d.writers[id]; ok && c.w == w {
		c.w.Close()
		delete(d.writers, id)
	}
}

// send sends a line that waited to its server as the config has it now. A
// config deleted or disabled since is sent nothing more, and one that was
// changed is sent what it would take as it is now, where it now points.
func (d *Dispatcher) send(m message) {
	cfg, ok := d.store.Get(m.id)
	if !ok || !cfg.Enabled || !cfg.MatchesEventType(m.eventType) || !cfg.Matches(m.severity, m.namespace, m.policy) {
		return
	}
	w, err := d.writer(cfg)
	if err != nil {
		log.Printf("rsyslog-dispatcher: %sconnect %s:%d error: %v", m.kind, cfg.Host, cfg.Port, err)
		d.health.Failed(cfg.ID, err.Error())
		return
	}
	var sendErr error
	if m.critical {
		sendErr = w.Crit(m.line)
	} else {
		sendErr = w.Warning(m.line)
	}
	if sendErr != nil {
		log.Printf("rsyslog-dispatcher: %ssend error: %v", m.kind, sendErr)
		d.invalidate(cfg.ID, w)
		d.health.Failed(cfg.ID, sendErr.Error())
		return
	}
	d.health.Delivered(cfg.ID)
}

// TestSend opens a one-shot connection and sends a test message with a 5-second timeout.
func (d *Dispatcher) TestSend(cfg Config) error {
	type result struct{ err error }
	ch := make(chan result, 1)
	go func() {
		addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
		priority := gosyslog.Priority(cfg.Facility*8) | gosyslog.LOG_NOTICE
		w, err := gosyslog.Dial(cfg.Protocol, addr, priority, "sentinel")
		if err != nil {
			ch <- result{fmt.Errorf("connect %s: %w", addr, err)}
			return
		}
		defer w.Close()
		ch <- result{w.Notice("k8s sentinel test message from K8s Sentinel dashboard")}
	}()
	select {
	case r := <-ch:
		return r.err
	case <-time.After(5 * time.Second):
		return fmt.Errorf("connection timed out after 5s; check host and port")
	}
}

// securityRuleType labels the syslog type= field with what the rule governs.
// Kept in step with the UI classifier (web/src/utils/ruleType.ts) — this was
// the fourth divergent copy, forwarding LSM and tracepoint events as
// type=process while the badge, CSV and alerts said file/network/kernel.
func securityRuleType(fn string) string {
	switch {
	case fn == k8s.EventProtectionLost:
		return "protection-lost"
	case fn == k8s.EventRolloutBlocked:
		return "rollout-blocked"
	case fn == "":
		// Events with no function predate the hook kinds; keep their label.
		return "process"
	case strings.Contains(fn, "file_permission"), strings.Contains(fn, "mmap_file"),
		strings.Contains(fn, "path_truncate"), strings.Contains(fn, "file_open"),
		strings.Contains(fn, "sys_read"), strings.Contains(fn, "sys_write"),
		strings.Contains(fn, "sys_open"):
		return "file"
	case strings.Contains(fn, "tcp_connect"), strings.Contains(fn, "tcp_sendmsg"),
		strings.Contains(fn, "udp"), strings.Contains(fn, "inet_csk_accept"),
		strings.Contains(fn, "socket_connect"), strings.Contains(fn, "socket_bind"),
		strings.Contains(fn, "deny"):
		return "network"
	case strings.Contains(fn, "execve"), strings.Contains(fn, "bprm"):
		return "process"
	}
	return "kernel"
}

func buildMessage(evt k8s.TetragonEvent, severity string) string {
	parts := []string{
		fmt.Sprintf("severity=%s", strings.ToUpper(severity)),
		fmt.Sprintf("type=%s", securityRuleType(evt.Function)),
		fmt.Sprintf("namespace=%s", evt.Namespace),
		fmt.Sprintf("pod=%s", evt.Pod),
	}
	if evt.PolicyName != "" {
		parts = append(parts, fmt.Sprintf("policy=%s", evt.PolicyName))
	}
	// A workload the policy no longer selects: pod= is "Kind/name" of it.
	if l := evt.Lost; l != nil {
		parts = append(parts, fmt.Sprintf("mode=%s", l.Mode), fmt.Sprintf("not_selected=%d", l.NotSelected), fmt.Sprintf("running=%d", l.Of))
		// Several at once: pod= names none, and workloads= says how many.
		if l.Count > 0 {
			parts[3] = "pod="
			parts = append(parts, fmt.Sprintf("workloads=%d", l.Count))
		}
	}
	// A rollout the policy blocks: pod= is "Kind/name" of the workload.
	if r := evt.Rollout; r != nil {
		stopped := make([]string, len(r.Stopped))
		for i, s := range r.Stopped {
			stopped[i] = s.Name
		}
		parts = append(parts, fmt.Sprintf("image=%s", r.NewImage), fmt.Sprintf("stopped=%s", strings.Join(stopped, ",")),
			fmt.Sprintf("restarting=%d", r.Restarting), fmt.Sprintf("running=%d", r.Serving))
	}
	if evt.Binary != "" {
		parts = append(parts, fmt.Sprintf("binary=%s", evt.Binary))
	}
	if evt.NodeName != "" {
		parts = append(parts, fmt.Sprintf("node=%s", evt.NodeName))
	}
	if evt.ProcessUID != nil {
		if *evt.ProcessUID == 0 {
			parts = append(parts, "user=root")
		} else {
			parts = append(parts, fmt.Sprintf("user=uid=%d", *evt.ProcessUID))
		}
	}
	if evt.FilePath != "" {
		parts = append(parts, fmt.Sprintf("file_op=%s", evt.FileOp), fmt.Sprintf("file_path=%s", evt.FilePath))
	}
	if evt.NetDest != "" {
		parts = append(parts, fmt.Sprintf("dest=%s", evt.NetDest))
	}
	if evt.NetSrc != "" {
		parts = append(parts, fmt.Sprintf("src=%s", evt.NetSrc))
	}
	// For a network policy denial this is the only field saying what was refused
	// ("HTTP POST /admin denied by policy"), which is the point of the alert.
	if evt.DropReason != "" {
		parts = append(parts, fmt.Sprintf("reason=%q", evt.DropReason))
	}
	return strings.Join(parts, " ")
}

func (d *Dispatcher) runAdmission(ctx context.Context) {
	ch, unsub := d.admStore.SubscribeEvery()
	defer unsub()
	for {
		select {
		case <-ctx.Done():
			return
		case evt := <-ch:
			d.dispatchAdmission(evt)
		}
	}
}

func (d *Dispatcher) dispatchAdmission(evt admission.Event) {
	severity := evt.Severity
	if severity == "" {
		severity = "critical"
	}
	for _, cfg := range d.store.EnabledConfigs() {
		if !cfg.MatchesEventType("admission") {
			continue
		}
		if !cfg.Matches(severity, evt.Namespace, evt.PolicyName) {
			continue
		}
		d.queue(message{id: cfg.ID, line: oneLine(buildAdmissionMessage(evt, severity)), critical: severity != "warning", kind: "admission ",
			eventType: "admission", severity: severity, namespace: evt.Namespace, policy: evt.PolicyName})
	}
}

func buildAdmissionMessage(evt admission.Event, severity string) string {
	parts := []string{
		fmt.Sprintf("severity=%s", strings.ToUpper(severity)),
		"type=admission",
	}
	if evt.Namespace != "" {
		parts = append(parts, fmt.Sprintf("namespace=%s", evt.Namespace))
	}
	if evt.Resource != "" {
		parts = append(parts, fmt.Sprintf("resource=%s", evt.Resource))
	} else if evt.InvolvedKind != "" {
		parts = append(parts, fmt.Sprintf("resource=%ss", strings.ToLower(evt.InvolvedKind)))
	}
	name := evt.Name
	if name == "" {
		name = evt.InvolvedName
	}
	if name != "" {
		parts = append(parts, fmt.Sprintf("name=%s", name))
	}
	if evt.PolicyName != "" {
		parts = append(parts, fmt.Sprintf("policy=%s", evt.PolicyName))
	}
	if evt.BindingName != "" {
		parts = append(parts, fmt.Sprintf("binding=%s", evt.BindingName))
	}
	if evt.Operation != "" {
		parts = append(parts, fmt.Sprintf("action=%s", evt.Operation))
	}
	if evt.Username != "" {
		parts = append(parts, fmt.Sprintf("requestor=%q", evt.Username))
	}
	if evt.Message != "" {
		parts = append(parts, fmt.Sprintf("violation=%q", evt.Message))
	}
	return strings.Join(parts, " ")
}

// oneLine replaces control characters with spaces. The values come from the
// cluster, a file name or an object name among them, and a line break in one
// would start a second syslog record of the sender's choosing.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}
