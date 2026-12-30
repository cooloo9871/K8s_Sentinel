package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/delivery"
	"github.com/cooloo9871/K8s_Sentinel/internal/eventloss"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
)

// slackAttachment adds a colored left border in Slack (warning=yellow, danger=red).
type slackAttachment struct {
	Color    string   `json:"color"`
	Text     string   `json:"text"`
	MrkdwnIn []string `json:"mrkdwn_in"`
}

// WebhookPayload is the JSON body posted to webhook endpoints.
// Attachments provides Slack-specific colored formatting; Text is a plain fallback.
type WebhookPayload struct {
	Text        string            `json:"text"`                  // plain text fallback
	Attachments []slackAttachment `json:"attachments,omitempty"` // Slack color + mrkdwn
	RuleName    string            `json:"ruleName"`
	Severity    string            `json:"severity"`
	Time        string            `json:"time"`
	Namespace   string            `json:"namespace"`
	Pod         string            `json:"pod"`
	Container   string            `json:"container,omitempty"`
	NodeName    string            `json:"nodeName,omitempty"`
	Binary      string            `json:"binary,omitempty"`
	PolicyName  string            `json:"policyName,omitempty"`
	Function    string            `json:"function,omitempty"`
	ProcessUID  *uint32           `json:"processUid,omitempty"`
	FilePath    string            `json:"filePath,omitempty"`
	FileOp      string            `json:"fileOp,omitempty"`
	NetDest     string            `json:"netDest,omitempty"`
	NetSrc      string            `json:"netSrc,omitempty"`
	DropReason  string            `json:"dropReason,omitempty"`
	// Of a workload a policy no longer selects; Pod is "Kind/name" of it.
	Lost *k8s.LostDetail `json:"lost,omitempty"`
	// Of a rollout a policy blocks; Pod is "Kind/name" of the workload.
	Rollout *k8s.RolloutDetail `json:"rollout,omitempty"`
}

// ruleType labels the alert with what the rule governs. Content first — a
// decoded destination or file path says it outright — then the function name
// for process hooks. The rest is Kernel: a raw tracepoint or an undecoded LSM
// hook is not a process rule, and labelling it one sent readers hunting for an
// execution that never happened. Kept in step with the UI's classifier
// (web/src/utils/ruleType.ts).
func ruleType(p WebhookPayload) string {
	if p.Lost != nil {
		return "Protection lost"
	}
	if p.Rollout != nil {
		return "Rollout blocked"
	}
	if p.NetDest != "" || p.NetSrc != "" {
		return "Network Rule"
	}
	if p.FilePath != "" {
		return "File Rule"
	}
	if strings.Contains(p.Function, "execve") || strings.Contains(p.Function, "bprm") ||
		p.Function == "" {
		return "Process Rule"
	}
	return "Kernel Rule"
}

func buildSlackText(p WebhookPayload) string {
	lines := []string{
		fmt.Sprintf("*[%s]* %s", strings.ToUpper(p.Severity), p.RuleName),
		fmt.Sprintf("*Rule:* %s", ruleType(p)),
	}
	if p.PolicyName != "" {
		lines = append(lines, fmt.Sprintf("*Policy:* `%s`", p.PolicyName))
	}
	if l := p.Lost; l != nil {
		if l.Count > 0 {
			names := make([]string, 0, len(l.Workloads))
			for _, w := range l.Workloads {
				names = append(names, w.String())
			}
			if more := l.Count - len(names); more > 0 {
				names = append(names, fmt.Sprintf("and %d more", more))
			}
			lines = append(lines, fmt.Sprintf("*Workloads:* %d: %s", l.Count, strings.Join(names, ", ")))
		} else {
			lines = append(lines, fmt.Sprintf("*Workload:* %s `%s/%s`", l.Kind, p.Namespace, l.Name))
		}
		lines = append(lines, fmt.Sprintf("*Not selected:* %d of %d pods", l.NotSelected, l.Of))
		if l.PolicyGone {
			lines = append(lines, "*Policy deleted*")
		} else if l.Selector != "" {
			lines = append(lines, fmt.Sprintf("*Selector:* `%s`", l.Selector))
		}
		if l.PodLabels != "" {
			lines = append(lines, fmt.Sprintf("*Pod labels:* `%s`", l.PodLabels))
		}
		return strings.Join(lines, "\n")
	}
	if r := p.Rollout; r != nil {
		lines = append(lines, fmt.Sprintf("*Workload:* %s `%s/%s`", r.Kind, p.Namespace, r.Name))
		if r.NewImage != "" {
			image := "`" + r.NewImage + "`"
			if r.OldImage != "" {
				image = "`" + r.OldImage + "` → " + image
			}
			lines = append(lines, "*Image:* "+image)
		}
		stopped := make([]string, len(r.Stopped))
		for i, s := range r.Stopped {
			stopped[i] = fmt.Sprintf("`%s` ×%d", s.Name, s.Count)
		}
		lines = append(lines, "*Killed in new pods:* "+strings.Join(stopped, ", "),
			fmt.Sprintf("*New pods:* %d restarting", r.Restarting), fmt.Sprintf("*Old pods:* %d running", r.Serving))
		return strings.Join(lines, "\n")
	}
	lines = append(lines, fmt.Sprintf("*Pod:* `%s/%s`", p.Namespace, p.Pod))
	if p.Binary != "" {
		lines = append(lines, fmt.Sprintf("*Binary:* `%s`", p.Binary))
	}
	if p.NodeName != "" {
		lines = append(lines, fmt.Sprintf("*Node:* `%s`", p.NodeName))
	}
	if p.ProcessUID != nil {
		user := fmt.Sprintf("`uid=%d`", *p.ProcessUID)
		if *p.ProcessUID == 0 {
			user = "`root (uid=0)`"
		}
		lines = append(lines, fmt.Sprintf("*User:* %s", user))
	}
	if p.FilePath != "" {
		lines = append(lines, fmt.Sprintf("*File (%s):* `%s`", p.FileOp, p.FilePath))
	}
	if p.NetDest != "" {
		lines = append(lines, fmt.Sprintf("*Destination:* `%s`", p.NetDest))
	}
	if p.NetSrc != "" {
		lines = append(lines, fmt.Sprintf("*Source:* `%s`", p.NetSrc))
	}
	// For a network policy denial this is the only line saying what was refused
	// ("HTTP POST /admin denied by policy"), which is the point of the alert.
	if p.DropReason != "" {
		lines = append(lines, fmt.Sprintf("*Reason:* %s", p.DropReason))
	}
	return strings.Join(lines, "\n")
}

func buildPayload(p *WebhookPayload) {
	color := "warning" // yellow for warning
	if p.Severity == "critical" {
		color = "danger" // red for critical
	}
	text := buildSlackText(*p)
	p.Text = "" // outer text empty — attachment renders all content; avoids duplication
	p.Attachments = []slackAttachment{
		{Color: color, Text: text, MrkdwnIn: []string{"text"}},
	}
}

// queuedSend is one webhook delivery waiting in the send queue.
type queuedSend struct {
	id   string // the rule's, for the record of what reached it
	url  string
	body []byte
	kind string // "security" | "admission", for log labels
	// What holds back a repeat of this alert, forgotten if it is not sent.
	cooldownKey string
	// What the rule was asked of the event, to ask it again when the alert's
	// turn comes: the rule may not be what it was.
	severity, namespace, policy string
	// Whether it is given up last when too much waits.
	critical bool
}

const (
	// What may wait for one webhook: some thousands of alerts. A flood cannot
	// grow memory without limit; past this, warnings are given up for
	// criticals, and what is given up is counted against its rule.
	maxWaitingBytes = 4 << 20
	// On a 429 or 5xx, retry this many times, honouring Retry-After, before giving up.
	maxSendRetries = 3
)

// Timing knobs, kept as vars so tests can shrink them.
var (
	// Slack allows roughly one message per second per app, so pace each webhook
	// to that: a burst of events must not turn into a burst of POSTs.
	minSendInterval = time.Second
	// Base wait for the linear backoff when a 429/5xx carries no Retry-After
	// (attempt 1 waits 1×, attempt 2 waits 2×, and so on).
	baseBackoff = time.Second
	// Longest we will wait before a retry. The wait holds up every alert to
	// this webhook, so one that asks for longer is given up on rather than
	// stalling its queue for that long.
	maxRetryWait = 30 * time.Second
)

// Dispatcher watches the Tetragon event stream and fires webhook alerts.
type Dispatcher struct {
	store *Store
	// The security store, not the raw Tetragon broadcast: it is what decides
	// which events are distinct, and alert volume has to agree with the list the
	// operator is looking at.
	events   *security.Store
	admStore *admission.Store
	mu       sync.Mutex
	last     map[string]time.Time // cooldown tracking
	client   *http.Client
	// Event-driven alerts wait here, each webhook's apart from the others',
	// and are delivered to it one at a time and paced rather than concurrently.
	outbox *delivery.Outbox[queuedSend]
	// The least time between two sends to one webhook: minSendInterval.
	pace time.Duration
	// Per-URL earliest next send time.
	nextMu   sync.Mutex
	nextSend map[string]time.Time
	// Whether each rule's alerts reached its webhook.
	health delivery.Tracker
	// Alerts given up because too many waited, for the log.
	notSent *eventloss.Counter
}

// Delivery reports whether a rule's alerts have been reaching its webhook.
func (d *Dispatcher) Delivery(ruleID string) *delivery.Status { return d.health.Get(ruleID) }

func NewDispatcher(store *Store, events *security.Store, admStore *admission.Store) *Dispatcher {
	d := &Dispatcher{
		store:    store,
		events:   events,
		admStore: admStore,
		last:     make(map[string]time.Time),
		client:   &http.Client{Timeout: 10 * time.Second},
		pace:     minSendInterval,
		nextSend: make(map[string]time.Time),
		notSent:  eventloss.New("alerts not sent"),
	}
	d.outbox = newOutbox(d, maxWaitingBytes)
	return d
}

func newOutbox(d *Dispatcher, max int) *delivery.Outbox[queuedSend] {
	return delivery.NewOutbox(max, func(ctx context.Context, _ string, q queuedSend) {
		// Asked when its turn has come, not when it joined the queue: at one a
		// second that can be an hour later. And again after the wait for the
		// webhook, which the rule may have left meanwhile.
		if d.stillWanted(q) && d.turn(ctx, q.url) && d.stillWanted(q) {
			d.deliver(ctx, q)
		}
	})
}

// stillWanted reports whether an alert that waited for a webhook is to be sent
// to it now. A rule deleted or disabled since sends nothing more, and one that
// was changed sends what it would send as it is now: the alert is dropped
// otherwise. A rule that names another webhook now has the alert moved to
// that one's queue, behind those moved before it, and nothing more goes to
// the one it left.
func (d *Dispatcher) stillWanted(q queuedSend) bool {
	rule, ok := d.store.Get(q.id)
	if !ok || !rule.Enabled || !rule.MatchesEventType(q.kind) || !rule.Matches(q.severity, q.namespace, q.policy) {
		d.rollbackCooldown(q.cooldownKey)
		return false
	}
	if rule.WebhookURL != q.url {
		q.url = rule.WebhookURL
		d.enqueue(q)
		return false
	}
	return true
}

// turn waits until a webhook may be sent its next alert, and is false when ctx
// ended first.
func (d *Dispatcher) turn(ctx context.Context, url string) bool {
	d.nextMu.Lock()
	wait := time.Until(d.nextSend[url])
	d.nextMu.Unlock()
	return wait <= 0 || sleepCtx(ctx, wait)
}

// purgeCooldowns removes expired cooldown entries to prevent unbounded map growth.
func (d *Dispatcher) purgeCooldowns(rules []AlertRule) {
	d.mu.Lock()
	defer d.mu.Unlock()
	maxCooldown := 0
	for _, r := range rules {
		if r.CooldownMin > maxCooldown {
			maxCooldown = r.CooldownMin
		}
	}
	cutoff := time.Duration(maxCooldown+1) * time.Minute
	for k, t := range d.last {
		if time.Since(t) > cutoff {
			delete(d.last, k)
		}
	}
}

// Run consumes Tetragon events from the shared broadcast and dispatches alerts.
func (d *Dispatcher) Run(ctx context.Context) {
	d.outbox.Start(ctx)
	go d.runAdmission(ctx)
	go d.runTetragon(ctx)
}

// enqueue hands a delivery to its webhook's queue and returns at once, so that
// neither the event path nor memory waits on a webhook. It returns false when
// this alert was not taken, for want of room. A warning that waited may be
// given up for a critical instead. Either way the alert given up is counted
// against its rule, and its cooldown forgotten: the alert never went out, so
// the next occurrence is not a repeat of it.
func (d *Dispatcher) enqueue(q queuedSend) bool {
	taken := true
	for _, lost := range d.outbox.Put(q.url, q, q.critical, len(q.body)+len(q.url)+256) {
		severity := "warning"
		if lost.cooldownKey == q.cooldownKey {
			taken = false
			if q.critical {
				severity = "critical"
			}
		}
		d.notSent.Add("", severity, 1, "more waited for a webhook than there is room for")
		d.health.Failed(lost.id, "More alerts than could be sent: the send queue was full")
		d.rollbackCooldown(lost.cooldownKey)
	}
	return taken
}

// sendAfter sets the earliest time of the next send to a webhook.
func (d *Dispatcher) sendAfter(url string, t time.Time) {
	d.nextMu.Lock()
	d.nextSend[url] = t
	d.nextMu.Unlock()
}

// deliver paces one webhook to minSendInterval and honours a 429 Retry-After
// with bounded backoff, giving up (with a log) after maxSendRetries so a stuck
// destination cannot block its queue forever.
func (d *Dispatcher) deliver(ctx context.Context, q queuedSend) {
	if !d.turn(ctx, q.url) {
		return
	}
	for attempt := 0; ; attempt++ {
		resp, err := d.client.Post(q.url, "application/json", bytes.NewReader(q.body))
		if err != nil {
			log.Printf("alert-dispatcher: %s POST %q error: %v", q.kind, RedactURL(q.url), err)
			// The error of a failed request spells out the URL, which is a
			// credential: only what went wrong is kept.
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			d.health.Failed(q.id, err.Error())
			d.sendAfter(q.url, time.Now().Add(d.pace))
			return
		}
		status := resp.StatusCode
		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
		resp.Body.Close()

		// 429 and 5xx are transient — retry them. Other 4xx (e.g. a deleted
		// webhook) will not improve, so they are not retried.
		retryable := status == http.StatusTooManyRequests || status >= 500
		if retryable && attempt < maxSendRetries {
			// A Retry-After longer than the cap means the destination wants us to
			// wait longer than we are willing to block the (single) queue for.
			// Retrying sooner would just be refused again, so give up now rather
			// than spin through retries that are bound to fail.
			if retryAfter > maxRetryWait {
				log.Printf("alert-dispatcher: %s POST %q asked to wait %v (over %v cap), giving up", q.kind, RedactURL(q.url), retryAfter, maxRetryWait)
				d.health.Failed(q.id, fmt.Sprintf("The webhook answered %d and asked to wait %v", status, retryAfter))
				d.sendAfter(q.url, time.Now().Add(d.pace))
				return
			}
			wait := retryAfter
			if wait <= 0 {
				wait = time.Duration(attempt+1) * baseBackoff
			}
			if !sleepCtx(ctx, wait) {
				return
			}
			continue
		}
		if status >= 400 {
			if attempt > 0 {
				log.Printf("alert-dispatcher: %s POST %q still %d after %d retries, giving up", q.kind, RedactURL(q.url), status, attempt)
			} else {
				log.Printf("alert-dispatcher: %s POST %q returned %d", q.kind, RedactURL(q.url), status)
			}
			d.health.Failed(q.id, fmt.Sprintf("The webhook answered %d %s", status, http.StatusText(status)))
		} else {
			d.health.Delivered(q.id)
		}
		d.sendAfter(q.url, time.Now().Add(d.pace))
		return
	}
}

// sleepCtx waits for d, returning false if the context is cancelled first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// parseRetryAfter reads a Retry-After header as either a number of seconds or an
// HTTP date. Zero when absent or unparseable.
func parseRetryAfter(h string) time.Duration {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(h, 10, 64); err == nil && secs >= 0 {
		// Anything past the cap (including absurd values that would overflow the
		// multiplication) is reported as "over cap" so deliver gives up.
		if secs > int64(maxRetryWait/time.Second) {
			return maxRetryWait + time.Second
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func (d *Dispatcher) runTetragon(ctx context.Context) {
	ch, unsub := d.events.SubscribeFirstSightings()
	defer unsub()
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.purgeCooldowns(d.store.EnabledRules())
		case evt, ok := <-ch:
			if !ok {
				return
			}
			d.dispatch(evt)
		}
	}
}

func (d *Dispatcher) runAdmission(ctx context.Context) {
	ch, unsub := d.admStore.SubscribeEvery()
	defer unsub()
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.purgeCooldowns(d.store.EnabledRules())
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
	rules := d.store.EnabledRules()
	for _, rule := range rules {
		if !rule.MatchesEventType("admission") {
			continue
		}
		if !rule.Matches(severity, evt.Namespace, evt.PolicyName) {
			continue
		}
		evtName := evt.Name
		if evtName == "" {
			evtName = evt.InvolvedName
		}
		key := CooldownKey(rule.ID, strings.Join(
			[]string{"admission", evt.Namespace, evtName, evt.PolicyName}, "|"))
		d.mu.Lock()
		skip := WithinCooldown(d.last, key, rule.CooldownMin)
		if !skip {
			d.last[key] = time.Now()
		}
		d.mu.Unlock()
		if skip {
			continue
		}
		d.postAdmission(rule, evt, severity, key)
	}
}

func (d *Dispatcher) postAdmission(rule AlertRule, evt admission.Event, severity, cooldownKey string) {
	lines := []string{
		fmt.Sprintf("*[%s]* %s", strings.ToUpper(severity), rule.Name),
		"*Rule:* Admission Event",
	}
	if evt.PolicyName != "" {
		lines = append(lines, fmt.Sprintf("*Policy:* `%s`", evt.PolicyName))
	}
	if evt.BindingName != "" {
		lines = append(lines, fmt.Sprintf("*Binding:* `%s`", evt.BindingName))
	}
	resource := evt.InvolvedName
	if evt.Name != "" {
		resource = evt.Name
	}
	ns := evt.Namespace
	if ns == "" {
		ns = "cluster-wide"
	}
	lines = append(lines, fmt.Sprintf("*Namespace:* `%s`", ns))
	if evt.Resource != "" && resource != "" {
		lines = append(lines, fmt.Sprintf("*Object:* `%s/%s`", evt.Resource, resource))
	} else if resource != "" {
		lines = append(lines, fmt.Sprintf("*Object:* `%s`", resource))
	}
	if evt.Operation != "" {
		lines = append(lines, fmt.Sprintf("*Action:* `%s`", evt.Operation))
	}
	if evt.Username != "" {
		lines = append(lines, fmt.Sprintf("*Requestor:* `%s`", evt.Username))
	}
	if evt.Message != "" {
		lines = append(lines, fmt.Sprintf("*Violation:* %s", evt.Message))
	}
	slackColor := "danger"
	if severity == "warning" {
		slackColor = "warning"
	}
	text := strings.Join(lines, "\n")
	payload := map[string]interface{}{
		"text": "",
		"attachments": []map[string]interface{}{
			{"color": slackColor, "text": text, "mrkdwn_in": []string{"text"}},
		},
		"ruleName":  rule.Name,
		"severity":  severity,
		"time":      evt.Time,
		"namespace": evt.Namespace,
		"policy":    evt.PolicyName,
		"binding":   evt.BindingName,
		"resource":  resource,
		"requestor": evt.Username,
		"message":   evt.Message,
	}
	if evt.Operation != "" {
		payload["action"] = evt.Operation
	}
	body, err := json.Marshal(payload)
	if err != nil {
		d.rollbackCooldown(cooldownKey)
		return
	}
	d.enqueue(queuedSend{id: rule.ID, url: rule.WebhookURL, body: body, kind: "admission", cooldownKey: cooldownKey,
		severity: severity, namespace: evt.Namespace, policy: evt.PolicyName, critical: severity != "warning"})
}

// rollbackCooldown forgets a cooldown entry recorded for an alert that was not
// queued or was given up while it waited, so the next occurrence can try again
// rather than being suppressed for the whole cooldown after never having been
// sent.
func (d *Dispatcher) rollbackCooldown(key string) {
	d.mu.Lock()
	delete(d.last, key)
	d.mu.Unlock()
}

func (d *Dispatcher) dispatch(evt k8s.TetragonEvent) {
	severity := evt.Severity()

	rules := d.store.EnabledRules()
	for _, rule := range rules {
		if !rule.MatchesEventType("security") {
			continue
		}
		if !rule.Matches(severity, evt.Namespace, evt.PolicyName) {
			continue
		}
		// Same identity the events list uses, so the cooldown suppresses repeats
		// of one event rather than different events from one pod.
		key := CooldownKey(rule.ID, security.Fingerprint(evt))
		d.mu.Lock()
		skip := WithinCooldown(d.last, key, rule.CooldownMin)
		if !skip {
			d.last[key] = time.Now()
		}
		d.mu.Unlock()
		if skip {
			continue
		}
		d.post(rule, evt, severity, key)
	}
}

func (d *Dispatcher) post(rule AlertRule, evt k8s.TetragonEvent, severity, cooldownKey string) {
	payload := WebhookPayload{
		RuleName:   rule.Name,
		Severity:   severity,
		Time:       evt.Time,
		Namespace:  evt.Namespace,
		Pod:        evt.Pod,
		Container:  evt.Container,
		NodeName:   evt.NodeName,
		Binary:     evt.Binary,
		PolicyName: evt.PolicyName,
		Function:   evt.Function,
		ProcessUID: evt.ProcessUID,
		FilePath:   evt.FilePath,
		FileOp:     evt.FileOp,
		NetDest:    evt.NetDest,
		NetSrc:     evt.NetSrc,
		DropReason: evt.DropReason,
		Lost:       evt.Lost,
		Rollout:    evt.Rollout,
	}
	buildPayload(&payload)
	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("alert-dispatcher: marshal error: %v", err)
		d.rollbackCooldown(cooldownKey)
		return
	}
	d.enqueue(queuedSend{id: rule.ID, url: rule.WebhookURL, body: body, kind: "security", cooldownKey: cooldownKey,
		severity: severity, namespace: evt.Namespace, policy: evt.PolicyName, critical: severity == "critical"})
}

// SendTest posts a sample payload to the given URL for validation.
func (d *Dispatcher) SendTest(webhookURL string) error {
	payload := WebhookPayload{
		RuleName:   "Test Alert",
		Severity:   "critical",
		Time:       time.Now().UTC().Format(time.RFC3339),
		Namespace:  "default",
		Pod:        "example-pod-abc12",
		Binary:     "/bin/bash",
		PolicyName: "monitor-all-exec",
		Function:   "sys_execve",
	}
	buildPayload(&payload)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	resp, err := d.client.Post(webhookURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned %d", resp.StatusCode)
	}
	return nil
}

// RedactURL keeps the scheme and host of a webhook URL and drops the rest,
// which for Slack and Discord is the secret.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(webhook)"
	}
	return u.Scheme + "://" + u.Host + "/..."
}
