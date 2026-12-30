package handler

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

var auditReject struct {
	mu   sync.Mutex
	last time.Time
}

// logAuditReject says what is being dropped and why, never with the token
// that was sent or the one expected. The likeliest caller is a kube-apiserver
// whose audit-webhook config is missing the token: without this line its
// events stop and the access log shows only a bare 401. Throttled: the API
// server sends a refused batch again every few seconds, and one line a minute
// carries the same information.
func logAuditReject(noToken bool) {
	auditReject.mu.Lock()
	defer auditReject.mu.Unlock()
	if time.Since(auditReject.last) < time.Minute {
		return
	}
	auditReject.last = time.Now()
	if noToken {
		log.Printf("audit-webhook: rejected a request because Sentinel has no token for the audit webhook, " +
			"and takes nothing without one: create the Secret sentinel-audit-webhook with a key token " +
			"(see docs/audit-webhook.md); audit events are NOT being recorded")
		return
	}
	log.Printf("audit-webhook: rejected a request whose token is wrong or missing: " +
		"the kube-apiserver's audit-webhook config must carry the token of the Secret " +
		"sentinel-audit-webhook at the end of its server URL, " +
		"e.g. server: http://<sentinel>/api/admission-events/webhook/<token> " +
		"(see docs/audit-webhook.md); its audit events are NOT being recorded")
}

// auditWebhook is the kube-apiserver's audit webhook: admissionWebhook behind
// a token. The route sits outside the session auth, so without a token
// anything in the cluster could forge Admission Events and push the real ones
// out. A Sentinel that has no token takes nothing.
//
// The token arrives as the webhook URL's last path segment (lifted into
// X-Audit-Webhook-Token before logging), the one place a kubeconfig can
// reliably carry a secret to a plain-HTTP server, because client-go silently
// refuses to send bearer tokens over http. A bearer token is accepted too,
// for a Sentinel served over TLS.
func auditWebhook(store *admission.Store, tokens func() []string, health *k8s.IngestionHealth) http.HandlerFunc {
	take := takeAuditEvents(store, func(r *http.Request, events int, apiServers []string) {
		health.AuditWebhookSender(r.RemoteAddr, events, apiServers)
	})
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-Audit-Webhook-Token")
		if got == "" {
			got = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		// Refused before anything of the body is read. Compared in constant
		// time, and as digests so that the time does not tell the length
		// either: a timing oracle on a secret-guarding check is the classic
		// way to leak it byte by byte.
		expected := tokens()
		sent, ok := sha256.Sum256([]byte(got)), 0
		for _, token := range expected {
			want := sha256.Sum256([]byte(token))
			ok |= subtle.ConstantTimeCompare(sent[:], want[:])
		}
		if ok != 1 {
			logAuditReject(len(expected) == 0)
			health.AuditWebhookRefused(len(expected) == 0)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// It is the API server's, then, and not to be closed to make room
		// for a connection: see Conn.
		if c := ConnOf(r.Context()); c != nil {
			c.Serve(apiServer)
		}
		// Every batch counts, with a violation in it or not: it is the API
		// server sending.
		health.AuditWebhookReceived()
		take(w, r)
	}
}

// auditWebhookTokens gives the tokens the audit webhook takes, read when a
// post arrives: the one in the file the manifest mounts from the Secret
// sentinel-audit-webhook, which may be made after Sentinel started, and the
// one set as AUDIT_WEBHOOK_TOKEN, which the API server of a cluster that set
// it that way still sends. Both without the space around them: one of spaces
// is no token.
func auditWebhookTokens(env, file string) func() []string {
	env = strings.TrimSpace(env)
	return func() []string {
		var tokens []string
		if env != "" {
			tokens = append(tokens, env)
		}
		if file != "" {
			if data, err := os.ReadFile(file); err == nil {
				if token := strings.TrimSpace(string(data)); token != "" {
					tokens = append(tokens, token)
				}
			}
		}
		return tokens
	}
}

// admissionWebhook takes K8s audit events, from the kube-apiserver's audit
// webhook or from Sentinel's audit forwarders. Whether the caller may send
// them is for whoever serves it to have settled.
// Only VAP violation events (message contains "ValidatingAdmissionPolicy") are stored.
func admissionWebhook(store *admission.Store) http.HandlerFunc {
	return takeAuditEvents(store, nil)
}

// takeAuditEvents is admissionWebhook, and tells sender how many audit events
// a request had and the API servers whose own lease renewal was among them:
// that is whose audit log it is, which the address it came from does not say.
func takeAuditEvents(store *admission.Store, sender func(r *http.Request, events int, apiServers []string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var apiServers []string
		events := 0
		if sender != nil {
			defer func() { sender(r, events, apiServers) }()
		}
		// This route sits outside the session auth, so it is the one that must
		// not let a caller choose the allocation size: what is held of a body
		// is one event, and what was found in it so far, and both come out of
		// the room all requests have between them (maxHeldAuditBytes). A
		// request that finds none is told to send again, and one that is not
		// ended within auditReadTime is given up: its room is not its sender's
		// to keep.
		//
		// What was found is stored when the body has ended, not as it is read:
		// a sender whose connection broke sends the batch again, and what had
		// been stored of the broken one would be stored twice. Past
		// maxHeldAuditEvents, more than the API server puts in a batch, the
		// events are stored as they are read after all, and such a request
		// broken off and sent again does store those twice.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(auditReadTime))
		taken := 0 // of the room: for the event being read and those held
		defer func() { auditRoom.give(taken) }()
		patience := auditRoomWait
		room := func(n int) error {
			ok, left := auditRoom.take(r.Context(), n, patience)
			if patience = left; !ok {
				return errAuditNoRoom
			}
			taken += n
			return nil
		}
		var held []admission.Event
		heldSize := 0
		storeHeld := func() {
			for _, e := range held {
				store.Add(e)
			}
			auditRoom.give(heldSize)
			taken -= heldSize
			held, heldSize = held[:0], 0
		}
		var noRoom error
		keep := func(e admission.Event) {
			e.Shorten()
			n := heldBytes(e)
			if noRoom != nil {
				return
			}
			if noRoom = room(n); noRoom != nil {
				return
			}
			heldSize += n
			if held = append(held, e); len(held) >= maxHeldAuditEvents {
				storeHeld()
			}
		}
		notRead := "" // why the request was not read in full, if it was not
		err := scanAuditEvents(r.Body, maxAuditEventBytes, room, func(raw []byte) error {
			var item auditItem
			if err := json.Unmarshal(raw, &item); err != nil {
				notRead = "an event in it is not an audit event"
				return nil
			}
			events++
			// A batch is of one API server. Past the few a request may name
			// the names are not looked at: what is held of a request is not
			// for its sender to choose.
			if id := item.apiServer(); id != "" && len(apiServers) < maxAuditAPIServers && !slices.Contains(apiServers, id) {
				apiServers = append(apiServers, id)
			}
			auditViolations(item, keep)
			return noRoom
		}, func(size int) {
			notRead = fmt.Sprintf("an audit event of %d bytes in it is over the limit of %d", size, maxAuditEventBytes)
		})
		switch {
		case err == nil:
		case errors.Is(err, errAuditBodyCutOff), errors.Is(err, errAuditNotEvents):
			// Read to its end, and the same if it were sent again. The answer
			// is 200 all the same: Sentinel's audit forwarder sends what was
			// not taken again, every second and without end.
			notRead = "it could not be read to its end as audit events"
		case errors.Is(err, errAuditNoRoom):
			// The API server sends a batch again after any answer but a
			// success, and so does Sentinel's audit forwarder.
			auditSentBack.Add("", "", 1, "the requests under way left no room for what they held")
			w.Header().Set("Retry-After", "1")
			http.Error(w, "busy: send again", http.StatusTooManyRequests)
			return
		default:
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		storeHeld()
		// One for the request, however much of it was not read: how many
		// events that was is not known.
		if notRead != "" {
			store.Refused(1, notRead)
		}
		w.WriteHeader(http.StatusOK)
	}
}

// maxHeldAuditEvents is how many events found in a request are held until its
// body has ended. The API server sends 400 in a batch unless it is told
// otherwise, and Sentinel's audit forwarder 200.
const maxHeldAuditEvents = 1000

// maxAuditEventBytes is the longest audit event that is read. The API server
// takes no request over 3 MiB, so the event of a refused request, which has
// the request in it at most, is under it at every audit level.
const maxAuditEventBytes = 4 << 20

// auditViolations hands on the violations of ValidatingAdmissionPolicies that
// an audit event tells of.
func auditViolations(item auditItem, keep func(admission.Event)) {
	t := item.RequestReceivedTimestamp
	if t == "" {
		t = time.Now().UTC().Format(time.RFC3339)
	}

	// Normalize patch → update for display
	verb := item.Verb
	if verb == "patch" {
		verb = "update"
	}

	// Case 1: Deny action — violation in responseStatus.message
	msg := item.ResponseStatus.Message
	if strings.Contains(msg, "ValidatingAdmissionPolicy") {
		policy, binding, violation := admission.ParseVAPMessage(msg)
		keep(admission.Event{
			ID:          fmt.Sprintf("%s-deny-%d", item.AuditID, time.Now().UnixNano()),
			Time:        t,
			Namespace:   item.ObjectRef.Namespace,
			Resource:    item.ObjectRef.Resource,
			Name:        item.ObjectRef.Name,
			Operation:   verb,
			Username:    item.User.Username,
			PolicyName:  policy,
			BindingName: binding,
			Message:     violation,
			Severity:    "critical",
			Source:      "audit",
		})
		return
	}

	// Case 2: Audit action — violation in annotations
	const vapAnnotationKey = "validation.policy.admission.k8s.io/validation_failure"
	if annVal, ok := item.Annotations[vapAnnotationKey]; ok {
		var violations []struct {
			Message           string   `json:"message"`
			Policy            string   `json:"policy"`
			Binding           string   `json:"binding"`
			ExpressionIndex   int      `json:"expressionIndex"`
			ValidationActions []string `json:"validationActions"`
		}
		if err := json.Unmarshal([]byte(annVal), &violations); err == nil {
			for i, v := range violations {
				vmsg := v.Message
				keep(admission.Event{
					ID:          fmt.Sprintf("%s-audit-%d-%d", item.AuditID, i, time.Now().UnixNano()),
					Time:        t,
					Namespace:   item.ObjectRef.Namespace,
					Resource:    item.ObjectRef.Resource,
					Name:        item.ObjectRef.Name,
					Operation:   verb,
					Username:    item.User.Username,
					PolicyName:  v.Policy,
					BindingName: v.Binding,
					Message:     vmsg,
					Severity:    "warning",
					Source:      "audit",
				})
			}
		}
	}
}

// AgentAuditHandler takes what Sentinel's audit forwarders read of the API
// server's audit log. It is served on the agent port, where the caller has
// already shown the agents' certificate, so it asks for no token.
//
// A forwarder names its node, and with that is told how far Sentinel has it
// down as having read, and has what it reports of itself recorded once the
// events it sent are taken.
func AgentAuditHandler(store *admission.Store, health *k8s.IngestionHealth) http.Handler {
	take := admissionWebhook(store)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		node := r.Header.Get(k8s.AuditNodeHeader)
		if node == "" {
			take(w, r)
			return
		}
		w.Header().Set(k8s.AuditResumeHeader, health.AuditPosition(node))
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		take(rec, r)
		if rec.status < 300 {
			dropped, _ := strconv.ParseUint(r.Header.Get(k8s.AuditDroppedHeader), 10, 64)
			health.AuditHeard(node, r.Header.Get(k8s.AuditReadToHeader), dropped)
		}
	})
}

// auditItem is what is read of one audit event.
type auditItem struct {
	AuditID                  string            `json:"auditID"`
	RequestReceivedTimestamp string            `json:"requestReceivedTimestamp"`
	Annotations              map[string]string `json:"annotations"`
	User                     struct {
		Username string `json:"username"`
	} `json:"user"`
	Verb      string `json:"verb"`
	ObjectRef struct {
		Resource  string `json:"resource"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"objectRef"`
	ResponseStatus struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"responseStatus"`
}

// maxAuditAPIServers is how many API servers one request may be from.
const maxAuditAPIServers = 4

// apiServer is the identity of the API server an audit event can only be
// from: the name of the Lease it keeps for itself in kube-system, which it
// alone makes and renews, over its own loopback. Not one it deletes: that is
// the Lease of another, which stopped renewing it.
func (item auditItem) apiServer() string {
	ref := item.ObjectRef
	if item.User.Username != "system:apiserver" || ref.Resource != "leases" || ref.Namespace != "kube-system" ||
		item.Verb != "create" && item.Verb != "update" ||
		!strings.HasPrefix(ref.Name, "apiserver-") || len(ref.Name) > 63 ||
		item.ResponseStatus.Code < 200 || item.ResponseStatus.Code >= 300 {
		return ""
	}
	return ref.Name
}

func listAdmissionEvents(store *admission.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, inScope(scopeOf(r), store.List(), func(e admission.Event) string { return e.Namespace }))
	}
}

// lostAdmissionEvents answers how many requests of audit events were sent to
// Sentinel and not read in full, since it started. What was not read is of no
// namespace Sentinel knows, so an account limited to namespaces is told of
// none.
func lostAdmissionEvents(store *admission.Store) http.HandlerFunc {
	type notRead struct {
		Requests uint64 `json:"requests"`
		Since    string `json:"since,omitempty"`
		LastAt   string `json:"lastAt,omitempty"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if !scopeOf(r).cluster() {
			writeJSON(w, http.StatusOK, notRead{})
			return
		}
		lost := store.Lost()
		writeJSON(w, http.StatusOK, notRead{Requests: lost.Other, Since: lost.Since, LastAt: lost.LastAt})
	}
}

func streamAdmissionEvents(store *admission.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		// Subscribe first to avoid missing events between List and Subscribe.
		ch, unsub := store.Subscribe()
		defer unsub()

		// Send oldest-first so the frontend's prepend logic results in newest-first display
		sc := scopeOf(r)
		initial := inScope(sc, store.List(), func(e admission.Event) string { return e.Namespace })
		for i := len(initial) - 1; i >= 0; i-- {
			data, _ := json.Marshal(initial[i])
			fmt.Fprintf(w, "data: %s\n\n", data)
		}
		flusher.Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case e, ok := <-ch:
				if !ok {
					return
				}
				if !sc.allows(e.Namespace) {
					continue
				}
				data, _ := json.Marshal(e)
				fmt.Fprintf(w, "data: %s\n\n", data)
				flusher.Flush()
			}
		}
	}
}
