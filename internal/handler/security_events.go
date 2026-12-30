package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
)

func listSecurityEvents(store *security.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, eventsFor(scopeOf(r), store.List()))
	}
}

// eventsFor is the events an account is shown.
func eventsFor(s scope, events []security.Event) []security.Event {
	if s.cluster() {
		return events
	}
	out := make([]security.Event, 0, len(events))
	for _, e := range events {
		if e, ok := eventFor(s, e); ok {
			out = append(out, e)
		}
	}
	return out
}

// eventFor is an event as an account is shown it, when it is. One that tells
// of several workloads a policy lost is shown to an account limited to some
// namespaces with the workloads of those, as the event of them alone.
func eventFor(s scope, e security.Event) (security.Event, bool) {
	if s.cluster() || e.Lost == nil || e.Lost.Count == 0 {
		return e, s.allows(e.Namespace)
	}
	l := *e.Lost
	l.Workloads, l.Dismissed, l.NotSelected, l.Of = nil, nil, 0, 0
	for _, w := range e.Lost.Workloads {
		if !s.allows(w.Namespace) {
			continue
		}
		if len(l.Workloads) == 0 {
			e.Namespace = w.Namespace
		} else if e.Namespace != w.Namespace {
			e.Namespace = ""
		}
		l.Workloads = append(l.Workloads, w)
		l.NotSelected += w.NotSelected
		l.Of += w.Of
	}
	for _, key := range e.Lost.Dismissed {
		if namespace, _, _ := strings.Cut(key, "/"); s.allows(namespace) {
			l.Dismissed = append(l.Dismissed, key)
		}
	}
	switch l.Count = len(l.Workloads); l.Count {
	case 0:
		return e, false
	case 1:
		w := l.Workloads[0]
		l.Kind, l.Name, l.Count, l.Workloads = w.Kind, w.Name, 0, nil
		e.Pod = w.Kind + "/" + w.Name
	default:
		e.Pod = fmt.Sprintf("%d workloads", l.Count)
	}
	e.Lost = &l
	return e, true
}

// lostSecurityEvents answers how many security events were received and are in
// no list, since Sentinel started. An account limited to some namespaces is
// told what was lost in those, as it is shown the events of those: nothing of
// the others, nor of what was lost in no namespace.
func lostSecurityEvents(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s := scopeOf(r); !s.cluster() {
			writeJSON(w, http.StatusOK, store.SecurityEventsLostIn(s.allows))
			return
		}
		writeJSON(w, http.StatusOK, store.SecurityEventsLost())
	}
}

// listUnrecorded answers the times no stream was open to a node's agent, the
// latest first. They name a node and nothing in it, so an account limited to
// some namespaces is told them all: its list has the same holes.
func listUnrecorded(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		periods := store.UnrecordedPeriods()
		if periods == nil {
			periods = []k8s.Unrecorded{}
		}
		writeJSON(w, http.StatusOK, periods)
	}
}

func streamSecurityEvents(store *security.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}

		// Subscribe before List to avoid missing events in the gap.
		ch, unsub := store.Subscribe()
		defer unsub()

		// Replay stored events oldest-first so frontend prepend = newest-first.
		sc := scopeOf(r)
		initial := eventsFor(sc, store.List())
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
				if e, ok = eventFor(sc, e); !ok {
					continue
				}
				data, _ := json.Marshal(e)
				fmt.Fprintf(w, "data: %s\n\n", data)
				flusher.Flush()
			}
		}
	}
}
