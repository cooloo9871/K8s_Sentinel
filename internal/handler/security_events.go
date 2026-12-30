package handler

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
)

func listSecurityEvents(store *security.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, inScope(scopeOf(r), store.List(), func(e security.Event) string { return e.Namespace }))
	}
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
		initial := inScope(sc, store.List(), func(e security.Event) string { return e.Namespace })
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
