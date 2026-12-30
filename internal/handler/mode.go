package handler

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// getMode says how many tracing policies are enforcing, out of how many.
func getMode(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		enforcing, total, err := store.Enforcing(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read policies"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"protect": enforcing, "total": total})
	}
}

// setAllRun is a Set all to Monitoring that is under way, and how it ended.
type setAllRun struct {
	done   chan struct{}
	status int
	answer map[string]any
}

// How long a Set all to Monitoring may take, and how old one that a killed
// Sentinel left unfinished may be for the next Sentinel to carry it out.
const setAllLimit = 10 * time.Minute

// How far ahead of this Sentinel's clock the time in what a killed Sentinel
// left may be: the clocks of two nodes differ by seconds. Further ahead, it
// was written by a clock that was wrong, and how long ago cannot be told.
const setAllClocks = time.Minute

const setAllAction = "PUT /api/mode"

// setMode sets every tracing policy to Monitoring. Protect is not accepted
// here: a policy is made to enforce on its own, at /api/policies/{name}/mode.
//
// Once asked for it is carried out to its end, whether or not the caller
// waits for the answer: this is the switch for when enforcement is what is
// hurting. Asked for again meanwhile, the answer is that of the one under way.
// mark is the file that says one is under way: see FinishSetAll.
func setMode(store *k8s.Store, mark string) http.HandlerFunc {
	var (
		mu      sync.Mutex
		current *setAllRun
	)
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
		if req.Mode != "Monitoring" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Only Monitoring can be set for all policies at once. Set Protect on each policy."})
			return
		}
		a := auditOf(r)
		mu.Lock()
		run := current
		if run != nil {
			mu.Unlock()
			// Its entry is the one that says what was changed.
			a.taken = true
			<-run.done
			writeJSON(w, run.status, run.answer)
			return
		}
		run = &setAllRun{done: make(chan struct{}), status: http.StatusServiceUnavailable, answer: map[string]any{"error": stillChanging}}
		current = run
		mu.Unlock()
		defer func() {
			mu.Lock()
			current = nil
			mu.Unlock()
			close(run.done)
		}()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), setAllLimit)
		defer cancel()
		if a.ctx != nil {
			a.ctx = ctx
		}
		if mark != "" {
			by, _ := json.Marshal(setAllMark{By: usernameFromCtx(r), At: time.Now()})
			if err := os.WriteFile(mark, by, 0o600); err != nil {
				log.Printf("set all to Monitoring: %v", err)
			}
			defer os.Remove(mark)
		}
		a.turn()
		was, now, left, err := stopAll(ctx, store)
		// The fields are policy names: one called detect-secret-access is not
		// a secret.
		if was != nil {
			a.names()
			a.was(was)
			a.now(now)
		}
		if err != nil {
			// The others were switched all the same: the entry lists those,
			// and the answer says what is still in force.
			if was != nil {
				a.didPartOf()
			}
			// By name when the names are known; else what the cluster said,
			// which the entry does not quote.
			var still *k8s.ErrStillEnforcing
			if !errors.As(err, &still) {
				a.cause(err)
			}
			run.status, run.answer = http.StatusInternalServerError, map[string]any{"error": "Not every policy was set to Monitoring. " + err.Error()}
		} else {
			run.status, run.answer = http.StatusOK, map[string]any{"mode": req.Mode, "left": left}
		}
		writeJSON(w, run.status, run.answer)
	}
}

// stopAll sets every tracing policy to Monitoring and says which it changed:
// the ones that were not in Monitoring, less those that still are not. was is
// nil when that could not be read.
func stopAll(ctx context.Context, store *k8s.Store) (was, now map[string]string, left []string, err error) {
	key := func(p k8s.PolicyRecord) string {
		if p.Namespace != "" {
			return p.Namespace + "/" + p.Name
		}
		return p.Name
	}
	was, now = map[string]string{}, map[string]string{}
	if records, err := store.List(ctx); err == nil {
		for _, p := range records {
			if p.Mode != "Monitoring" {
				was[key(p)], now[key(p)] = p.Mode, "Monitoring"
			}
		}
	}
	left, err = store.StopEnforcing(ctx)
	if err != nil {
		records, lerr := store.List(ctx)
		if lerr != nil {
			return nil, nil, left, err
		}
		for _, p := range records {
			if p.Mode != "Monitoring" {
				delete(was, key(p))
				delete(now, key(p))
			}
		}
		return was, now, left, err
	}
	// A temporary policy that could not be removed was set to Monitoring
	// instead, and is a policy in the list from now on: said like the rest.
	for _, key := range left {
		was[key], now[key] = "Protect", "Monitoring"
	}
	return was, now, left, nil
}

// setAllMark is what is kept, in the data directory, of a Set all to
// Monitoring while it is under way.
type setAllMark struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}

// FinishSetAll carries out the Set all to Monitoring that a Sentinel before
// this one was killed in the middle of, and writes how it ended, in the name
// of the account that asked. One that is too old, or dated ahead of the
// clock, is not carried out: the entry says that it was not finished.
//
// Like the one a request starts, it is not cut short when Sentinel is told to
// stop: ctx ending does not end it, and what stops Sentinel waits for it (see
// main). The mark goes when it has ended. A Sentinel that is gone before then
// leaves the mark, and the next one carries on.
func FinishSetAll(ctx context.Context, store *k8s.Store, entries *audit.Store, mark string) {
	data, err := os.ReadFile(mark)
	if err != nil {
		return
	}
	defer os.Remove(mark)
	var m setAllMark
	_ = json.Unmarshal(data, &m)
	spec := auditRoutes[setAllAction]
	e := audit.Entry{User: m.By, Action: spec.action, Kind: spec.kind, Verb: spec.verb, Status: http.StatusOK}
	if age := time.Since(m.At); age > setAllLimit || age < -setAllClocks {
		e.Status, e.Reason = statusNotChanged, "Sentinel was stopped while it set the policies to Monitoring. Not finished: policies can be in Protect still."
		entries.Record(e)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), setAllLimit)
	defer cancel()
	was, now, _, err := stopAll(ctx, store)
	names := make([]string, 0, len(was))
	for name := range was {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		before, after := was[name], now[name]
		e.Changes = append(e.Changes, audit.Change{Path: name, Before: &before, After: &after})
	}
	e.Reason = "Finished after Sentinel was restarted."
	if err != nil {
		e.Status, e.Reason = http.StatusInternalServerError, "Not every policy was set to Monitoring. "+err.Error()
	}
	entries.Record(e)
}
