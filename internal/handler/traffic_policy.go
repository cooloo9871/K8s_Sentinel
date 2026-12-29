package handler

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// How far back a proposal may look. The history keeps a week at most.
var proposalRanges = map[string]time.Duration{
	"24h": 24 * time.Hour,
	"3d":  3 * 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

// How long one proposal may read the history for. A week of full hours takes
// about half of it on the half core Sentinel is given.
const proposalTimeout = 90 * time.Second

// proposing admits one proposal at a time. Reading a week of history is the
// heaviest thing an account can ask for, and two at once would take the
// memory and the processor from everything else.
var proposing = make(chan struct{}, 1)

// refuseWithoutHubble answers for a cluster whose flows are not Cilium's.
func refuseWithoutHubble(w http.ResponseWriter, r *http.Request, store *k8s.Store) bool {
	if store.DetectCilium(r.Context()) {
		return false
	}
	writeError(w, http.StatusUnprocessableEntity, k8s.ErrFlowsNotFromHubble.Error())
	return true
}

// proposalWorkloads lists the workloads of a namespace a policy can be
// proposed for.
func proposalWorkloads(store *k8s.Store) http.HandlerFunc {
	list := listWorkloads(store)
	return func(w http.ResponseWriter, r *http.Request) {
		// The namespace first: an account is not told what a cluster it may
		// not ask about runs on.
		if ns := r.URL.Query().Get("namespace"); ns != "" && refuseOutside(w, r, ns) {
			return
		}
		if !refuseWithoutHubble(w, r, store) {
			list(w, r)
		}
	}
}

// proposeNetworkPolicy answers with the rules that would allow what one
// workload was seen to do. It changes nothing: what comes of it is applied
// through the network policy form like any other policy.
//
// An account limited to namespaces asks for a workload in one of them. The
// other end of its traffic is often elsewhere, and of a namespace the account
// may not see it is told only that there is traffic with other namespaces:
// no pod, workload, label, address or policy of it.
func proposeNetworkPolicy(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		namespace, kind, name := q.Get("namespace"), q.Get("kind"), q.Get("name")
		span, ok := proposalRanges[q.Get("range")]
		if !ok {
			writeError(w, http.StatusBadRequest, "range must be one of 24h, 3d, 7d")
			return
		}
		if namespace == "" || name == "" {
			writeError(w, http.StatusBadRequest, "namespace and name are required")
			return
		}
		if refuseOutside(w, r, namespace) || refuseWithoutHubble(w, r, store) {
			return
		}
		select {
		case proposing <- struct{}{}:
			defer func() { <-proposing }()
		default:
			writeError(w, http.StatusTooManyRequests, "Another proposal is being worked out. Try again in a moment.")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), proposalTimeout)
		defer cancel()
		res, err := store.ProposeNetworkPolicy(ctx, namespace, kind, name, span, scopeOf(r).allows)
		switch {
		case errors.Is(err, k8s.ErrWorkloadNotFound):
			writeError(w, http.StatusNotFound, "no such Deployment, StatefulSet or DaemonSet")
		case errors.Is(err, k8s.ErrHostNetworkWorkload), errors.Is(err, k8s.ErrNoStableSelector),
			errors.Is(err, k8s.ErrTooManyPeers), errors.Is(err, k8s.ErrFlowsNotFromHubble):
			writeError(w, http.StatusUnprocessableEntity, err.Error())
		case errors.Is(err, k8s.ErrProposalTooSlow):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		case err != nil:
			writeError(w, http.StatusInternalServerError, err.Error())
		default:
			writeJSON(w, http.StatusOK, res)
		}
	}
}
