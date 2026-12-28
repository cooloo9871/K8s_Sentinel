package handler

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// How far back a proposal may look. The history keeps a week at most.
var proposalRanges = map[string]time.Duration{
	"24h": 24 * time.Hour,
	"3d":  3 * 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

// proposeNetworkPolicy answers with the rules that would allow what one
// workload was seen to do. It changes nothing: what comes of it is applied
// through the network policy form like any other policy.
//
// An account limited to namespaces asks for a workload in one of them. The
// other end of its traffic is often elsewhere, and of a namespace the account
// may not see it is told only that there is traffic with other namespaces:
// no pod, workload, label or policy of it.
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
		if refuseOutside(w, r, namespace) {
			return
		}
		scope := scopeOf(r)
		res, err := store.ProposeNetworkPolicy(r.Context(), namespace, kind, name, span, scope.allows)
		switch {
		case errors.Is(err, k8s.ErrWorkloadNotFound):
			writeError(w, http.StatusNotFound, "no such Deployment, StatefulSet or DaemonSet")
			return
		case errors.Is(err, k8s.ErrHostNetworkWorkload), errors.Is(err, k8s.ErrNoStableSelector):
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		case err != nil:
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		// A denial is blamed on policies by name alone, and they may be of the
		// other end's namespace or of the cluster. A limited account is told
		// the name of one it can see on this workload, and no other.
		if !scope.cluster() {
			seen := map[string]bool{}
			for _, p := range res.Policies {
				seen[p.Name] = true
			}
			for i := range res.Rows {
				var kept []string
				for _, n := range strings.Split(res.Rows[i].DeniedBy, ", ") {
					if seen[n] {
						kept = append(kept, n)
					}
				}
				res.Rows[i].DeniedBy = strings.Join(kept, ", ")
			}
		}
		writeJSON(w, http.StatusOK, res)
	}
}
