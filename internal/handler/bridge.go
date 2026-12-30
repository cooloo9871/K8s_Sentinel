package handler

import (
	"context"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

const (
	// What a change that could not be made ended with: nothing Sentinel was
	// asked was wrong, and nothing was changed.
	statusNotChanged = http.StatusFailedDependency
	// A change that did not end as one should: it was made and no node has
	// said it has it, or it was not followed to its end, or its temporary
	// policy is still in the cluster.
	statusIncomplete = http.StatusMultiStatus
)

// What the entry of a change's end is called: as the request that started it.
var bridgeActions = map[string]string{
	"mode": "Set tracing policy mode",
	"edit": "Update tracing policy",
	// Sentinel reading the list of an image lock again.
	"image-lock": "Update tracing policy",
}

// BridgeAudit writes how a change of a tracing policy ended. The request that
// asked for it has its own entry, written before it was answered; this one is
// written when the change is in force on the nodes, or was given up, which is
// seconds later and can be after a restart of Sentinel. It is in the name of
// the account that asked.
func BridgeAudit(store *audit.Store) func(k8s.BridgeOutcome) {
	return func(o k8s.BridgeOutcome) {
		e := audit.Entry{
			User:      o.By,
			Action:    bridgeActions[o.What],
			Kind:      kindTracing,
			Verb:      verbChange,
			Namespace: o.Namespace,
			Name:      o.Name,
			Status:    http.StatusOK,
			Reason:    sentences(o.Reason, o.Left),
			ChangeID:  o.ID,
		}
		switch {
		case o.Leftover:
			e.User, e.Action, e.Verb = "sentinel", "Remove temporary policy", verbDelete
			if o.Left != "" {
				e.Status = statusIncomplete
			}
		case o.Lost && !o.Changed:
			e.Status = statusIncomplete
		case !o.Changed:
			e.Status = statusNotChanged
		default:
			if len(o.Nodes) == 0 && !o.Unbridged || o.Left != "" || o.Lost {
				e.Status = statusIncomplete
			}
			if was, to := o.Was, o.To; was != to {
				path := "mode"
				if o.What == "image-lock" {
					path = "images"
				}
				e.Changes = []audit.Change{{Path: path, Before: &was, After: &to}}
			}
			if o.Unbridged {
				break
			}
			e.Bridge = &audit.Bridge{
				Seconds:      math.Round(o.Took.Seconds()*10) / 10,
				Nodes:        o.Nodes,
				NotReady:     o.NotReady,
				NotConfirmed: o.NotConfirmed,
			}
		}
		store.Record(e)
	}
}

// sentences joins what an entry says of a change and of what is left of it.
func sentences(reason, left string) string {
	if reason == "" || left == "" {
		return reason + left
	}
	if !strings.HasSuffix(reason, ".") {
		reason += "."
	}
	return reason + " " + left
}

// BridgeAudited reports whether the log says how a change ended: one entry
// says so for each change, also when the Sentinel that wrote it was killed
// before it had removed the temporary policy.
func BridgeAudited(store *audit.Store) func(id string, started time.Time) bool {
	return func(id string, started time.Time) bool {
		if id == "" {
			return false
		}
		found := false
		// The clocks of two Sentinels need not agree to the second.
		q := audit.Query{Kinds: []string{kindTracing}, From: started.Add(-time.Minute)}
		store.Each(context.Background(), q, func(e audit.Entry) bool {
			found = e.ChangeID == id
			return !found
		})
		return found
	}
}
