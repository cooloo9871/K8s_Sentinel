package handler

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

const (
	// What a change of a tracing policy that was not made through Sentinel is
	// written with: it was made, and no temporary policy covered the moment
	// each node loaded it. A status of success by its number, so that a
	// Sentinel from before this one lists it as an entry of its own.
	statusNotBridged = http.StatusNonAuthoritativeInfo
	// The account of what was not written through Sentinel, as in Created By.
	outsideAccount = "k8s-apply"
)

var outsideActions = map[string][2]string{
	"create": {verbCreate, "Create tracing policy"},
	"update": {verbChange, "Update tracing policy"},
	"delete": {verbDelete, "Delete tracing policy"},
}

// OutsideAudit writes a tracing policy that something other than Sentinel
// made, changed or deleted. It says false when the log does not take the
// entry now: the volume is full, or more was written in a short time than
// the log takes. The change is then offered again.
func OutsideAudit(store *audit.Store) func(k8s.OutsideChange) bool {
	return func(c k8s.OutsideChange) bool {
		if store.Ready() != nil || store.Reserve(outsideAccount, false) != nil {
			return false
		}
		verb := outsideActions[c.Verb]
		e := audit.Entry{
			User:            outsideAccount,
			Action:          verb[1],
			Kind:            kindTracing,
			Verb:            verb[0],
			Namespace:       c.Namespace,
			Name:            c.Name,
			Status:          statusNotBridged,
			Reason:          outsideReason(c),
			ResourceVersion: c.ResourceVersion,
			ChangeID:        c.ID,
			Reserved:        true,
		}
		detail := &auditRec{}
		if c.Before != "" {
			detail.was(audit.Manifest(c.Before))
		}
		if c.After != "" {
			detail.now(audit.Manifest(c.After))
		}
		if c.Verb == "update" && !detail.hasBefore {
			// Changed since Sentinel wrote it, and how it was is not known.
			e.Objects = audit.ObjectsUnread
		} else {
			describeChange(&e, detail, auditKinds[kindTracing])
		}
		store.Record(e)
		return true
	}
}

// outsideReason says what can be known of a change from outside. The cluster
// keeps on an object the name of each client that wrote it, as the client
// gave it; it keeps nothing of who that was, and nothing of a deletion.
func outsideReason(c k8s.OutsideChange) string {
	said := map[string]string{"create": "Made", "update": "Changed", "delete": "Deleted"}[c.Verb] + " outside Sentinel"
	switch {
	case c.Verb == "delete":
		said += ". The cluster does not keep what deleted it."
	case c.Own:
		// Not known to be from outside: the object names Sentinel's client.
		said = "Written by a Sentinel without its mark."
	case c.By != "":
		said += fmt.Sprintf(", last written by %q.", c.By)
	default:
		said += ". The policy does not say what wrote it."
	}
	if c.Owner != nil {
		said += " " + ownerSaid(c.Owner) + " owns it."
	}
	// The entry has the time it is written at. A change that was kept back
	// (see k8s.outsideEntries) was made before that.
	later := ""
	if held := time.Since(c.Until); !c.Until.IsZero() && held >= time.Minute {
		later = " " + howLong(held) + " later"
	}
	switch {
	case c.Times > 1:
		said += fmt.Sprintf(" %d changes in %s, written as one%s.", c.Times, howLong(c.Until.Sub(c.Since)), later)
	case later != "":
		said += " Written" + later + "."
	}
	// Found by reading the policy, not by watching it change: how it is now
	// is known, and not in how many changes it came to be so.
	several := ""
	if c.Verb == "update" && c.Times == 1 {
		several = ": one change or several"
	}
	switch {
	case c.Away:
		said += " Found when Sentinel started" + several + "."
	case c.Gap:
		said += " Found when Sentinel read the policy again" + several + "."
	}
	return said
}

// ownerSaid names what owns a policy: "Argo CD application shop-policies".
func ownerSaid(o *k8s.PolicyOwner) string { return o.Tool + " " + o.Kind + " " + o.Name }

// ownedBy says in the answer and in the entry of a change made through
// Sentinel what owns the policy. The console asks before such a change; a
// change over the API is not asked about, and is not refused either: who
// made it and what was overruled is in the log, beside the entry that
// follows when the owner puts its version back.
func ownedBy(r *http.Request, answer map[string]string, o *k8s.PolicyOwner) map[string]string {
	if o != nil {
		auditOf(r).owner = ownerSaid(o)
		answer["owner"] = ownerSaid(o)
	}
	return answer
}

func howLong(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d s", max(1, int(math.Round(d.Seconds()))))
	}
	return fmt.Sprintf("%d min", int(math.Round(d.Minutes())))
}

// OutsideAudited reports whether the log has a change from outside already:
// written by a Sentinel that was killed before it could keep that it had, or
// by one that runs beside this one.
func OutsideAudited(store *audit.Store) func(id string) bool {
	return func(id string) bool {
		found := false
		q := audit.Query{Users: []string{outsideAccount}, Kinds: []string{kindTracing}, From: time.Now().Add(-24 * time.Hour)}
		store.Each(context.Background(), q, func(e audit.Entry) bool {
			found = e.ChangeID == id
			return !found
		})
		return found
	}
}
