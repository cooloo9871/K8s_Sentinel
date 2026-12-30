package handler

import (
	"net/http"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// Sentinel's reading of an image lock's list is in the Audit Log: in its own
// name, with the images before and after, and whether the nodes had the new
// list before the lock was written.
func TestARereadOfAnImageLockIsInTheAuditLog(t *testing.T) {
	s := newAuditServer(t)
	write := BridgeAudit(s.log)
	base := k8s.BridgeOutcome{Namespace: "shop", Name: "image-lock-web", By: "sentinel", What: "image-lock",
		Was: "sha256:one", To: "sha256:one, sha256:two", Changed: true}
	bridged, unbridged, gaveUp := base, base, base
	bridged.ID, bridged.Nodes = "c1", []string{"w1"}
	unbridged.Unbridged, unbridged.Reason = true, "Applied without bridge: w1 did not load it."
	gaveUp.ID, gaveUp.Changed, gaveUp.Reason = "c2", false, "w1 did not load the temporary policy within 60 s. The policy was not changed."
	write(bridged)
	write(unbridged)
	write(gaveUp)
	got := s.oldestFirst()
	for i, e := range got {
		if e.User != "sentinel" || e.Action != "Update tracing policy" || e.Namespace != "shop" || e.Name != "image-lock-web" {
			t.Errorf("entry %d: %+v", i, e)
		}
	}
	if e := got[0]; e.Status != http.StatusOK || e.Bridge == nil || len(e.Changes) != 1 || e.Changes[0].Path != "images" ||
		*e.Changes[0].Before != "sha256:one" || *e.Changes[0].After != "sha256:one, sha256:two" {
		t.Errorf("bridged: %+v", e)
	}
	if e := got[1]; e.Status != http.StatusOK || e.Bridge != nil || len(e.Changes) != 1 || e.Reason == "" {
		t.Errorf("without bridge: %+v", e)
	}
	if e := got[2]; e.Status != statusNotChanged || len(e.Changes) != 0 {
		t.Errorf("not changed: %+v", e)
	}
}
