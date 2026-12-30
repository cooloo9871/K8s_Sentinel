package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// The write an API server's audit log has of its own lease renewal, as a
// cluster of Kubernetes 1.37 sent it at the Metadata level.
func leaseRenewal(user, lease string) string {
	return `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"7c1e","stage":"ResponseComplete",` +
		`"requestURI":"/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/` + lease + `","verb":"update",` +
		`"user":{"username":"` + user + `","groups":["system:authenticated","system:masters"]},"sourceIPs":["127.0.0.1"],` +
		`"userAgent":"kube-apiserver/v1.37.0 (linux/amd64) kubernetes/f54c212",` +
		`"objectRef":{"resource":"leases","namespace":"kube-system","name":"` + lease + `","apiGroup":"coordination.k8s.io","apiVersion":"v1"},` +
		`"responseStatus":{"metadata":{},"code":200}}`
}

func postAuditBatch(h http.Handler, from string, events ...string) int {
	r := httptest.NewRequest(http.MethodPost, "/api/admission-events/webhook/s3cret",
		strings.NewReader(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","metadata":{},"items":[`+strings.Join(events, ",")+`]}`))
	r.RemoteAddr = from
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func apiServersListed(health *k8s.IngestionHealth) map[string]string {
	out := map[string]string{}
	for _, s := range health.Snapshot() {
		if s.Kind == "audit-apiserver" {
			out[s.Name] = s.State
		}
	}
	return out
}

// A batch is from the API server whose own lease renewal is in it: that is
// what lists the API servers on Event Sources, each by itself. All of them
// post from one address here, as they do seen from a pod.
func TestAuditWebhookTellsWhichAPIServerABatchIsFrom(t *testing.T) {
	health := k8s.NewIngestionHealth()
	health.SetAPIServers([]k8s.APIServer{
		{Name: "cp1", Identities: []string{k8s.APIServerIdentity("cp1")}},
		{Name: "cp2", Identities: []string{k8s.APIServerIdentity("cp2")}},
	})
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: "s3cret", Ingestion: health})

	other := leaseRenewal("system:kube-scheduler", "kube-scheduler")
	if code := postAuditBatch(h, "10.89.0.1:40000", other); code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if got := apiServersListed(health); len(got) != 0 {
		t.Errorf("a batch that does not say whose it is: API servers %v, want none listed", got)
	}

	if code := postAuditBatch(h, "10.89.0.1:40000", other, leaseRenewal("system:apiserver", k8s.APIServerIdentity("cp1"))); code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if got := apiServersListed(health); got["cp1"] != "receiving" || got["cp2"] != "none" || len(got) != 2 {
		t.Errorf("after cp1's batch: API servers %v, want cp1 receiving and cp2 none", got)
	}

	if code := postAuditBatch(h, "10.89.0.1:40001", leaseRenewal("system:apiserver", k8s.APIServerIdentity("cp2"))); code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if got := apiServersListed(health); got["cp1"] != "receiving" || got["cp2"] != "receiving" {
		t.Errorf("after cp2's batch: API servers %v, want both receiving", got)
	}
}

// Only the API server writes its own lease as system:apiserver. The same
// lease written by anyone else, or another lease written by it, names no
// sender.
func TestAuditWebhookTakesOnlyTheAPIServersOwnLeaseRenewal(t *testing.T) {
	health := k8s.NewIngestionHealth()
	health.SetAPIServers([]k8s.APIServer{{Name: "cp1", Identities: []string{k8s.APIServerIdentity("cp1")}}})
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: "s3cret", Ingestion: health})

	postAuditBatch(h, "10.89.0.1:40000",
		leaseRenewal("kubernetes-admin", k8s.APIServerIdentity("cp1")),
		strings.Replace(leaseRenewal("system:apiserver", k8s.APIServerIdentity("cp1")), `"namespace":"kube-system"`, `"namespace":"default"`, 1),
		strings.Replace(leaseRenewal("system:apiserver", k8s.APIServerIdentity("cp1")), `"code":200`, `"code":409`, 1),
		leaseRenewal("system:apiserver", "kube-controller-manager"))
	if got := apiServersListed(health); len(got) != 0 {
		t.Errorf("API servers %v, want none listed", got)
	}
}

// An API server deletes the Lease of another that stopped renewing it, as
// system:apiserver too: that is in the deleter's audit log, and is not a
// batch of the one it was the Lease of.
func TestAuditWebhookTakesNoLeaseAnotherAPIServerDeleted(t *testing.T) {
	health := k8s.NewIngestionHealth()
	health.SetAPIServers([]k8s.APIServer{
		{Name: "cp1", Identities: []string{k8s.APIServerIdentity("cp1")}},
		{Name: "cp3", Identities: []string{k8s.APIServerIdentity("cp3")}},
	})
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: "s3cret", Ingestion: health})

	renewal := leaseRenewal("system:apiserver", k8s.APIServerIdentity("cp3"))
	for _, verb := range []string{"delete", "get", "patch"} {
		postAuditBatch(h, "10.89.0.1:40000", leaseRenewal("system:apiserver", k8s.APIServerIdentity("cp1")),
			strings.Replace(renewal, `"verb":"update"`, `"verb":"`+verb+`"`, 1))
		if got := apiServersListed(health); got["cp1"] != "receiving" || got["cp3"] != "none" {
			t.Errorf("cp3's Lease, verb %s, in cp1's batch: API servers %v, want cp1 receiving and cp3 none", verb, got)
		}
	}
	postAuditBatch(h, "10.89.0.1:40001", strings.Replace(renewal, `"verb":"update"`, `"verb":"create"`, 1))
	if got := apiServersListed(health); got["cp3"] != "receiving" {
		t.Errorf("cp3 making its Lease: API servers %v, want cp3 receiving", got)
	}
}

// A request names the one API server it is from. However many it names, no
// more than a few are taken up, and a post without an audit event in it is
// told to be one.
func TestAuditWebhookTakesFewAPIServersOfARequest(t *testing.T) {
	var events, named []int
	h := takeAuditEvents(admission.NewStore(""), func(_ *http.Request, n int, apiServers []string) {
		events, named = append(events, n), append(named, len(apiServers))
	})
	var forged []string
	for i := 0; i < 5000; i++ {
		forged = append(forged, leaseRenewal("system:apiserver", fmt.Sprintf("apiserver-forged%d", i)))
	}
	forged = append(forged, leaseRenewal("system:apiserver", "apiserver-"+strings.Repeat("x", 4000)))
	postAuditBatch(h, "10.89.0.1:40000", forged...)
	postAuditBatch(h, "10.89.0.1:40000")
	if len(events) != 2 || events[0] != 5001 || named[0] != maxAuditAPIServers || events[1] != 0 || named[1] != 0 {
		t.Errorf("events %v naming %v API servers, want 5001 naming %d and 0 naming 0", events, named, maxAuditAPIServers)
	}
}
