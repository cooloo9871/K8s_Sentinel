package k8s

import (
	"reflect"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The name an API server gives its own Lease, as a cluster of Kubernetes
// 1.37 made with kubeadm had it for the node esapi-control-plane.
func TestAPIServerIdentity(t *testing.T) {
	if got, want := APIServerIdentity("esapi-control-plane"), "apiserver-5i5ubrbkh66dtrhizm3ffifbvi"; got != want {
		t.Errorf("APIServerIdentity = %q, want %q", got, want)
	}
	if got, want := APIServerIdentity("esapi-control-plane2"), "apiserver-6lw5g7q6i352nvspj2kwkktwoa"; got != want {
		t.Errorf("APIServerIdentity = %q, want %q", got, want)
	}
}

func kubernetesSlice(addresses ...string) discoveryv1.EndpointSlice {
	s := discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "kubernetes", Labels: map[string]string{discoveryv1.LabelServiceName: "kubernetes"},
	}}
	for _, a := range addresses {
		s.Endpoints = append(s.Endpoints, discoveryv1.Endpoint{Addresses: []string{a}})
	}
	return s
}

func nodeAt(name, ip string) corev1.Node {
	return corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"kubernetes.io/hostname": name}},
		Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{
			{Type: corev1.NodeInternalIP, Address: ip}, {Type: corev1.NodeHostName, Address: name},
		}},
	}
}

// The API servers of a cluster are the addresses behind the Service
// kubernetes, each named after the node that has the address.
func TestAPIServersOfTheCluster(t *testing.T) {
	nodes := []corev1.Node{nodeAt("cp1", "10.0.0.1"), nodeAt("cp2", "10.0.0.2"), nodeAt("worker", "10.0.0.9")}
	got := apiServersOf([]discoveryv1.EndpointSlice{kubernetesSlice("10.0.0.2", "10.0.0.1")}, nodes)
	want := []APIServer{
		{Name: "cp1", Identities: []string{APIServerIdentity("cp1")}},
		{Name: "cp2", Identities: []string{APIServerIdentity("cp2")}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	// A node that is known to the cluster by its full name, with a host that
	// may be named by the short one: either is its API server's.
	long := nodeAt("cp1.example.internal", "10.0.0.1")
	long.Labels["kubernetes.io/hostname"] = "cp1"
	got = apiServersOf([]discoveryv1.EndpointSlice{kubernetesSlice("10.0.0.1")}, []corev1.Node{long})
	want = []APIServer{{Name: "cp1.example.internal", Identities: []string{
		APIServerIdentity("cp1.example.internal"), APIServerIdentity("cp1"),
	}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	// Two address families: one API server, not two.
	dual := nodeAt("cp1", "10.0.0.1")
	dual.Status.Addresses = append(dual.Status.Addresses, corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: "fd00::1"})
	if got := apiServersOf([]discoveryv1.EndpointSlice{kubernetesSlice("10.0.0.1"), kubernetesSlice("fd00::1")}, []corev1.Node{dual}); len(got) != 1 {
		t.Errorf("two address families: got %+v, want one API server", got)
	}
}

// Where an API server is on no node of the cluster, as on a managed cluster,
// the API servers cannot be named, and none is.
func TestAPIServersThatAreOnNoNode(t *testing.T) {
	nodes := []corev1.Node{nodeAt("cp1", "10.0.0.1"), nodeAt("worker", "10.0.0.9")}
	if got := apiServersOf([]discoveryv1.EndpointSlice{kubernetesSlice("10.0.0.1", "172.16.0.7")}, nodes); got != nil {
		t.Errorf("one API server on no node: got %+v, want none", got)
	}
	if got := apiServersOf(nil, nodes); got != nil {
		t.Errorf("no addresses: got %+v, want none", got)
	}
}

// three is a cluster of three API servers, with Sentinel started at the time
// of the clock.
func three(t *testing.T, clock *time.Time) *IngestionHealth {
	t.Helper()
	h := NewIngestionHealth()
	h.now = fixedClock(clock)
	h.LoadAuditWebhook(t.TempDir() + "/audit-webhook.json")
	h.SetAPIServers(servers("cp1", "cp2", "cp3"))
	return h
}

func servers(names ...string) []APIServer {
	var out []APIServer
	for _, n := range names {
		out = append(out, APIServer{Name: n, Identities: []string{APIServerIdentity(n)}})
	}
	return out
}

// posts has each of the API servers post a batch with its own lease renewal in
// it every ten seconds, for as long as given, and leaves the clock at the end.
func posts(h *IngestionHealth, clock *time.Time, d time.Duration, names ...string) {
	for end := clock.Add(d); ; *clock = clock.Add(10 * time.Second) {
		for _, n := range names {
			h.AuditWebhookReceived()
			h.AuditWebhookSender("10.89.0.1:4000"+n[len(n)-1:], []string{APIServerIdentity(n)})
		}
		if !clock.Before(end) {
			return
		}
	}
}

// apiServerStates is the API servers as Event Sources lists them, by name:
// the state, and "!" where it is one to raise.
func apiServerStates(h *IngestionHealth) map[string]string {
	out := map[string]string{}
	for _, s := range h.Snapshot() {
		if s.Kind != "audit-apiserver" {
			continue
		}
		out[s.Name] = s.State
		if s.LastError != "" {
			out[s.Name] += "!"
		}
	}
	return out
}

func wantStates(t *testing.T, h *IngestionHealth, when string, want map[string]string) {
	t.Helper()
	got := apiServerStates(h)
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: API servers %v, want %v", when, got, want)
	}
}

// Every API server whose batches arrive is listed as receiving, each with
// when its last one came, and the one card for them all is not there beside
// them.
func TestAPIServersThatAllSend(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	posts(h, &clock, 10*time.Minute, "cp1", "cp2", "cp3")

	wantStates(t, h, "all sending", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "receiving"})
	if s, ok := webhookState(h); ok {
		t.Errorf("the API servers are listed, and so is the one card for them all: %+v", s)
	}
	for _, s := range h.Snapshot() {
		if s.Kind == "audit-apiserver" && (!s.Connected || s.LastEventAt != "2026-12-30T10:10:00Z") {
			t.Errorf("%s: connected %v, last batch %q, want connected and 10:10", s.Name, s.Connected, s.LastEventAt)
		}
	}
}

// The case this is for: three API servers, the audit webhook set up on the
// first only. The other two are raised, once they have had the time in which
// one that sends would have been heard.
func TestAPIServersOfWhichOneSends(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	posts(h, &clock, time.Minute, "cp1")
	wantStates(t, h, "a minute after the start", map[string]string{"cp1": "receiving", "cp2": "none", "cp3": "none"})

	posts(h, &clock, 2*time.Minute, "cp1")
	wantStates(t, h, "three minutes after the start", map[string]string{"cp1": "receiving", "cp2": "none!", "cp3": "none!"})
	for _, s := range h.Snapshot() {
		if s.Name == "cp2" && (s.Connected || s.LastEventAt != "" || s.LastErrorAt != "2026-12-30T10:02:00Z") {
			t.Errorf("cp2: %+v, want not connected, no last batch, raised from 10:02", s)
		}
	}

	// The webhook is set up on the second: it is heard and no longer raised.
	posts(h, &clock, time.Minute, "cp1", "cp2")
	wantStates(t, h, "the second set up", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none!"})
}

// An API server that was sending and no longer does is stopped, with the time
// of its last batch. After a day it is one that sends nothing, and still
// raised: the others send.
func TestAnAPIServerThatStopsSending(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	posts(h, &clock, 5*time.Minute, "cp1", "cp2", "cp3")
	posts(h, &clock, 110*time.Second, "cp1", "cp2")
	wantStates(t, h, "under two minutes quiet", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "receiving"})

	posts(h, &clock, 20*time.Second, "cp1", "cp2")
	wantStates(t, h, "over two minutes quiet", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "stopped!"})
	for _, s := range h.Snapshot() {
		if s.Name == "cp3" && (s.Connected || s.LastEventAt != "2026-12-30T10:05:00Z" || s.LastErrorAt != "2026-12-30T10:07:00Z") {
			t.Errorf("cp3: %+v, want not connected, last batch 10:05, raised from 10:07", s)
		}
	}

	posts(h, &clock, 24*time.Hour, "cp1", "cp2")
	wantStates(t, h, "a day later", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none!"})
}

// Batches that do not say whose they are, as with an audit policy that leaves
// the leases out, tell no API server apart: the one card stays, as before.
func TestAPIServersThatCannotBeToldApart(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	for i := 0; i < 60; i++ {
		h.AuditWebhookReceived()
		h.AuditWebhookSender("10.89.0.1:40001", nil)
		clock = clock.Add(10 * time.Second)
	}
	wantStates(t, h, "no batch says whose it is", nil)
	if s, ok := webhookState(h); !ok || s.State != "receiving" {
		t.Errorf("the one card: shown=%v %+v, want receiving", ok, s)
	}
}

// One API server's policy records its lease and another's does not: the
// second posts on a connection of its own, from the same address as the
// others, and never says whose its batches are. Nothing is said of any API
// server while such a sender is about.
func TestASenderThatCannotBeToldApartBesideOnesThatCan(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	h.SetAPIServers(servers("cp1", "cp2", "cp3"))
	// cp1 on one connection, with its lease renewal in every other batch.
	cp1 := func(d time.Duration) {
		for end := clock.Add(d); clock.Before(end); clock = clock.Add(5 * time.Second) {
			h.AuditWebhookReceived()
			if clock.Second()%10 == 0 {
				h.AuditWebhookSender("10.89.0.1:40001", []string{APIServerIdentity("cp1")})
			} else {
				h.AuditWebhookSender("10.89.0.1:40001", nil)
			}
		}
	}
	cp1(3 * time.Minute)
	wantStates(t, h, "before", map[string]string{"cp1": "receiving", "cp2": "none!", "cp3": "none!"})

	h.AuditWebhookReceived()
	h.AuditWebhookSender("10.89.0.1:40002", nil)
	cp1(30 * time.Second)
	wantStates(t, h, "a batch on a connection that has not had its minute", map[string]string{"cp1": "receiving", "cp2": "none!", "cp3": "none!"})

	cp1(time.Minute)
	wantStates(t, h, "a connection that has not said whose it is", nil)
	if s, ok := webhookState(h); !ok || s.State != "receiving" {
		t.Errorf("the one card: shown=%v %+v, want receiving", ok, s)
	}

	// An hour after the last such batch the API servers are listed again.
	cp1(time.Hour)
	wantStates(t, h, "an hour later", map[string]string{"cp1": "receiving", "cp2": "none!", "cp3": "none!"})

	// A connection that said whose it is, was closed, and whose address
	// another sender now has: that one has said nothing yet.
	h.AuditWebhookSender("10.89.0.1:40003", []string{APIServerIdentity("cp1")})
	cp1(5 * time.Minute)
	h.AuditWebhookReceived()
	h.AuditWebhookSender("10.89.0.1:40003", nil)
	cp1(2 * time.Minute)
	wantStates(t, h, "an address taken over by a sender that does not say", nil)
}

// A lease renewal of an API server the cluster does not list, as where the
// hosts are not named as their nodes are: whose it is cannot be said, so
// nothing is said of the others either.
func TestAnAPIServerThatIsNotAmongThoseListed(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	posts(h, &clock, 5*time.Minute, "cp1", "another-host")
	wantStates(t, h, "a sender that is not listed", nil)
	if s, ok := webhookState(h); !ok || s.State != "receiving" {
		t.Errorf("the one card: shown=%v %+v, want receiving", ok, s)
	}
	// It is gone: two minutes later the ones that are listed are told apart.
	posts(h, &clock, 2*time.Minute+10*time.Second, "cp1")
	wantStates(t, h, "after it", map[string]string{"cp1": "receiving", "cp2": "none!", "cp3": "none!"})
}

// Where the cluster's API servers cannot be listed there is the one card.
func TestAPIServersThatCannotBeListed(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	h.SetAPIServers(nil)
	posts(h, &clock, 5*time.Minute, "cp1")
	wantStates(t, h, "not listed", nil)
	if s, ok := webhookState(h); !ok || s.State != "receiving" {
		t.Errorf("the one card: shown=%v %+v, want receiving", ok, s)
	}
}

// An API server that is taken away leaves no card behind, one that is added
// has the time to be heard before it is raised, and one that was down for
// long is not raised for the time it was down.
func TestAPIServersThatComeAndGo(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	posts(h, &clock, 5*time.Minute, "cp1", "cp2", "cp3")

	// cp3 goes down: the cluster no longer lists it.
	h.SetAPIServers(servers("cp1", "cp2"))
	posts(h, &clock, 10*time.Second, "cp1", "cp2")
	wantStates(t, h, "cp3 just down", map[string]string{"cp1": "receiving", "cp2": "receiving"})
	posts(h, &clock, 30*time.Minute, "cp1", "cp2")
	wantStates(t, h, "cp3 down", map[string]string{"cp1": "receiving", "cp2": "receiving"})

	// It is back, and its first batch has not come yet.
	h.SetAPIServers(servers("cp1", "cp2", "cp3"))
	posts(h, &clock, time.Minute, "cp1", "cp2")
	wantStates(t, h, "cp3 back for a minute", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "receiving"})
	posts(h, &clock, time.Minute, "cp1", "cp2", "cp3")
	wantStates(t, h, "cp3 sending again", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "receiving"})

	// A fifth is heard before the cluster lists it: it is not yet a sender
	// that nobody knows.
	posts(h, &clock, 20*time.Second, "cp1", "cp2", "cp3", "cp5")
	wantStates(t, h, "cp5 heard and not yet listed", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "receiving"})
	h.SetAPIServers(servers("cp1", "cp2", "cp3", "cp5"))
	posts(h, &clock, time.Minute, "cp1", "cp2", "cp3", "cp5")
	wantStates(t, h, "cp5 listed", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "receiving", "cp5": "receiving"})
	h.SetAPIServers(servers("cp1", "cp2", "cp3"))
	posts(h, &clock, 3*time.Minute, "cp1", "cp2", "cp3")

	// A fourth joins, with no webhook set up.
	h.SetAPIServers(servers("cp1", "cp2", "cp3", "cp4"))
	posts(h, &clock, time.Minute, "cp1", "cp2", "cp3")
	wantStates(t, h, "cp4 for a minute", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "receiving", "cp4": "none"})
	posts(h, &clock, 70*time.Second, "cp1", "cp2", "cp3")
	wantStates(t, h, "cp4 for over two minutes", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "receiving", "cp4": "none!"})
}

// Sentinel's own time down is not an API server's silence: after a start
// each has the two minutes again, and what was known of them is kept.
func TestAPIServersOverARestart(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	path := t.TempDir() + "/audit-webhook.json"
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	h.LoadAuditWebhook(path)
	h.SetAPIServers(servers("cp1", "cp2", "cp3"))
	posts(h, &clock, 5*time.Minute, "cp1", "cp2")
	posts(h, &clock, 5*time.Minute, "cp1") // cp2 stops at 10:05
	wantStates(t, h, "before the restart", map[string]string{"cp1": "receiving", "cp2": "stopped!", "cp3": "none!"})

	clock = clock.Add(20 * time.Minute)
	again := NewIngestionHealth()
	again.now = fixedClock(&clock)
	again.LoadAuditWebhook(path)
	again.SetAPIServers(servers("cp1", "cp2", "cp3"))
	wantStates(t, again, "at the start, before any batch", nil)
	if s, ok := webhookState(again); !ok || s.State != "receiving" {
		t.Errorf("at the start: shown=%v %+v, want the one card, receiving", ok, s)
	}

	posts(again, &clock, time.Minute, "cp1")
	wantStates(t, again, "a minute after the start", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none"})
	posts(again, &clock, 70*time.Second, "cp1")
	wantStates(t, again, "over two minutes after the start", map[string]string{"cp1": "receiving", "cp2": "stopped!", "cp3": "none!"})
	for _, s := range again.Snapshot() {
		if s.Name == "cp2" && s.LastEventAt != "2026-12-30T10:05:00Z" {
			t.Errorf("cp2 after the restart: last batch %q, want the one from before it, 10:05", s.LastEventAt)
		}
	}
}

// Where forwarders deliver the audit log they are the source, as before.
func TestAPIServersBesideForwarders(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	for end := clock.Add(5 * time.Minute); clock.Before(end); {
		h.AuditHeard("cp1", "2026-12-30T10:00:00Z", 0)
		posts(h, &clock, 10*time.Second, "cp1")
	}
	wantStates(t, h, "beside forwarders", nil)
	if s, ok := webhookState(h); !ok || s.State != "receiving" {
		t.Errorf("the one card beside forwarders: shown=%v %+v, want receiving", ok, s)
	}
}

// When no batch gets in at all, it is the audit log that is refused or has
// stopped, said once and not for each API server.
func TestAPIServersWhenNothingGetsIn(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	posts(h, &clock, 5*time.Minute, "cp1", "cp2", "cp3")
	clock = clock.Add(6 * time.Minute)
	wantStates(t, h, "all stopped", nil)
	if s, ok := webhookState(h); !ok || s.State != "stopped" {
		t.Errorf("the one card: shown=%v %+v, want stopped", ok, s)
	}
}

func TestAPIServersOnANilReceiver(t *testing.T) {
	var h *IngestionHealth
	h.SetAPIServers(servers("cp1"))
	h.AuditWebhookSender("10.89.0.1:40001", []string{APIServerIdentity("cp1")})
}
