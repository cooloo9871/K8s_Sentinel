package k8s

import (
	"fmt"
	"os"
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
			h.AuditWebhookSender("10.89.0.1:4000"+n[len(n)-1:], 1, []string{APIServerIdentity(n)})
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
		h.AuditWebhookSender("10.89.0.1:40001", 1, nil)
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
				h.AuditWebhookSender("10.89.0.1:40001", 1, []string{APIServerIdentity("cp1")})
			} else {
				h.AuditWebhookSender("10.89.0.1:40001", 1, nil)
			}
		}
	}
	cp1(3 * time.Minute)
	wantStates(t, h, "before", map[string]string{"cp1": "receiving", "cp2": "none!", "cp3": "none!"})

	h.AuditWebhookReceived()
	h.AuditWebhookSender("10.89.0.1:40002", 1, nil)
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
	h.AuditWebhookSender("10.89.0.1:40003", 1, []string{APIServerIdentity("cp1")})
	cp1(5 * time.Minute)
	h.AuditWebhookReceived()
	h.AuditWebhookSender("10.89.0.1:40003", 1, nil)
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
	wantStates(t, h, "cp3 back for a minute", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none"})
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
// each has the two minutes again, and what was known of them is kept. Until it
// is heard again an API server is not receiving, whatever it was before, and
// one that had stopped is raised from when it did.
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
	wantStates(t, again, "a minute after the start", map[string]string{"cp1": "receiving", "cp2": "none", "cp3": "none"})
	posts(again, &clock, 70*time.Second, "cp1")
	wantStates(t, again, "over two minutes after the start", map[string]string{"cp1": "receiving", "cp2": "stopped!", "cp3": "none!"})
	for _, s := range again.Snapshot() {
		if s.Name == "cp2" && (s.LastEventAt != "2026-12-30T10:05:00Z" || s.LastErrorAt != "2026-12-30T10:07:00Z") {
			t.Errorf("cp2 after the restart: last batch %q, raised from %q, want the batch from before it, 10:05, and 10:07", s.LastEventAt, s.LastErrorAt)
		}
		if s.Name == "cp3" && s.LastErrorAt != "2026-12-30T10:32:00Z" {
			t.Errorf("cp3 after the restart: raised from %q, want two minutes after the start, 10:32", s.LastErrorAt)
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
	h.AuditWebhookSender("10.89.0.1:40001", 1, []string{APIServerIdentity("cp1")})
}

// oneRed is three API servers of which the third has no webhook and is raised.
func oneRed(t *testing.T, clock *time.Time) *IngestionHealth {
	t.Helper()
	h := three(t, clock)
	posts(h, clock, 5*time.Minute, "cp1", "cp2")
	wantStates(t, h, "before", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none!"})
	return h
}

// once is one batch on a connection of its own that does not say whose it is.
func once(h *IngestionHealth, port string) {
	h.AuditWebhookReceived()
	h.AuditWebhookSender("10.89.0.1:"+port, 1, nil)
}

// A Sentinel that does not get to run for a quarter of a minute: each API
// server opens a connection for every batch that falls due meanwhile, and
// uses it once. Half of those batches do not say whose they are. They are not
// senders that cannot be told apart: the card that was raised stays raised.
func TestASentinelThatDidNotGetToRun(t *testing.T) {
	for _, stalled := range []time.Duration{15 * time.Second, 25 * time.Second} {
		clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
		h := oneRed(t, &clock)
		h.Tick()
		clock = clock.Add(stalled)
		// What was waiting comes in before the clock is looked at again.
		once(h, "50001")
		once(h, "50002")
		h.AuditWebhookSender("10.89.0.1:50003", 1, []string{APIServerIdentity("cp1")})
		h.Tick()
		clock = clock.Add(2 * time.Second)
		once(h, "50004")
		for _, after := range []time.Duration{70 * time.Second, 10 * time.Minute, time.Hour} {
			for end := clock.Add(after); clock.Before(end); {
				posts(h, &clock, 9*time.Second, "cp1", "cp2")
				clock = clock.Add(-9 * time.Second).Add(time.Second)
				h.Tick()
			}
			wantStates(t, h, stalled.String()+" stalled, "+after.String()+" on", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none!"})
		}
	}
}

// What the hour is for: an API server whose policy leaves the leases out and
// that is written through seldom posts a batch now and then, each on a new
// connection. It is not raised for that. One post with the token that has
// audit events in it and no lease renewal, from anywhere, is the same to
// Sentinel, and takes the cards away for as long.
func TestAnIdleAPIServerWhosePolicyLeavesTheLeasesOut(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := oneRed(t, &clock)
	once(h, "50001")
	posts(h, &clock, 50*time.Second, "cp1", "cp2")
	wantStates(t, h, "a connection that has not had its minute", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none!"})
	posts(h, &clock, 20*time.Second, "cp1", "cp2")
	wantStates(t, h, "after its minute", nil)
	posts(h, &clock, 58*time.Minute, "cp1", "cp2")
	wantStates(t, h, "within the hour", nil)
	posts(h, &clock, 2*time.Minute, "cp1", "cp2")
	wantStates(t, h, "after the hour", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none!"})

	// One that came in while Sentinel did not get to run and went on posting
	// is no batch that was waiting.
	h.Tick()
	clock = clock.Add(20 * time.Second)
	once(h, "50002")
	h.Tick()
	for i := 0; i < 9; i++ {
		posts(h, &clock, 0, "cp1", "cp2")
		clock = clock.Add(10 * time.Second)
		h.Tick()
		once(h, "50002")
	}
	wantStates(t, h, "a connection that goes on without saying", nil)
}

// A post without an audit event in it is no batch of an API server, and says
// nothing of who sends.
func TestAPostWithoutEvents(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := oneRed(t, &clock)
	h.AuditWebhookReceived()
	h.AuditWebhookSender("10.89.0.1:50001", 0, nil)
	posts(h, &clock, 5*time.Minute, "cp1", "cp2")
	wantStates(t, h, "after a post without events", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none!"})
}

// While every API server is heard, a post that does not say whose it is takes
// no card away: it is one of theirs, or of nobody the cards are about.
func TestAStrayPostWhileAllSend(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	posts(h, &clock, 5*time.Minute, "cp1", "cp2", "cp3")
	once(h, "50001")
	all := map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "receiving"}
	for i := 0; i < 30; i++ {
		posts(h, &clock, 10*time.Second, "cp1", "cp2", "cp3")
		wantStates(t, h, "after a stray post", all)
	}
	// And one of them that stops after it is raised.
	posts(h, &clock, 3*time.Minute, "cp1", "cp2")
	wantStates(t, h, "cp3 stopped", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "stopped!"})
}

// A policy that left the leases out is corrected: the API server says whose
// its batches are, and the cards are back within two minutes, not after the
// hour its earlier batches would have counted for.
func TestAPolicyWithoutLeasesThatIsCorrected(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	for i := 0; i < 30; i++ {
		posts(h, &clock, 0, "cp1", "cp2")
		once(h, "50001")
		clock = clock.Add(10 * time.Second)
	}
	wantStates(t, h, "one policy without leases", nil)

	posts(h, &clock, 110*time.Second, "cp1", "cp2", "cp3")
	wantStates(t, h, "corrected", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "receiving"})
	posts(h, &clock, 3*time.Minute, "cp1", "cp2")
	wantStates(t, h, "and then stopped", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "stopped!"})
}

// An API server is receiving only once it is heard: not for having been heard
// before it left the list and came back.
func TestAnAPIServerThatIsListedAgain(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	posts(h, &clock, 5*time.Minute, "cp1", "cp2", "cp3")
	h.SetAPIServers(servers("cp1", "cp2"))
	posts(h, &clock, 30*time.Second, "cp1", "cp2")
	h.SetAPIServers(servers("cp1", "cp2", "cp3")) // back without its webhook
	posts(h, &clock, time.Minute, "cp1", "cp2")
	wantStates(t, h, "back and not heard", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none"})
	posts(h, &clock, 70*time.Second, "cp1", "cp2")
	wantStates(t, h, "back and silent", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "stopped!"})
}

// A round or two in which the API servers cannot be named leaves each as it
// was: a card that was raised is not unraised by it. Longer, and there is the
// one card, since the ones named before may no longer be the ones there are.
func TestAPIServersThatCannotBeNamedForARound(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := oneRed(t, &clock)
	red := map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none!"}
	h.SetAPIServers(nil)
	wantStates(t, h, "not named", red)
	posts(h, &clock, 15*time.Second, "cp1", "cp2")
	h.SetAPIServers(nil)
	wantStates(t, h, "not named for a second round", red)
	posts(h, &clock, 15*time.Second, "cp1", "cp2")
	h.SetAPIServers(servers("cp1", "cp2", "cp3"))
	wantStates(t, h, "named again", red)

	h.SetAPIServers(nil)
	posts(h, &clock, time.Minute, "cp1", "cp2")
	wantStates(t, h, "not named for a minute", nil)
	h.SetAPIServers(servers("cp1", "cp2", "cp3"))
	posts(h, &clock, 0, "cp1", "cp2")
	wantStates(t, h, "named after a minute", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none"})
}

// What whoever has the token can make Sentinel hold has an end, and names
// nobody has take no place from the API servers there are.
func TestWhatIsHeldOfSendersHasAnEnd(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	path := t.TempDir() + "/audit-webhook.json"
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	h.LoadAuditWebhook(path)
	h.SetAPIServers(servers("cp1", "cp2", "cp3"))
	posts(h, &clock, 5*time.Minute, "cp1", "cp2")
	for i := 0; i < 40000; i++ {
		h.AuditWebhookReceived()
		h.AuditWebhookSender(fmt.Sprintf("10.0.%d.%d:4000", i/250, i%250), 1, []string{fmt.Sprintf("apiserver-forged%d", i)})
		if i%400 == 0 {
			posts(h, &clock, 0, "cp1", "cp2")
			clock = clock.Add(time.Second)
		}
	}
	a := &h.apiServers
	if len(a.senders) > maxAuditSenders || len(a.strangers) > maxAuditStrangers || len(a.heard) != 2 || len(a.known) != 3 {
		t.Errorf("held: %d senders, %d strangers, %d heard, %d known; want at most %d and %d, and the 2 and 3 there are",
			len(a.senders), len(a.strangers), len(a.heard), len(a.known), maxAuditSenders, maxAuditStrangers)
	}
	// Nothing is said of the API servers while such names are heard, and
	// what is true of them is said again two minutes after.
	wantStates(t, h, "during the flood", nil)
	posts(h, &clock, 2*time.Minute+10*time.Second, "cp1", "cp2")
	wantStates(t, h, "after the flood", map[string]string{"cp1": "receiving", "cp2": "receiving", "cp3": "none!"})
	if data, _ := os.ReadFile(path); len(data) == 0 || len(data) > 1024 {
		t.Errorf("kept over a restart: %d bytes, want the two API servers only", len(data))
	}
}

// With the cards shown, a post that was refused is still on the page: on the
// card of each API server that is not heard, since it may be why.
func TestARefusedPostBesideTheAPIServers(t *testing.T) {
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	h := three(t, &clock)
	posts(h, &clock, 5*time.Minute, "cp1", "cp2", "cp3")
	posts(h, &clock, time.Minute, "cp1", "cp2")
	h.AuditWebhookRefused(false) // cp3, with a wrong token since 10:05
	posts(h, &clock, 2*time.Minute, "cp1", "cp2")
	for _, s := range h.Snapshot() {
		want := ""
		if s.Name == "cp3" {
			want = "2026-12-30T10:06:00Z"
		}
		if s.Kind == "audit-apiserver" && s.LastRefusedAt != want {
			t.Errorf("%s (%s): last refused %q, want %q", s.Name, s.State, s.LastRefusedAt, want)
		}
	}
}

// The nodes are read when the API servers are first named, when an address is
// on none of those read, when told that what is held may no longer be so, and
// every ten minutes: not on every round.
func TestTheNodesAreNotReadOnEveryRound(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	cluster := []corev1.Node{nodeAt("cp1", "10.0.0.1"), nodeAt("cp2", "10.0.0.2"), nodeAt("worker", "10.0.0.9")}
	reads := 0
	nodes := func() ([]corev1.Node, error) { reads++; return cluster, nil }
	var l apiServerLister
	round := func(stale bool, addresses ...string) []APIServer {
		t.Helper()
		got, err := l.servers(now, []discoveryv1.EndpointSlice{kubernetesSlice(addresses...)}, stale, nodes)
		if err != nil {
			t.Fatal(err)
		}
		now = now.Add(apiServerListEvery)
		return got
	}
	for i := 0; i < 20; i++ {
		if got := round(false, "10.0.0.1", "10.0.0.2"); !reflect.DeepEqual(got, servers("cp1", "cp2")) {
			t.Fatalf("round %d: %+v", i, got)
		}
	}
	if reads != 1 {
		t.Errorf("five minutes of rounds: the nodes were read %d times, want once", reads)
	}

	// A third API server, on a node not read yet.
	cluster = append(cluster, nodeAt("cp3", "10.0.0.3"))
	if got := round(false, "10.0.0.1", "10.0.0.2", "10.0.0.3"); !reflect.DeepEqual(got, servers("cp1", "cp2", "cp3")) || reads != 2 {
		t.Errorf("a new address: %+v after %d reads, want the three after 2", got, reads)
	}

	// The second is replaced by a node of another name at its address. It is
	// known at once where its lease renewal is heard, and within ten minutes
	// where it is not.
	cluster[1] = nodeAt("cp2b", "10.0.0.2")
	for i := 0; i < 4; i++ {
		round(false, "10.0.0.1", "10.0.0.2", "10.0.0.3")
	}
	if got := round(true, "10.0.0.1", "10.0.0.2", "10.0.0.3"); !reflect.DeepEqual(got, servers("cp1", "cp2b", "cp3")) || reads != 3 {
		t.Errorf("a node replaced, told: %+v after %d reads, want cp2b after 3", got, reads)
	}
	cluster[1] = nodeAt("cp2c", "10.0.0.2")
	for i := 0; i < 40; i++ {
		round(false, "10.0.0.1", "10.0.0.2", "10.0.0.3")
	}
	if got := round(false, "10.0.0.1", "10.0.0.2", "10.0.0.3"); !reflect.DeepEqual(got, servers("cp1", "cp2c", "cp3")) || reads != 4 {
		t.Errorf("a node replaced, not told: %+v after %d reads, want cp2c after 4", got, reads)
	}

	// An address on no node, as on a managed cluster: read once a minute, not
	// on every round.
	before := reads
	for i := 0; i < 20; i++ {
		if got := round(true, "172.16.0.7"); got != nil {
			t.Fatalf("an address on no node: %+v", got)
		}
	}
	if reads-before > 6 {
		t.Errorf("five minutes on no node: the nodes were read %d times, want once a minute", reads-before)
	}
}
