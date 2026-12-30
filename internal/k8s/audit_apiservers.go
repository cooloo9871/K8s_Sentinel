package k8s

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Which API server a batch of audit events came from is not in the address
// it came from: seen from a pod, every API server of a cluster can have the
// same one. It is in the batch. An API server renews a Lease of its own in
// kube-system every ten seconds, over its loopback, so only its own audit log
// has that write, and the Lease is named after the host it runs on.

// APIServer is one API server of the cluster: the node it runs on, and the
// names its own Lease may have.
type APIServer struct {
	Name       string
	Identities []string
}

// APIServerIdentity is the name of the Lease that the API server on a host of
// this name keeps for itself, as k8s.io/apiserver makes it.
func APIServerIdentity(hostname string) string {
	var data []byte
	for _, part := range []string{hostname, "kube-apiserver"} {
		data = binary.BigEndian.AppendUint16(data, uint16(len(part)))
		data = append(data, part...)
	}
	hash := sha256.Sum256(data)
	return "apiserver-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(hash[:16]))
}

// apiServersOf names the cluster's API servers: the addresses behind the
// Service kubernetes, each after the node that has it. It gives none where
// one of them is on no node, as on a managed cluster: then they cannot all be
// named, and to list some would be to say the rest do not exist.
func apiServersOf(slices []discoveryv1.EndpointSlice, nodes []corev1.Node) []APIServer {
	byAddress := map[string]*corev1.Node{}
	for i := range nodes {
		for _, a := range nodes[i].Status.Addresses {
			if a.Type == corev1.NodeInternalIP || a.Type == corev1.NodeExternalIP {
				byAddress[a.Address] = &nodes[i]
			}
		}
	}
	found := map[string]APIServer{}
	for _, slice := range slices {
		for _, ep := range slice.Endpoints {
			for _, address := range ep.Addresses {
				node := byAddress[address]
				if node == nil {
					return nil
				}
				found[node.Name] = APIServer{Name: node.Name, Identities: nodeIdentities(node)}
			}
		}
	}
	var out []APIServer
	for _, s := range found {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// nodeIdentities is the names the Lease of a node's API server may have. The
// host is usually named as the node is, and where it is not, by the node's
// hostname label or address, in full or up to the first dot.
func nodeIdentities(node *corev1.Node) []string {
	hosts := []string{node.Name, node.Labels[corev1.LabelHostname]}
	for _, a := range node.Status.Addresses {
		if a.Type == corev1.NodeHostName {
			hosts = append(hosts, a.Address)
		}
	}
	var out []string
	seen := map[string]bool{"": true}
	for _, host := range hosts {
		short, _, _ := strings.Cut(host, ".")
		for _, h := range []string{host, short} {
			if !seen[h] {
				seen[h] = true
				out = append(out, APIServerIdentity(h))
			}
		}
	}
	return out
}

// apiServerLister names the cluster's API servers round after round, and asks
// for the nodes only when it has to: on a large cluster they are much to read
// for the few addresses it is about.
type apiServerLister struct {
	nodes  []corev1.Node
	readAt time.Time
}

// servers is apiServersOf with the nodes as they were last read. They are read
// again now and then, since a node that was replaced by one of another name
// can have kept its address, and sooner when an address is on none of them or
// stale says that what is held may no longer be so.
func (l *apiServerLister) servers(now time.Time, slices []discoveryv1.EndpointSlice, stale bool, nodes func() ([]corev1.Node, error)) ([]APIServer, error) {
	out := apiServersOf(slices, l.nodes)
	age := now.Sub(l.readAt)
	if !l.readAt.IsZero() && age < apiServerNodesEvery && (age < apiServerNodesRetry || out != nil && !stale) {
		return out, nil
	}
	read, err := nodes()
	if err != nil {
		return nil, err
	}
	// Only the nodes an API server is on are kept, and of them what names
	// one.
	at := map[string]bool{}
	for _, slice := range slices {
		for _, ep := range slice.Endpoints {
			for _, address := range ep.Addresses {
				at[address] = true
			}
		}
	}
	l.nodes, l.readAt = nil, now
	for _, node := range read {
		for _, a := range node.Status.Addresses {
			if at[a.Address] {
				kept := corev1.Node{}
				kept.Name, kept.Status.Addresses = node.Name, node.Status.Addresses
				kept.Labels = map[string]string{corev1.LabelHostname: node.Labels[corev1.LabelHostname]}
				l.nodes = append(l.nodes, kept)
				break
			}
		}
	}
	return apiServersOf(slices, l.nodes), nil
}

// StartAPIServerWatch keeps the list of the cluster's API servers that the
// Event Sources page shows the audit log of, and the time by which a Sentinel
// that did not get to run is known.
func (s *Store) StartAPIServerWatch(ctx context.Context) {
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				s.ingestion.Tick()
			}
		}
	}()
	go func() {
		tick := time.NewTicker(apiServerListEvery)
		defer tick.Stop()
		var lister apiServerLister
		for {
			slices, err := s.typed.DiscoveryV1().EndpointSlices("default").List(ctx, metav1.ListOptions{
				LabelSelector: discoveryv1.LabelServiceName + "=kubernetes", ResourceVersion: fromCache.ResourceVersion,
			})
			if err == nil {
				// What could not be read is not a cluster without API servers:
				// the list stays as it was.
				servers, err := lister.servers(time.Now(), slices.Items, s.ingestion.APIServerUnnamed(), func() ([]corev1.Node, error) {
					nodes, err := s.typed.CoreV1().Nodes().List(ctx, fromCache)
					if err != nil {
						return nil, err
					}
					return nodes.Items, nil
				})
				if err == nil {
					s.ingestion.SetAPIServers(servers)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}

const (
	apiServerListEvery = 15 * time.Second
	// How long the nodes that were read are taken to be the nodes there are,
	// and how long at least although something says they may not be.
	apiServerNodesEvery = 10 * time.Minute
	apiServerNodesRetry = time.Minute
	// An API server renews its Lease every ten seconds and holds a batch for
	// thirty at most unless it is told otherwise (five, as Sentinel's
	// documentation sets it): its own batches are forty seconds apart at
	// most, and this is three times that.
	apiServerQuiet = 2 * time.Minute
	// The API servers that were last named are still shown this long while
	// they cannot be named, and are after it as they were before.
	apiServerUnnamedFor = time.Minute
	// A lease renewal of an API server that is not listed is of one that
	// cannot be named once the list has had the time to take it up.
	strangerAfter = 2 * apiServerListEvery
	// A connection has this long to say whose its batches are before it is
	// of a sender that cannot be told apart, and is taken for one for this
	// long after its last batch: an API server whose policy leaves the
	// leases out posts only when something is written through it.
	senderUnknownAfter = time.Minute
	senderUnknownFor   = time.Hour
	// A Sentinel whose clock was not looked at for this long did not get to
	// run. What was sent to it meanwhile comes in when it runs again and for
	// this long after, on connections the API servers opened for it alone.
	stallAfter  = 3 * time.Second
	stallSettle = 10 * time.Second
	// What is held of senders, of lease names nobody is listed by, and of
	// stalls: whoever has the token can open any number of connections and
	// name any lease.
	maxAuditSenders   = 256
	maxAuditStrangers = 64
	maxStalls         = 8
	maxSavedServers   = 1024
)

// apiServerSources is what is known of the API servers and of who sends.
type apiServerSources struct {
	// The cluster's API servers as they were last named, and since when each
	// is listed.
	listed map[string]listedAPIServer
	// Since when they cannot be named, if they cannot.
	unnamedSince time.Time
	// Every identity that was listed, and when last: a lease renewal of one
	// that just went is not of a sender nobody knows.
	known map[string]time.Time
	// When a batch last had the lease renewal of each known identity in it.
	// Of no other: a name anyone made up takes no place here.
	heard map[string]time.Time
	// The identities heard that were never listed: one that has just started
	// is heard before the list has it.
	strangers map[string]stranger
	// When there was last no room for another of them.
	strangersFullAt time.Time
	// The connections batches come on, by the address of their far end, and
	// whether each has said whose it is.
	senders map[string]*auditSender
	// The last batch of a sender that never said and is no longer held.
	unknownAt time.Time
	// When every listed API server was last heard at once.
	allHeardAt time.Time
	// When Sentinel's clock was last looked at, and the times it did not
	// get to run.
	tickAt time.Time
	stalls []stall
}

type listedAPIServer struct {
	identities []string
	since      time.Time
}

type stranger struct{ since, at time.Time }

type stall struct{ from, to time.Time }

type auditSender struct {
	identified bool
	// Its first and its last batch.
	first, at time.Time
}

// Tick is called every second. That it was not is how a Sentinel that did not
// get to run is told from one nobody sent to.
func (h *IngestionHealth) Tick() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	a := &h.apiServers
	if !a.tickAt.IsZero() && now.Sub(a.tickAt) >= stallAfter {
		if len(a.stalls) >= maxStalls {
			a.stalls = a.stalls[1:]
		}
		a.stalls = append(a.stalls, stall{a.tickAt, now})
	}
	a.tickAt = now
}

// unknown is whether a connection is of a sender that cannot be told apart:
// it never said whose its batches are and has had the time to. Not one that
// came and went as Sentinel began to run again after it did not: an API
// server opens one for each batch that falls due meanwhile, and uses it once.
func (a *apiServerSources) unknown(s *auditSender, now time.Time) bool {
	if s.identified || now.Sub(s.first) < senderUnknownAfter {
		return false
	}
	if s.at.Sub(s.first) < senderUnknownAfter {
		for _, st := range a.stalls {
			if !s.first.Before(st.from) && s.first.Before(st.to.Add(stallSettle)) {
				return false
			}
		}
	}
	return true
}

// forget drops a connection, and keeps of it that a sender did not say.
func (a *apiServerSources) forget(address string, now time.Time) {
	// One too young to be known for either is taken for one that would not
	// have said.
	if s := a.senders[address]; !s.identified && (a.unknown(s, now) || now.Sub(s.first) < senderUnknownAfter) && s.at.After(a.unknownAt) {
		a.unknownAt = s.at
	}
	delete(a.senders, address)
}

// last is when an API server was last heard.
func (a *apiServerSources) last(s listedAPIServer) time.Time {
	var last time.Time
	for _, id := range s.identities {
		if a.heard[id].After(last) {
			last = a.heard[id]
		}
	}
	return last
}

// SetAPIServers takes the cluster's API servers as they are now, or none
// where they cannot be named. One that is new, or back, is listed from now.
func (h *IngestionHealth) SetAPIServers(servers []APIServer) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	a := &h.apiServers
	if len(servers) == 0 {
		// Not a cluster whose API servers are gone: one round, or a few, in
		// which they could not be named leaves each as it was.
		if a.unnamedSince.IsZero() {
			a.unnamedSince = now
		}
		return
	}
	was := a.listed
	if !a.unnamedSince.IsZero() && now.Sub(a.unnamedSince) >= apiServerUnnamedFor {
		was = nil
	}
	a.unnamedSince = time.Time{}
	a.listed = make(map[string]listedAPIServer, len(servers))
	if a.known == nil {
		a.known, a.heard = map[string]time.Time{}, map[string]time.Time{}
	}
	for _, s := range servers {
		since := now
		if old, ok := was[s.Name]; ok {
			since = old.since
		}
		a.listed[s.Name] = listedAPIServer{identities: s.Identities, since: since}
		for _, id := range s.Identities {
			a.known[id] = now
			if st, ok := a.strangers[id]; ok {
				a.heard[id] = st.at
				delete(a.strangers, id)
			}
		}
	}
	for id, at := range a.known {
		if now.Sub(at) >= webhookQuietAfter {
			delete(a.known, id)
			delete(a.heard, id)
		}
	}
}

// APIServerUnnamed is whether the API servers may not be as they were last
// named: they could not be, or a lease renewal is heard of one that is not
// among them.
func (h *IngestionHealth) APIServerUnnamed() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	a := &h.apiServers
	if !a.unnamedSince.IsZero() || now.Sub(a.strangersFullAt) < apiServerQuiet {
		return true
	}
	for _, st := range a.strangers {
		if now.Sub(st.at) < apiServerQuiet {
			return true
		}
	}
	return false
}

// AuditWebhookSender records the connection a batch came on, as the address
// and port of its far end, how many audit events the batch had, and the API
// servers whose own lease renewal was among them, which is none for most
// batches. A post without an audit event is no batch and says nothing.
func (h *IngestionHealth) AuditWebhookSender(address string, events int, identities []string) {
	if h == nil || events == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	a := &h.apiServers
	if a.senders == nil {
		a.senders = map[string]*auditSender{}
	}
	if a.heard == nil {
		a.known, a.heard = map[string]time.Time{}, map[string]time.Time{}
	}
	for _, id := range identities {
		if _, ok := a.known[id]; ok {
			a.heard[id] = now
			continue
		}
		st, ok := a.strangers[id]
		if !ok || now.Sub(st.at) >= apiServerQuiet {
			if !ok && len(a.strangers) >= maxAuditStrangers {
				for old, o := range a.strangers {
					if now.Sub(o.at) >= apiServerQuiet {
						delete(a.strangers, old)
					}
				}
				if len(a.strangers) >= maxAuditStrangers {
					a.strangersFullAt = now
					continue
				}
			}
			st.since = now
		}
		st.at = now
		if a.strangers == nil {
			a.strangers = map[string]stranger{}
		}
		a.strangers[id] = st
	}
	if len(identities) > 0 && len(a.listed) > 0 {
		all := true
		for _, s := range a.listed {
			all = all && now.Sub(a.last(s)) < apiServerQuiet
		}
		if all {
			a.allHeardAt = now
		}
	}
	s := a.senders[address]
	// An API server posts on a connection every half minute at least, and
	// one left idle is closed after a minute and a half: after this long it
	// is another connection that has the address.
	if s != nil && now.Sub(s.at) >= apiServerQuiet {
		a.forget(address, now)
		s = nil
	}
	if s == nil {
		if len(a.senders) >= maxAuditSenders {
			oldest := ""
			for addr, old := range a.senders {
				if oldest == "" || old.at.Before(a.senders[oldest].at) {
					oldest = addr
				}
			}
			a.forget(oldest, now)
		}
		s = &auditSender{first: now}
		a.senders[address] = s
	}
	s.at = now
	s.identified = s.identified || len(identities) > 0
}

// apiServerStatuses is each API server's audit log as Event Sources lists it,
// while batches arrive. It is nil where the senders cannot be told apart or
// the API servers cannot be named: then there is nothing true to say of one.
func (h *IngestionHealth) apiServerStatuses(now time.Time) []SourceStatus {
	a := &h.apiServers
	if len(a.listed) == 0 || !a.unnamedSince.IsZero() && now.Sub(a.unnamedSince) >= apiServerUnnamedFor {
		return nil
	}
	if now.Sub(a.strangersFullAt) < apiServerQuiet {
		return nil
	}
	for _, st := range a.strangers {
		if now.Sub(st.at) < apiServerQuiet && now.Sub(st.since) >= strangerAfter {
			return nil
		}
	}
	told := false
	for _, s := range a.listed {
		told = told || now.Sub(a.last(s)) < apiServerQuiet
	}
	if !told {
		return nil
	}
	// A sender that did not say counts for an hour after its last batch,
	// unless every API server was heard at once a minute or more after it:
	// then it was one of them, or nobody the cards are about.
	counts := func(at time.Time) bool {
		return now.Sub(at) < senderUnknownFor && a.allHeardAt.Sub(at) < senderUnknownAfter
	}
	if !a.unknownAt.IsZero() && counts(a.unknownAt) {
		return nil
	}
	for _, s := range a.senders {
		if counts(s.at) && a.unknown(s, now) {
			return nil
		}
	}

	names := make([]string, 0, len(a.listed))
	for name := range a.listed {
		names = append(names, name)
	}
	sort.Strings(names)
	w := h.webhook
	out := make([]SourceStatus, 0, len(names))
	for _, name := range names {
		s := a.listed[name]
		last := a.last(s)
		// From when it is this Sentinel that it had to send to.
		from := s.since
		if h.started.After(from) {
			from = h.started
		}
		st := SourceStatus{Kind: "audit-apiserver", Name: name, State: "none", LastEventAt: rfc3339(last)}
		switch {
		case !last.Before(from) && now.Sub(last) < apiServerQuiet:
			st.State, st.Connected = "receiving", true
		case now.Sub(from) < apiServerQuiet:
			// Not heard yet: no more is known of it.
		case last.IsZero() || now.Sub(last) >= webhookQuietAfter:
			st.LastError = "Not sending its audit log"
			st.LastErrorAt = rfc3339(from.Add(apiServerQuiet))
		default:
			st.State = "stopped"
			st.LastError = "Stopped sending its audit log"
			st.LastErrorAt = rfc3339(last.Add(apiServerQuiet))
		}
		// A post that was refused since may be why.
		if !st.Connected && w.refusedAt.After(last) && now.Sub(w.refusedAt) < webhookQuietAfter {
			st.LastRefusedAt = rfc3339(w.refusedAt)
		}
		out = append(out, st)
	}
	return out
}
