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

// StartAPIServerWatch keeps the list of the cluster's API servers that the
// Event Sources page shows the audit log of.
func (s *Store) StartAPIServerWatch(ctx context.Context) {
	go func() {
		tick := time.NewTicker(apiServerListEvery)
		defer tick.Stop()
		for {
			slices, err := s.typed.DiscoveryV1().EndpointSlices("default").List(ctx, metav1.ListOptions{
				LabelSelector: discoveryv1.LabelServiceName + "=kubernetes", ResourceVersion: fromCache.ResourceVersion,
			})
			if err == nil {
				// What could not be read is not a cluster without API servers:
				// the list stays as it was.
				if nodes, err := s.typed.CoreV1().Nodes().List(ctx, fromCache); err == nil {
					s.ingestion.SetAPIServers(apiServersOf(slices.Items, nodes.Items))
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
	// An API server renews its Lease every ten seconds and holds a batch for
	// thirty at most unless it is told otherwise (five, as Sentinel's
	// documentation sets it): its own batches are forty seconds apart at
	// most, and this is three times that.
	apiServerQuiet = 2 * time.Minute
	// A lease renewal of an API server that is not listed is of one that
	// cannot be named once the list has had the time to take it up.
	strangerAfter = 2 * apiServerListEvery
	// A connection has this long to say whose its batches are before it is
	// of a sender that cannot be told apart, and is taken for one for this
	// long after its last batch: an API server whose policy leaves the
	// leases out posts only when something is written through it.
	senderUnknownAfter = time.Minute
	senderUnknownFor   = time.Hour
)

// apiServerSources is what is known of the API servers and of who sends.
type apiServerSources struct {
	// The cluster's API servers and since when each is listed, nil while they
	// cannot be named.
	listed map[string]listedAPIServer
	// Every identity that was listed: a lease renewal of one that just went
	// is not of a sender nobody knows.
	known map[string]bool
	// Since when each identity that was never listed has been heard: one
	// that has just started is heard before the list has it.
	strangers map[string]time.Time
	// When a batch last had the lease renewal of each identity in it.
	heard map[string]time.Time
	// The connections batches come on, by the address of their far end, and
	// whether each has said whose it is.
	senders map[string]*auditSender
}

type listedAPIServer struct {
	identities []string
	since      time.Time
}

type auditSender struct {
	identified bool
	// Its first batch that did not say whose it is, and its last batch.
	unknownSince, at time.Time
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
	was := h.apiServers.listed
	h.apiServers.listed = nil
	if len(servers) > 0 {
		h.apiServers.listed = make(map[string]listedAPIServer, len(servers))
	}
	for _, s := range servers {
		since := now
		if old, ok := was[s.Name]; ok {
			since = old.since
		}
		h.apiServers.listed[s.Name] = listedAPIServer{identities: s.Identities, since: since}
		if h.apiServers.known == nil {
			h.apiServers.known = map[string]bool{}
		}
		for _, id := range s.Identities {
			h.apiServers.known[id] = true
			delete(h.apiServers.strangers, id)
		}
	}
}

// AuditWebhookSender records the connection a batch came on, as the address
// and port of its far end, and the API servers whose own lease renewal was in
// the batch, which is none for most batches.
func (h *IngestionHealth) AuditWebhookSender(address string, identities []string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	a := &h.apiServers
	if a.heard == nil {
		a.heard, a.senders = map[string]time.Time{}, map[string]*auditSender{}
	}
	for _, id := range identities {
		if _, strange := a.strangers[id]; !a.known[id] && (!strange || now.Sub(a.heard[id]) >= apiServerQuiet) {
			if a.strangers == nil {
				a.strangers = map[string]time.Time{}
			}
			a.strangers[id] = now
		}
		a.heard[id] = now
	}
	s := a.senders[address]
	if s == nil {
		// Not without end: whoever has the token can open any number of
		// connections and name any lease.
		if len(a.senders) >= 1024 || len(a.heard) >= 1024 {
			for addr, old := range a.senders {
				if now.Sub(old.at) >= senderUnknownFor {
					delete(a.senders, addr)
				}
			}
			for id, at := range a.heard {
				if now.Sub(at) >= webhookQuietAfter {
					delete(a.heard, id)
					delete(a.strangers, id)
				}
			}
		}
		s = &auditSender{}
		a.senders[address] = s
	}
	// An API server posts on a connection every half minute at least, and
	// one left idle is closed after a minute and a half: after this long it
	// is another connection that has the address.
	if s.identified && now.Sub(s.at) >= apiServerQuiet {
		*s = auditSender{}
	}
	s.at = now
	if len(identities) > 0 {
		s.identified = true
	} else if !s.identified && s.unknownSince.IsZero() {
		s.unknownSince = now
	}
}

// apiServerStatuses is each API server's audit log as Event Sources lists it,
// while batches arrive. It is nil where the senders cannot be told apart or
// the API servers cannot be named: then there is nothing true to say of one.
func (h *IngestionHealth) apiServerStatuses(now time.Time) []SourceStatus {
	a := &h.apiServers
	listed := map[string]bool{}
	for _, s := range a.listed {
		for _, id := range s.identities {
			listed[id] = true
		}
	}
	told := false
	for id, at := range a.heard {
		if now.Sub(at) >= apiServerQuiet {
			continue
		}
		if !a.known[id] {
			if now.Sub(a.strangers[id]) >= strangerAfter {
				return nil
			}
			continue
		}
		told = told || listed[id]
	}
	if !told {
		return nil
	}
	for _, s := range a.senders {
		if !s.identified && now.Sub(s.unknownSince) >= senderUnknownAfter && now.Sub(s.at) < senderUnknownFor {
			return nil
		}
	}

	names := make([]string, 0, len(a.listed))
	for name := range a.listed {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]SourceStatus, 0, len(names))
	for _, name := range names {
		s := a.listed[name]
		var last time.Time
		for _, id := range s.identities {
			if a.heard[id].After(last) {
				last = a.heard[id]
			}
		}
		// Quiet since its last batch, since it is listed, or since this
		// Sentinel could have been sent one.
		since := last
		for _, t := range []time.Time{s.since, h.started} {
			if t.After(since) {
				since = t
			}
		}
		st := SourceStatus{Kind: "audit-apiserver", Name: name, State: "none", LastEventAt: rfc3339(last)}
		switch {
		case now.Sub(since) < apiServerQuiet:
			if !last.IsZero() {
				st.State, st.Connected = "receiving", true
			}
		case last.IsZero() || now.Sub(last) >= webhookQuietAfter:
			st.LastError = "Not sending its audit log"
			st.LastErrorAt = rfc3339(since.Add(apiServerQuiet))
		default:
			st.State = "stopped"
			st.LastError = "Stopped sending its audit log"
			st.LastErrorAt = rfc3339(since.Add(apiServerQuiet))
		}
		out = append(out, st)
	}
	return out
}
