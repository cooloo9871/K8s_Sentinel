package k8s

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
)

// InternalNetwork is an address range outside the cluster that is the
// organisation's own: an office, a data centre, a VPN. To whoever runs the
// network, a connection from there is from outside the cluster and still not
// from the internet, and the topology says which.
type InternalNetwork struct {
	Name string `json:"name"`
	CIDR string `json:"cidr"`
}

// MaxInternalNetworks bounds the list: each address on the graph is matched
// against all of it.
const MaxInternalNetworks = 200

// ErrInvalidInternalNetworks is what a list that cannot be saved is refused with.
var ErrInvalidInternalNetworks = errors.New("invalid networks")

type internalNetworks struct {
	mu    sync.RWMutex
	path  string
	items []InternalNetwork
	nets  []*net.IPNet
}

// parseInternalNetworks checks a list and writes each range the one way
// (10.1.2.3/16 as 10.1.0.0/16, a single address as a /32 or /128), so the same
// range entered twice is seen to be the same.
func parseInternalNetworks(items []InternalNetwork) ([]InternalNetwork, []*net.IPNet, error) {
	if len(items) > MaxInternalNetworks {
		return nil, nil, fmt.Errorf("%w: at most %d", ErrInvalidInternalNetworks, MaxInternalNetworks)
	}
	out := make([]InternalNetwork, 0, len(items))
	nets := make([]*net.IPNet, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		name, cidr := strings.TrimSpace(item.Name), strings.TrimSpace(item.CIDR)
		if name == "" || len(name) > 63 {
			return nil, nil, fmt.Errorf("%w: a name of 1 to 63 characters is required for %q", ErrInvalidInternalNetworks, cidr)
		}
		if ip := net.ParseIP(cidr); ip != nil {
			if ip.To4() != nil {
				cidr += "/32"
			} else {
				cidr += "/128"
			}
		}
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %q is not an address range", ErrInvalidInternalNetworks, item.CIDR)
		}
		if ones, _ := ipnet.Mask.Size(); ones == 0 {
			return nil, nil, fmt.Errorf("%w: %s is every address there is", ErrInvalidInternalNetworks, ipnet)
		}
		if seen[ipnet.String()] {
			return nil, nil, fmt.Errorf("%w: %s is listed twice", ErrInvalidInternalNetworks, ipnet)
		}
		seen[ipnet.String()] = true
		out = append(out, InternalNetwork{Name: name, CIDR: ipnet.String()})
		nets = append(nets, ipnet)
	}
	return out, nets, nil
}

// LoadInternalNetworks reads the list kept at path, where it is saved from
// then on.
func (s *Store) LoadInternalNetworks(path string) {
	n := &s.internalNets
	n.mu.Lock()
	defer n.mu.Unlock()
	n.path = path
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var items []InternalNetwork
	if json.Unmarshal(data, &items) == nil {
		if items, nets, err := parseInternalNetworks(items); err == nil {
			n.items, n.nets = items, nets
		}
	}
}

// InternalNetworks is the list as it was saved.
func (s *Store) InternalNetworks() []InternalNetwork {
	n := &s.internalNets
	n.mu.RLock()
	defer n.mu.RUnlock()
	return append([]InternalNetwork{}, n.items...)
}

// SetInternalNetworks replaces the list.
func (s *Store) SetInternalNetworks(items []InternalNetwork) ([]InternalNetwork, error) {
	items, nets, err := parseInternalNetworks(items)
	if err != nil {
		return nil, err
	}
	n := &s.internalNets
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.path != "" {
		data, _ := json.MarshalIndent(items, "", "  ")
		if err := os.WriteFile(n.path, data, 0o600); err != nil {
			return nil, err
		}
	}
	n.items, n.nets = items, nets
	return append([]InternalNetwork{}, items...), nil
}

// InternalNetworkOf names the network an address is in, the narrowest one
// where ranges overlap. Empty for an address in none.
func (s *Store) InternalNetworkOf(addr string) string {
	n := &s.internalNets
	n.mu.RLock()
	defer n.mu.RUnlock()
	if len(n.nets) == 0 {
		return ""
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return ""
	}
	name, best := "", -1
	for i, ipnet := range n.nets {
		if ones, _ := ipnet.Mask.Size(); ipnet.Contains(ip) && ones > best {
			name, best = n.items[i].Name, ones
		}
	}
	return name
}
