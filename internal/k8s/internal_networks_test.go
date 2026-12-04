package k8s

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestAnAddressIsNamedByTheNarrowestNetworkItIsIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "networks.json")
	s := NewStore(nil, nil, nil, "")
	s.LoadInternalNetworks(path)
	saved, err := s.SetInternalNetworks([]InternalNetwork{
		{Name: " Company ", CIDR: "10.1.2.3/8"},
		{Name: "Office", CIDR: "10.20.0.0/16"},
		{Name: "Jump host", CIDR: "192.168.5.9"},
		{Name: "v6", CIDR: "fd00:1::/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Written the one way, whatever was typed.
	if saved[0] != (InternalNetwork{Name: "Company", CIDR: "10.0.0.0/8"}) || saved[2].CIDR != "192.168.5.9/32" {
		t.Errorf("saved as %+v", saved)
	}
	for addr, want := range map[string]string{
		"10.20.3.4":   "Office",
		"10.9.9.9":    "Company",
		"192.168.5.9": "Jump host",
		"192.168.5.8": "",
		"8.8.8.8":     "",
		"fd00:1::7":   "v6",
		"":            "",
	} {
		if got := s.InternalNetworkOf(addr); got != want {
			t.Errorf("%s is in %q, want %q", addr, got, want)
		}
	}
	// Kept across a restart.
	again := NewStore(nil, nil, nil, "")
	again.LoadInternalNetworks(path)
	if again.InternalNetworkOf("10.20.3.4") != "Office" || len(again.InternalNetworks()) != 4 {
		t.Errorf("after a restart: %+v", again.InternalNetworks())
	}
}

func TestAListThatSaysNothingUsefulIsRefused(t *testing.T) {
	s := NewStore(nil, nil, nil, "")
	if _, err := s.SetInternalNetworks([]InternalNetwork{{Name: "Office", CIDR: "10.20.0.0/16"}}); err != nil {
		t.Fatal(err)
	}
	for name, items := range map[string][]InternalNetwork{
		"no name":        {{CIDR: "10.0.0.0/8"}},
		"not a range":    {{Name: "x", CIDR: "office"}},
		"everything":     {{Name: "x", CIDR: "0.0.0.0/0"}},
		"the same twice": {{Name: "a", CIDR: "10.0.0.0/8"}, {Name: "b", CIDR: "10.1.1.1/8"}},
		"too many":       make([]InternalNetwork, MaxInternalNetworks+1),
	} {
		if _, err := s.SetInternalNetworks(items); !errors.Is(err, ErrInvalidInternalNetworks) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A refused list leaves the one before it.
	if s.InternalNetworkOf("10.20.1.1") != "Office" {
		t.Error("a refused list replaced the saved one")
	}
	// An empty list is how the setting is cleared.
	if _, err := s.SetInternalNetworks(nil); err != nil || s.InternalNetworkOf("10.20.1.1") != "" {
		t.Errorf("clearing: %v", err)
	}
}
