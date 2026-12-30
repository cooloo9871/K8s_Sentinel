package audit

import (
	"strings"
	"testing"
)

func show(c Change) string {
	p := func(s *string) string {
		if s == nil {
			return "∅"
		}
		return *s
	}
	out := c.Path + ": " + p(c.Before) + " → " + p(c.After)
	if c.Secret != "" {
		out += " (" + c.Secret + ")"
	}
	return out
}

func diffLines(t *testing.T, before, after any, schema Schema) []string {
	t.Helper()
	changes, _ := Diff(Tree(before), Tree(after), schema)
	out := make([]string, len(changes))
	for i, c := range changes {
		out[i] = show(c)
	}
	return out
}

func wantLines(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("changes:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// The owner's example: one parameter of a network policy is changed, and the
// log names that parameter and nothing else.
func TestDiffNamesTheParameterThatChanged(t *testing.T) {
	const before = `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: allow-web
  namespace: shop
  resourceVersion: "41"
  managedFields: [{manager: sentinel}]
spec:
  endpointSelector: {matchLabels: {app: web}}
  ingress:
    - fromEndpoints: [{matchLabels: {app: client}}]
      toPorts: [{ports: [{port: "80", protocol: TCP}]}]
`
	after := strings.Replace(strings.Replace(before, `port: "80"`, `port: "8080"`, 1), `resourceVersion: "41"`, `resourceVersion: "42"`, 1)
	changes, omitted := Diff(Manifest(before), Manifest(after), nil)
	if omitted != 0 || len(changes) != 1 {
		t.Fatalf("got %d changes (%d left out), want the one port: %v", len(changes), omitted, changes)
	}
	if got := show(changes[0]); got != "spec.ingress[0].toPorts[0].ports[0].port: 80 → 8080" {
		t.Errorf("change = %s", got)
	}
}

func TestDiffOfFields(t *testing.T) {
	type thing struct {
		Name       string            `json:"name"`
		Port       int               `json:"port"`
		Enabled    bool              `json:"enabled"`
		Namespaces []string          `json:"namespaces"`
		Labels     map[string]string `json:"labels,omitempty"`
	}
	open := Schema{"name": {Class: Plain}, "port": {Class: Plain}, "enabled": {Class: Plain}, "namespaces": {Class: Plain}, "labels.*": {Class: Plain}}

	t.Run("a change lists each field with its value before and after", func(t *testing.T) {
		wantLines(t, diffLines(t,
			thing{Name: "a", Port: 514, Enabled: true, Namespaces: []string{"shop"}, Labels: map[string]string{"tier": "web"}},
			thing{Name: "a", Port: 6514, Enabled: false, Namespaces: []string{"shop", "pay"}, Labels: map[string]string{"tier": "db"}}, open),
			"enabled: true → false",
			"labels.tier: web → db",
			"namespaces: shop → shop, pay",
			"port: 514 → 6514")
	})
	t.Run("a create lists what it was created with", func(t *testing.T) {
		wantLines(t, diffLines(t, nil, thing{Name: "a", Port: 514}, open),
			"enabled: ∅ → false", "name: ∅ → a", "port: ∅ → 514")
	})
	t.Run("a delete lists what was removed", func(t *testing.T) {
		wantLines(t, diffLines(t, thing{Name: "a", Port: 514, Enabled: true}, nil, open),
			"enabled: true → ∅", "name: a → ∅", "port: 514 → ∅")
	})
	t.Run("an empty list in place of none is not a change", func(t *testing.T) {
		wantLines(t, diffLines(t, thing{Name: "a"}, thing{Name: "a", Namespaces: []string{}}, open))
	})
}

// An item added in the middle of a list is one addition: the items after it
// have moved, not changed.
func TestDiffOfAListOfObjects(t *testing.T) {
	type net struct {
		Name string `json:"name"`
		CIDR string `json:"cidr"`
	}
	schema := Schema{"name": {Class: Plain}, "cidr": {Class: Plain}}
	a, b, c := net{"office", "10.1.0.0/16"}, net{"vpn", "10.9.0.0/16"}, net{"lab", "10.2.0.0/16"}
	wantLines(t, diffLines(t, []net{a, c}, []net{a, b, c}, schema),
		"[1].cidr: ∅ → 10.9.0.0/16", "[1].name: ∅ → vpn")
	wantLines(t, diffLines(t, []net{a, b, c}, []net{a, {"vpn", "10.8.0.0/16"}, c}, schema),
		"[1].cidr: 10.9.0.0/16 → 10.8.0.0/16")
}

func TestDiffNeverCarriesASecret(t *testing.T) {
	type cfg struct {
		URL      string `json:"url"`
		Password string `json:"password,omitempty"`
		Hook     string `json:"hook,omitempty"`
		Stamp    int    `json:"stamp,omitempty"`
		Added    string `json:"added,omitempty"`
	}
	schema := Schema{"url": {Class: Plain}, "password": {Class: Secret}, "hook": {Class: SecretURL}, "stamp": {Class: Omit}}

	t.Run("a secret is set, changed or removed, and that is all", func(t *testing.T) {
		wantLines(t, diffLines(t, cfg{URL: "u"}, cfg{URL: "u", Password: "hunter2"}, schema), "password: ∅ → ∅ (set)")
		wantLines(t, diffLines(t, cfg{URL: "u", Password: "hunter2"}, cfg{URL: "u", Password: "hunter3"}, schema), "password: ∅ → ∅ (changed)")
		wantLines(t, diffLines(t, cfg{URL: "u", Password: "hunter2"}, cfg{URL: "u"}, schema), "password: ∅ → ∅ (removed)")
		wantLines(t, diffLines(t, cfg{URL: "u", Password: "hunter2"}, cfg{URL: "u", Password: "hunter2"}, schema))
	})
	t.Run("a webhook URL keeps its host and nothing after it", func(t *testing.T) {
		wantLines(t, diffLines(t,
			cfg{Hook: "https://hooks.example.com/services/T0/B0/first"},
			cfg{Hook: "https://hooks.example.com/services/T0/B0/second"}, schema),
			"hook: https://hooks.example.com/… → https://hooks.example.com/… (changed)")
	})
	t.Run("bookkeeping is left out", func(t *testing.T) {
		wantLines(t, diffLines(t, cfg{Stamp: 1}, cfg{Stamp: 2}, schema))
	})
	t.Run("a field nobody classified is treated as a secret", func(t *testing.T) {
		wantLines(t, diffLines(t, cfg{}, cfg{Added: "who knows"}, schema), "added: ∅ → ∅ (set)")
	})
	t.Run("in a manifest, text under a key that reads like a credential is withheld", func(t *testing.T) {
		changes, _ := Diff(nil, Manifest("kind: X\nspec:\n  apiToken: abc123\n  secret:\n    name: tls-cert\n"), nil)
		var got []string
		for _, c := range changes {
			got = append(got, show(c))
		}
		wantLines(t, got, "kind: ∅ → X", "spec.apiToken: ∅ → ∅ (set)", "spec.secret.name: ∅ → tls-cert")
	})
	t.Run("the whole object is written out without them too", func(t *testing.T) {
		out, ok := Render(Tree(cfg{URL: "u", Password: "hunter2", Hook: "https://hooks.example.com/services/T0", Stamp: 3, Added: "who knows"}), schema)
		if !ok {
			t.Fatal("not rendered")
		}
		for _, leak := range []string{"hunter2", "services", "who knows", "stamp"} {
			if strings.Contains(out, leak) {
				t.Errorf("rendered object carries %q:\n%s", leak, out)
			}
		}
		for _, kept := range []string{"url: u", "password: (set)", "hook: https://hooks.example.com/…", "added: (set)"} {
			if !strings.Contains(out, kept) {
				t.Errorf("rendered object lacks %q:\n%s", kept, out)
			}
		}
	})
}

func TestDiffRenamesAField(t *testing.T) {
	schema := Schema{"passHash": {Class: Secret, As: "password"}}
	wantLines(t, diffLines(t, map[string]string{"passHash": "a"}, map[string]string{"passHash": "b"}, schema),
		"password: ∅ → ∅ (changed)")
}

func TestDiffLimits(t *testing.T) {
	t.Run("a long value is cut", func(t *testing.T) {
		changes, _ := Diff(nil, Tree(map[string]string{"cert": strings.Repeat("A", 5000)}), nil)
		if got := len([]rune(*changes[0].After)); got != MaxValue+1 {
			t.Errorf("value is %d characters, want %d and an ellipsis", got, MaxValue)
		}
	})
	t.Run("changes past the limit are counted, not listed", func(t *testing.T) {
		big := map[string]int{}
		for i := 0; i < MaxChanges+37; i++ {
			big["k"+strings.Repeat("x", i)] = i
		}
		changes, omitted := Diff(nil, Tree(big), nil)
		if len(changes) != MaxChanges || omitted != 37 {
			t.Errorf("listed %d and left out %d, want %d and 37", len(changes), omitted, MaxChanges)
		}
	})
	t.Run("an object too large to keep is not kept in part", func(t *testing.T) {
		out, ok := Render(Tree(map[string]string{"list": strings.Repeat("/usr/bin/x\n", 4000)}), nil)
		if ok || out != "" {
			t.Errorf("a %d-byte object was kept", len(out))
		}
	})
}

// The mark Sentinel keeps on a policy of its last change is not something
// anyone asked for: an entry does not list it as changed.
func TestDiffLeavesOutSentinelsOwnMark(t *testing.T) {
	before := "kind: X\nmetadata:\n  annotations:\n    sentinel.io/last-change: written:1\n    team: a\n"
	after := "kind: X\nmetadata:\n  annotations:\n    team: b\n"
	changes, _ := Diff(Manifest(before), Manifest(after), nil)
	if len(changes) != 1 || changes[0].Path != "metadata.annotations.team" {
		t.Fatalf("changes = %+v, want only the team", changes)
	}
}
