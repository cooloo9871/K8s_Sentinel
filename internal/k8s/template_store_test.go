package k8s

import (
	"path/filepath"
	"testing"
)

func TestTemplateCategoryGoesByTheManifestsKind(t *testing.T) {
	for kind, want := range map[string]string{
		"TracingPolicy":                    TemplateTracing,
		"TracingPolicyNamespaced":          TemplateTracing,
		"CiliumNetworkPolicy":              TemplateNetwork,
		"CiliumClusterwideNetworkPolicy":   TemplateNetwork,
		"NetworkPolicy":                    TemplateNetwork,
		"ValidatingAdmissionPolicy":        TemplateAdmission,
		"ValidatingAdmissionPolicyBinding": TemplateAdmission,
		"Deployment":                       "",
	} {
		if got := TemplateCategory("apiVersion: v1\nkind: " + kind + "\nmetadata:\n  name: x\n"); got != want {
			t.Errorf("%s = %q, want %q", kind, got, want)
		}
	}
	if got := TemplateCategory("not: [valid"); got != "" {
		t.Errorf("a manifest that does not parse = %q, want none", got)
	}
}

// A template saved before there were categories is filed by its manifest, and
// one whose manifest says nothing is what every template then was.
func TestTemplatesSavedWithoutACategoryAreFiled(t *testing.T) {
	ts := NewTemplateStore(filepath.Join(t.TempDir(), "templates.json"))
	ts.Add(CustomTemplate{ID: "a", Name: "a", YAML: "kind: TracingPolicy\n"})
	ts.Add(CustomTemplate{ID: "b", Name: "b", YAML: "kind: NetworkPolicy\n"})
	ts.Add(CustomTemplate{ID: "c", Name: "c", YAML: "# a note, no manifest\n"})
	got := map[string]string{}
	for _, tpl := range ts.List() {
		got[tpl.ID] = tpl.Category
	}
	if got["a"] != TemplateTracing || got["b"] != TemplateNetwork || got["c"] != TemplateTracing {
		t.Errorf("categories = %v", got)
	}
}
