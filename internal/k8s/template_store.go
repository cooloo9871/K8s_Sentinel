package k8s

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"sigs.k8s.io/yaml"
)

// CustomTemplate is a user-created policy template stored on the pod filesystem.
type CustomTemplate struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	YAML        string   `json:"yaml"`
	// Which kind of policy the manifest is: "tracing", "network" or
	// "admission". Read from the manifest, never taken from the caller, so a
	// template is always filed under what it would create.
	Category string `json:"category"`
}

// The categories of template, named after the part of the product each
// belongs to.
const (
	TemplateTracing   = "tracing"
	TemplateNetwork   = "network"
	TemplateAdmission = "admission"
)

var templateKinds = map[string]string{
	"TracingPolicy":                    TemplateTracing,
	"TracingPolicyNamespaced":          TemplateTracing,
	"CiliumNetworkPolicy":              TemplateNetwork,
	"CiliumClusterwideNetworkPolicy":   TemplateNetwork,
	"NetworkPolicy":                    TemplateNetwork,
	"ValidatingAdmissionPolicy":        TemplateAdmission,
	"ValidatingAdmissionPolicyBinding": TemplateAdmission,
}

// TemplateCategory says which kind of policy a manifest is, by its kind.
// Nothing for a manifest that is none of them, or is not a manifest.
func TemplateCategory(manifest string) string {
	var doc struct {
		Kind string `json:"kind"`
	}
	if err := yaml.Unmarshal([]byte(manifest), &doc); err != nil {
		return ""
	}
	return templateKinds[doc.Kind]
}

// TemplateStore persists custom templates to a JSON file.
type TemplateStore struct {
	mu       sync.RWMutex
	filePath string
	items    []CustomTemplate
}

func NewTemplateStore(filePath string) *TemplateStore {
	ts := &TemplateStore{filePath: filePath}
	ts.load()
	return ts
}

func (ts *TemplateStore) List() []CustomTemplate {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	out := make([]CustomTemplate, len(ts.items))
	copy(out, ts.items)
	// One saved before templates had categories says what it is the same way.
	// A manifest that is none of the kinds was always a tracing template:
	// that is all there was.
	for i := range out {
		if out[i].Category == "" {
			if out[i].Category = TemplateCategory(out[i].YAML); out[i].Category == "" {
				out[i].Category = TemplateTracing
			}
		}
	}
	return out
}

// Get returns the template with the ID.
func (ts *TemplateStore) Get(id string) (CustomTemplate, bool) {
	for _, t := range ts.List() {
		if t.ID == id {
			return t, true
		}
	}
	return CustomTemplate{}, false
}

// Add stores a template, and reports false when its ID is already taken.
func (ts *TemplateStore) Add(t CustomTemplate) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for _, existing := range ts.items {
		if existing.ID == t.ID {
			return false
		}
	}
	ts.items = append(ts.items, t)
	if err := ts.flush(); err != nil {
		fmt.Printf("[sentinel-templates] flush error: %v\n", err)
	}
	return true
}

func (ts *TemplateStore) Update(t CustomTemplate) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for i, item := range ts.items {
		if item.ID == t.ID {
			ts.items[i] = t
			if err := ts.flush(); err != nil {
				fmt.Printf("[sentinel-templates] flush error: %v\n", err)
			}
			return true
		}
	}
	return false
}

func (ts *TemplateStore) Delete(id string) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	filtered := make([]CustomTemplate, 0, len(ts.items))
	for _, t := range ts.items {
		if t.ID != id {
			filtered = append(filtered, t)
		}
	}
	ts.items = filtered
	if err := ts.flush(); err != nil {
		fmt.Printf("[sentinel-templates] flush error: %v\n", err)
	}
}

func (ts *TemplateStore) flush() error {
	// Ensure parent directory exists.
	if err := os.MkdirAll(dirOf(ts.filePath), 0o755); err != nil {
		return err
	}
	tmp := ts.filePath + ".tmp"
	data, err := json.Marshal(ts.items)
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, ts.filePath)
}

func (ts *TemplateStore) load() {
	data, err := os.ReadFile(ts.filePath)
	if err != nil {
		ts.items = []CustomTemplate{}
		return
	}
	var items []CustomTemplate
	if err := json.Unmarshal(data, &items); err != nil {
		// The next write would replace the file, so keep what is there.
		fmt.Printf("[sentinel-templates] %s is not valid JSON (%v); kept as %s.corrupt\n", ts.filePath, err, ts.filePath)
		_ = os.Rename(ts.filePath, ts.filePath+".corrupt")
		ts.items = []CustomTemplate{}
		return
	}
	ts.items = items
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[:i]
		}
	}
	return "."
}
