package audit

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

// Change is one field that an action changed. Before is absent for a field
// that was not there, After for one that no longer is.
type Change struct {
	Path   string  `json:"path"`
	Before *string `json:"before,omitempty"`
	After  *string `json:"after,omitempty"`
	// Set for a field whose value is never written down: "set", "changed" or
	// "removed". Before and After then carry at most what is not secret (the
	// host of a webhook URL), never the value.
	Secret string `json:"secret,omitempty"`
}

// Class is how a field is written into the log.
type Class int

const (
	// Unclassified: a field nobody has decided about. Recorded as a secret.
	Unclassified Class = iota
	// Plain is recorded with its value.
	Plain
	// Secret is recorded only as set, changed or removed.
	Secret
	// SecretURL is a URL whose path or query is a credential. Its scheme and
	// host are recorded, and that the rest changed.
	SecretURL
	// Omit is bookkeeping that is not part of what was changed.
	Omit
	// Headers is HTTP headers written "Name: value": the names are recorded,
	// the values are not.
	Headers
)

// Field is how one field of a kind of thing is recorded, and the name it is
// recorded under when its own would mislead.
type Field struct {
	Class Class
	As    string
}

// Schema classifies every field of a kind of thing by its path, list indices
// left out: "mappings.role". A path ending in ".*" covers everything below it.
// A field the schema does not name is recorded as a secret, so that one added
// later is never written out before someone has said it may be.
//
// A nil Schema is for objects whose fields are not Sentinel's to list (a
// policy manifest): see manifestField.
//
// A schema with the one entry "*" is for a map keyed by names (a mode per
// policy): every key is a name, not a field, and none is read as a
// credential's.
type Schema map[string]Field

// Limits on what one entry may hold, so that one huge object cannot fill the
// log. Past them the entry says how much it left out.
const (
	// A value longer than this is cut, and ends in "…".
	MaxValue = 256
	// Changes past this many are counted, not listed.
	MaxChanges = 100
	// The object as it was and as it became are each kept whole up to this
	// many bytes of YAML, and not at all past it.
	MaxObject = 16 << 10
)

// secretKey matches the name of a field that holds a credential.
var secretKey = regexp.MustCompile(`(?i)pass(word|wd|phrase|hash)|secret|token|credential|private.?key|api.?key|access.?key|authorization|^(auth|pin|otp|pw|pwd)$`)

// What a key ends in when it holds the name of something and not the thing:
// secretName, secretKeyRef, tokenRef.
var referenceKey = regexp.MustCompile(`(?i)(ref|refs|name|names|namespace)$`)

// The keys of a reference to a Secret.
var referenceFields = map[string]bool{"name": true, "namespace": true, "key": true, "optional": true, "kind": true, "apiGroup": true}

// The keys under these are label names, chosen by whoever labelled the pods:
// what they hold says which pods a policy selects.
var labelParents = map[string]bool{"matchLabels": true, "labels": true, "nodeSelector": true, "selector": true, "matchNames": true}

// SecretKey reports whether a field's name reads like a credential's.
func SecretKey(name string) bool { return secretKey.MatchString(name) }

// credential reports whether a value is under a name that reads like a
// credential's. Whatever it is, a text, a number or something that holds more,
// it is withheld whole.
//
// A switch is not a credential (automountServiceAccountToken: false), nor is
// the name of where one is kept (secretKeyRef, secretName, a secret: with only
// a name and a namespace in it).
func credential(key string, value any) bool {
	if empty(value) || !SecretKey(key) {
		return false
	}
	if _, isSwitch := value.(bool); isSwitch || reference(value) {
		return false
	}
	return !referenceKey.MatchString(key)
}

// reference reports whether a value is the name of where something is kept,
// or a list of such: imagePullSecrets: [{name: regcred}].
func reference(value any) bool {
	switch t := value.(type) {
	case map[string]any:
		for k, v := range t {
			if !referenceFields[k] || !leaf(v) {
				return false
			}
		}
		return len(t) > 0
	case []any:
		for _, item := range t {
			if _, isMap := item.(map[string]any); !isMap || !reference(item) {
				return false
			}
		}
		return len(t) > 0
	}
	return false
}

// manifestField is how a field of a Kubernetes manifest is recorded. Its
// fields are not Sentinel's to list, so there is no schema to fail closed on;
// what is withheld is what is known to carry a credential in the kinds
// Sentinel manages:
//
//   - anything under a key that reads like a credential's (password, token,
//     secret, apiKey, authorization...), whatever its type;
//   - the value of an HTTP header match (Cilium headerMatches[].value) and of
//     an environment variable (env[].value);
//   - the values of HTTP headers (Cilium headers: ["Name: value"]): the names
//     are kept;
//   - the contents of data, stringData and binaryData.
//
// Not withheld, though the name reads like one: a label (the keys under
// matchLabels and labels are names, and their values say which pods are
// meant), the kind of request a Kafka rule matches (apiKey: produce), a switch
// (automountServiceAccountToken: false) and a reference to where a secret is
// kept (secretKeyRef, secretName).
//
// Every other text is recorded, after Scrub has taken out of it what is a
// credential by its shape. What that leaves is a secret written as plain text
// under a name that says nothing and with no shape of its own: a short
// password as an annotation value, a literal in a CEL expression, a path or
// argument a tracing policy matches. That is not recognised.
func manifestField(path, key string, value any) Field {
	parent := ""
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		parent = path[:i]
		if j := strings.LastIndexByte(parent, '.'); j >= 0 {
			parent = parent[j+1:]
		}
	}
	if labelParents[parent] || parent == "kafka" && key == "apiKey" {
		return Field{Class: Plain}
	}
	if credential(key, value) {
		return Field{Class: Secret}
	}
	switch {
	case key == "value" && (strings.EqualFold(parent, "headerMatches") || parent == "env"):
		return Field{Class: Secret}
	case key == "headers" && leaf(value):
		return Field{Class: Headers}
	case key == "data" && !leaf(value) || key == "stringData" || key == "binaryData":
		return Field{Class: Secret}
	}
	return Field{Class: Plain}
}

func (s Schema) field(path, key string, value any) Field {
	if s == nil {
		return manifestField(path, key, value)
	}
	if f, ok := s["*"]; ok {
		return f
	}
	if f, ok := s[path]; ok {
		return f
	}
	// What lies below a path ending in ".*" is not Sentinel's to list: it is
	// recorded as a manifest is.
	for p := path; ; {
		i := strings.LastIndexByte(p, '.')
		if i < 0 {
			break
		}
		p = p[:i]
		if f, ok := s[p+".*"]; ok {
			if f.Class != Plain {
				return f
			}
			return manifestField(strings.TrimPrefix(path, p+"."), key, value)
		}
	}
	// Something that holds fields is classified field by field.
	if !leaf(value) {
		return Field{Class: Plain}
	}
	return Field{}
}

// Tree turns a value into the maps, lists and scalars the comparison walks,
// by way of its JSON form, so a struct is seen under the names it is saved by.
func Tree(v any) any {
	if v == nil {
		return nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out any
	if dec.Decode(&out) != nil {
		return nil
	}
	return out
}

// Manifest turns a Kubernetes manifest into a tree, without what the cluster
// keeps about the object rather than what someone wrote into it.
// ResourceVersion is the resourceVersion a manifest from the cluster carries.
func ResourceVersion(raw string) string {
	var obj struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	_ = yaml.Unmarshal([]byte(raw), &obj)
	return obj.Metadata.ResourceVersion
}

func Manifest(raw string) any {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var obj map[string]any
	if err := yaml.Unmarshal([]byte(raw), &obj); err != nil {
		return nil
	}
	delete(obj, "status")
	if meta, ok := obj["metadata"].(map[string]any); ok {
		for _, k := range []string{"managedFields", "resourceVersion", "uid", "generation", "creationTimestamp", "selfLink"} {
			delete(meta, k)
		}
		if ann, ok := meta["annotations"].(map[string]any); ok {
			delete(ann, "kubectl.kubernetes.io/last-applied-configuration")
			delete(ann, "sentinel.io/last-change")
			// Sentinel's mark on what it wrote: of the write, not of the policy.
			delete(ann, "sentinel.io/written")
			delete(ann, "sentinel.io/deleted")
		}
	}
	return Tree(obj)
}

// empty is what stands for "nothing here": comparing treats it as absent, so
// a list that went from missing to [] is not a change.
func empty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}

func scalar(v any) bool {
	switch v.(type) {
	case map[string]any, []any:
		return false
	}
	return true
}

func text(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	case []any:
		parts := make([]string, len(t))
		for i, e := range t {
			parts[i] = text(e)
		}
		return strings.Join(parts, ", ")
	}
	data, _ := json.Marshal(v)
	return string(data)
}

func cut(s string) *string {
	if r := []rune(s); len(r) > MaxValue {
		s = string(r[:MaxValue]) + "…"
	}
	return &s
}

// shown is a value as it is written down: scrubbed, and a list as its items
// one after another.
func shown(v any) string {
	if list, ok := v.([]any); ok {
		return strings.Join(scrubbedItems(list), ", ")
	}
	return Scrub(text(v), false)
}

func scrubbedItems(list []any) []string {
	items := make([]string, len(list))
	for i, e := range list {
		items[i] = text(e)
	}
	return ScrubArgs(items)
}

// maskedItems is a value of a class that is recorded in part, item by item:
// the host of a URL, the names of headers.
func maskedItems(class Class, v any) []string {
	mask := redactURL
	if class == Headers {
		mask = maskHeader
	}
	switch t := v.(type) {
	case string:
		return []string{mask(t)}
	case []any:
		parts := make([]string, len(t))
		for i, e := range t {
			parts[i] = mask(text(e))
		}
		return parts
	}
	return []string{Withheld}
}

func masked(class Class, v any) string { return strings.Join(maskedItems(class, v), ", ") }

type differ struct {
	schema  Schema
	changes []Change
	omitted int
}

func (d *differ) emit(c Change) {
	if len(d.changes) >= MaxChanges {
		d.omitted++
		return
	}
	d.changes = append(d.changes, c)
}

// Diff lists the fields that differ between a thing as it was and as it
// became, either of which may be nil (a create, a delete), and how many more
// there were than an entry holds.
func Diff(before, after any, schema Schema) ([]Change, int) {
	d := &differ{schema: schema}
	d.walk("", "", "", before, after)
	return d.changes, d.omitted
}

// walk compares one field. path is where it is shown, class is the same with
// list indices left out, which is what the schema is keyed by.
func (d *differ) walk(path, class, key string, b, a any) {
	if empty(b) && empty(a) {
		return
	}
	probe := a
	if empty(probe) {
		probe = b
	}
	f := Field{Class: Plain}
	if class != "" {
		f = d.schema.field(class, key, probe)
	}
	if f.As != "" {
		path = strings.TrimSuffix(path, key) + f.As
	}
	switch f.Class {
	case Omit:
		return
	case Plain:
	case SecretURL, Headers:
		if reflect.DeepEqual(b, a) {
			return
		}
		c := Change{Path: Limit(path, MaxValue), Secret: secretVerb(b, a)}
		if !empty(b) {
			c.Before = cut(masked(f.Class, b))
		}
		if !empty(a) {
			c.After = cut(masked(f.Class, a))
		}
		d.emit(c)
		return
	default:
		if !reflect.DeepEqual(b, a) {
			d.emit(Change{Path: Limit(path, MaxValue), Secret: secretVerb(b, a)})
		}
		return
	}

	bm, bIsMap := b.(map[string]any)
	am, aIsMap := a.(map[string]any)
	bl, bIsList := b.([]any)
	al, aIsList := a.([]any)
	switch {
	case leaf(b) && leaf(a):
		if reflect.DeepEqual(b, a) {
			return
		}
		c := Change{Path: Limit(path, MaxValue)}
		if !empty(b) {
			c.Before = cut(shown(b))
		}
		if !empty(a) {
			c.After = cut(shown(a))
		}
		// What differs is only what was taken out: the account in a URL, say.
		if c.Before != nil && c.After != nil && *c.Before == *c.After {
			c.Secret = "changed"
		}
		d.emit(c)
	case (bIsMap || empty(b)) && (aIsMap || empty(a)):
		keys := map[string]bool{}
		for k := range bm {
			keys[k] = true
		}
		for k := range am {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			d.walk(join(path, k), join(class, k), k, bm[k], am[k])
		}
	case (bIsList || empty(b)) && (aIsList || empty(a)):
		// What is the same at the start and at the end is not a change, so an
		// item put in or taken out does not make every later one look changed.
		start := 0
		for start < len(bl) && start < len(al) && reflect.DeepEqual(bl[start], al[start]) {
			start++
		}
		end := 0
		for end < len(bl)-start && end < len(al)-start && reflect.DeepEqual(bl[len(bl)-1-end], al[len(al)-1-end]) {
			end++
		}
		for i := start; i < len(bl)-end || i < len(al)-end; i++ {
			var bi, ai any
			if i < len(bl)-end {
				bi = bl[i]
			}
			if i < len(al)-end {
				ai = al[i]
			}
			d.walk(path+"["+strconv.Itoa(i)+"]", class, key, bi, ai)
		}
	default:
		// It changed shape: what was there is gone and what is there is new.
		d.walk(path, class, key, b, nil)
		d.walk(path, class, key, nil, a)
	}
}

// leaf reports whether a value is shown as one line: a scalar, or a list of
// them.
func leaf(v any) bool {
	if l, ok := v.([]any); ok {
		for _, e := range l {
			if !scalar(e) {
				return false
			}
		}
		return true
	}
	return scalar(v)
}

func secretVerb(b, a any) string {
	switch {
	case empty(b):
		return "set"
	case empty(a):
		return "removed"
	}
	return "changed"
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// Render writes a thing out whole, as YAML, with what is secret replaced by
// "(set)". It gives "" and false for one too large to keep.
func Render(v any, schema Schema) (string, bool) {
	if empty(v) {
		return "", true
	}
	data, err := yaml.Marshal(redacted("", "", v, schema))
	if err != nil {
		return "", true
	}
	if len(data) > MaxObject {
		return "", false
	}
	return string(data), true
}

func redacted(class, key string, v any, schema Schema) any {
	if class != "" {
		switch f := schema.field(class, key, v); f.Class {
		case Plain:
		case Omit:
			return nil
		case SecretURL, Headers:
			if empty(v) {
				return nil
			}
			if _, list := v.([]any); list {
				return maskedItems(f.Class, v)
			}
			return masked(f.Class, v)
		default:
			if empty(v) {
				return nil
			}
			return "(set)"
		}
	}
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range t {
			name := k
			if f := schema.field(join(class, k), k, e); f.As != "" {
				name = f.As
			}
			if r := redacted(join(class, k), k, e, schema); r != nil {
				out[name] = r
			}
		}
		return out
	case []any:
		if leaf(t) {
			// A list of words can be a command line: see ScrubArgs.
			out := make([]any, len(t))
			for i, item := range scrubbedItems(t) {
				out[i] = item
				// What was not a text and was not changed stays what it was.
				if _, isText := t[i].(string); !isText && item == text(t[i]) {
					out[i] = t[i]
				}
			}
			return out
		}
		out := make([]any, 0, len(t))
		for _, e := range t {
			// A list of secrets is one field: it was withheld above.
			out = append(out, redacted(class, key, e, schema))
		}
		return out
	case string:
		return Scrub(t, false)
	}
	return v
}
