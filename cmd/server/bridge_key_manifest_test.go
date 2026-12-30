package main

import (
	"bytes"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"sigs.k8s.io/yaml"
)

// The key the temporary policies are proven with is one of its own: not the
// audit webhook's token, which every API server is given and sends in a URL.
// After the Secret, the file of the data directory, for an install that was
// applied without the installers.
func TestTheKeyOfTemporaryPoliciesIsItsOwn(t *testing.T) {
	dir := t.TempDir()
	files := bridgeKeyFiles(func(name string) string { return filepath.Join(dir, name) })
	if len(files) != 2 || files[0] != bridgeKeySecretFile || filepath.Dir(files[1]) != dir {
		t.Fatalf("key files: %v", files)
	}
	for _, f := range files {
		if strings.HasPrefix(f, path.Dir(auditWebhookTokenFile)) {
			t.Errorf("%s is the audit webhook's", f)
		}
	}
	if key, err := os.ReadFile(files[1]); err != nil || len(key) != 64 {
		t.Errorf("the key of the data directory: %d characters, %v", len(key), err)
	}
}

// The manifest mounts the key's Secret where Sentinel reads it, and as one
// that need not be there: applied without the installers, Sentinel starts.
func TestTheManifestMountsTheKeyOfTemporaryPoliciesWhereItIsRead(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/sentinel.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var dep appsv1.Deployment
	for _, doc := range bytes.Split(raw, []byte("\n---\n")) {
		var d appsv1.Deployment
		if yaml.Unmarshal(doc, &d) == nil && d.Kind == "Deployment" && d.Name == "sentinel" {
			dep = d
		}
	}
	spec := dep.Spec.Template.Spec
	volume := ""
	for _, v := range spec.Volumes {
		if s := v.Secret; s != nil && s.SecretName == "sentinel-bridge-key" {
			if s.Optional == nil || !*s.Optional {
				t.Error("the Secret is not optional: Sentinel would not start without it")
			}
			volume = v.Name
		}
	}
	if volume == "" {
		t.Fatal("the Secret sentinel-bridge-key is not a volume of the pod")
	}
	mounted := false
	for _, m := range spec.Containers[0].VolumeMounts {
		if m.Name == volume {
			mounted = true
			if want := path.Dir(bridgeKeySecretFile); m.MountPath != want || !m.ReadOnly {
				t.Errorf("mounted at %s (read only %v), read from %s", m.MountPath, m.ReadOnly, want)
			}
		}
	}
	if !mounted {
		t.Error("the volume is not mounted in the container")
	}
}

// Each installer makes the Secret when there is none, keeps one that is
// there, and writes the key from standard input: never in an argument or in
// what it prints.
func TestEveryInstallerMakesTheKeyOfTemporaryPolicies(t *testing.T) {
	for _, file := range []string{"../../deploy/install.sh", "../../deploy/install-job.yaml", "../../deploy/offline/install.sh"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, want := range []string{
			`bridge_secret="$(kubectl get secret sentinel-bridge-key -n sentinel-system --ignore-not-found -o name)"`,
			`if [ -n "$bridge_secret" ]; then`,
			`printf '%s' "$bridge_key" | kubectl create secret generic sentinel-bridge-key -n sentinel-system --from-file=key=/dev/stdin`,
			`unset bridge_key`,
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q", file, want)
			}
		}
		if strings.Count(text, "$bridge_key") != 1 || strings.Count(text, "${#bridge_key}") != 1 {
			t.Errorf("%s: the key is used elsewhere than to make the Secret", file)
		}
		made, manifest := strings.Index(text, "sentinel-bridge-key -n sentinel-system --from-file"), strings.LastIndex(text, "sentinel.yaml")
		if made < 0 || manifest < made {
			t.Errorf("%s: the Secret is not made before the manifest is applied", file)
		}
	}
}
