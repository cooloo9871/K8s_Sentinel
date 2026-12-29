package main

import (
	"bytes"
	"os"
	"path"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"sigs.k8s.io/yaml"
)

// The manifest mounts the token's Secret where Sentinel reads it, and as one
// that need not be there: a Sentinel applied without the installers has no
// such Secret and has to start all the same, with the audit webhook closed.
// It is not set as an environment variable there: a variable of that name
// set on the Deployment by hand would then stop the manifest being applied.
func TestTheManifestMountsTheAuditWebhookTokenWhereItIsRead(t *testing.T) {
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
	if dep.Name == "" {
		t.Fatal("no Deployment sentinel in deploy/sentinel.yaml")
	}
	spec := dep.Spec.Template.Spec
	volume := ""
	for _, v := range spec.Volumes {
		if s := v.Secret; s != nil && s.SecretName == "sentinel-audit-webhook" {
			if s.Optional == nil || !*s.Optional {
				t.Error("the Secret is not optional: Sentinel would not start without it")
			}
			volume = v.Name
		}
	}
	if volume == "" {
		t.Fatal("the Secret sentinel-audit-webhook is not a volume of the pod")
	}
	mounted := false
	for _, m := range spec.Containers[0].VolumeMounts {
		if m.Name == volume {
			mounted = true
			if want := path.Dir(auditWebhookTokenFile); m.MountPath != want {
				t.Errorf("mounted at %s, read from %s", m.MountPath, want)
			}
		}
	}
	if !mounted {
		t.Error("the volume is not mounted in the container")
	}
	for _, e := range spec.Containers[0].Env {
		if e.Name == "AUDIT_WEBHOOK_TOKEN" {
			t.Error("the manifest sets AUDIT_WEBHOOK_TOKEN")
		}
	}
}
