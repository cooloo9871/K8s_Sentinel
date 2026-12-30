package k8s

import (
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// PolicyOwner is what applies a policy from somewhere else and puts its own
// version back over a change made here: an Argo CD application, a Flux
// Kustomization or HelmRelease, a Helm release.
type PolicyOwner struct {
	Tool string `json:"tool"` // "Argo CD", "Flux", "Helm"
	Kind string `json:"kind"` // "application", "Kustomization", "HelmRelease", "release"
	Name string `json:"name"`
}

// ownerOf reads from a policy what owns it, as each tool marks what it
// applies. Whoever may write the policy may write those marks, so a policy
// can say it is owned and not be: the tool's own name among the clients that
// wrote the object is asked for too, wherever the object keeps those.
//
//   - Argo CD: the annotation argocd.argoproj.io/tracking-id, which names the
//     application and this very object, so that one copied from another
//     object says nothing. For an object that has no namespace it names the
//     one the application applies to: what writes the annotation does not
//     know which kinds have none. Or the label argocd.argoproj.io/instance; or the
//     label app.kubernetes.io/instance, which Helm charts set as well and
//     which therefore counts only on an object Argo CD wrote.
//   - Flux: the labels kustomize.toolkit.fluxcd.io/name and /namespace, or
//     helm.toolkit.fluxcd.io/name and /namespace.
//   - Helm: the label app.kubernetes.io/managed-by=Helm with the annotations
//     meta.helm.sh/release-name and /release-namespace. Helm writes under the
//     name of the program it is part of (helm, a Terraform provider, a
//     controller), so no name is asked for: the label and the annotation
//     were written by one client, as Helm writes them, and not with kubectl.
func ownerOf(obj *unstructured.Unstructured) *PolicyOwner {
	labels, ann := obj.GetLabels(), obj.GetAnnotations()
	if id := ann["argocd.argoproj.io/tracking-id"]; id != "" {
		// <application>:<group>/<kind>:<namespace>/<name>
		app, rest, _ := strings.Cut(id, ":")
		kind, at, _ := strings.Cut(rest, ":")
		ns, name, _ := strings.Cut(at, "/")
		this := kind == obj.GroupVersionKind().Group+"/"+obj.GetKind() && name == obj.GetName() && (ns == obj.GetNamespace() || obj.GetNamespace() == "")
		if app != "" && this && wroteIt(obj, "argocd", true) {
			return &PolicyOwner{"Argo CD", "application", app}
		}
	}
	if app := labels["argocd.argoproj.io/instance"]; app != "" && wroteIt(obj, "argocd", true) {
		return &PolicyOwner{"Argo CD", "application", app}
	}
	if app := labels["app.kubernetes.io/instance"]; app != "" && wroteIt(obj, "argocd", false) {
		return &PolicyOwner{"Argo CD", "application", app}
	}
	for prefix, tool := range map[string][2]string{
		"kustomize.toolkit.fluxcd.io": {"Kustomization", "kustomize-controller"},
		"helm.toolkit.fluxcd.io":      {"HelmRelease", "helm-controller"},
	} {
		if name, ns := labels[prefix+"/name"], labels[prefix+"/namespace"]; name != "" && ns != "" && wroteIt(obj, tool[1], true) {
			return &PolicyOwner{"Flux", tool[0], ns + "/" + name}
		}
	}
	if name, ns := ann["meta.helm.sh/release-name"], ann["meta.helm.sh/release-namespace"]; name != "" && ns != "" &&
		labels["app.kubernetes.io/managed-by"] == "Helm" && helmWroteIt(obj) {
		return &PolicyOwner{"Helm", "release", ns + "/" + name}
	}
	return nil
}

// helmWroteIt reports whether one client other than kubectl wrote both of
// Helm's marks, on an object that says who wrote what.
func helmWroteIt(obj *unstructured.Unstructured) bool {
	fields := obj.GetManagedFields()
	for _, f := range fields {
		if f.FieldsV1 == nil || strings.HasPrefix(f.Manager, "kubectl") {
			continue
		}
		if raw := string(f.FieldsV1.Raw); strings.Contains(raw, `"f:meta.helm.sh/release-name"`) && strings.Contains(raw, `"f:app.kubernetes.io/managed-by"`) {
			return true
		}
	}
	return len(fields) == 0
}

// wroteIt reports whether a client whose name starts so is among those the
// API server says wrote the object. unknown is the answer for an object that
// does not say who wrote it at all.
func wroteIt(obj *unstructured.Unstructured, client string, unknown bool) bool {
	fields := obj.GetManagedFields()
	if len(fields) == 0 {
		return unknown
	}
	for _, f := range fields {
		if strings.HasPrefix(strings.ToLower(f.Manager), client) {
			return true
		}
	}
	return false
}
