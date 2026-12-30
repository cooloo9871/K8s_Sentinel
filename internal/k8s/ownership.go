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
//     object says nothing; or the label argocd.argoproj.io/instance; or the
//     label app.kubernetes.io/instance, which Helm charts set as well and
//     which therefore counts only on an object Argo CD wrote.
//   - Flux: the labels kustomize.toolkit.fluxcd.io/name and /namespace, or
//     helm.toolkit.fluxcd.io/name and /namespace.
//   - Helm: the label app.kubernetes.io/managed-by=Helm with the annotations
//     meta.helm.sh/release-name and /release-namespace.
func ownerOf(obj *unstructured.Unstructured) *PolicyOwner {
	labels, ann := obj.GetLabels(), obj.GetAnnotations()
	if id := ann["argocd.argoproj.io/tracking-id"]; id != "" {
		// <application>:<group>/<kind>:<namespace>/<name>
		app, rest, _ := strings.Cut(id, ":")
		want := obj.GroupVersionKind().Group + "/" + obj.GetKind() + ":" + obj.GetNamespace() + "/" + obj.GetName()
		if app != "" && rest == want && wroteIt(obj, "argocd", true) {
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
		labels["app.kubernetes.io/managed-by"] == "Helm" && wroteIt(obj, "helm", true) {
		return &PolicyOwner{"Helm", "release", ns + "/" + name}
	}
	return nil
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
