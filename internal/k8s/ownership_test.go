package k8s

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// What applies a policy from a repository is read from the marks each tool
// leaves, and a policy that only carries the marks is not taken for owned
// where the object says who wrote it.
func TestWhoOwnsAPolicy(t *testing.T) {
	by := func(managers ...string) []metav1.ManagedFieldsEntry {
		var out []metav1.ManagedFieldsEntry
		for _, m := range managers {
			out = append(out, metav1.ManagedFieldsEntry{Manager: m})
		}
		return out
	}
	const tracking = "argocd.argoproj.io/tracking-id"
	for _, tc := range []struct {
		name        string
		labels, ann map[string]string
		managers    []metav1.ManagedFieldsEntry
		want        string
	}{
		{name: "nothing"},
		{name: "argo cd tracking id", ann: map[string]string{tracking: "shop-policies:cilium.io/TracingPolicyNamespaced:shop/web-allow"},
			managers: by("argocd-controller"), want: "Argo CD application shop-policies"},
		{name: "argo cd tracking id, object does not say who wrote it", ann: map[string]string{tracking: "shop-policies:cilium.io/TracingPolicyNamespaced:shop/web-allow"},
			want: "Argo CD application shop-policies"},
		{name: "argo cd tracking id applied with kubectl", ann: map[string]string{tracking: "shop-policies:cilium.io/TracingPolicyNamespaced:shop/web-allow"},
			managers: by("kubectl-client-side-apply")},
		{name: "argo cd tracking id of another object", ann: map[string]string{tracking: "shop-policies:cilium.io/TracingPolicyNamespaced:shop/api-allow"},
			managers: by("kubectl-client-side-apply")},
		{name: "argo cd tracking id of another kind", ann: map[string]string{tracking: "shop-policies:apps/Deployment:shop/web-allow"}},
		{name: "argo cd instance label", labels: map[string]string{"argocd.argoproj.io/instance": "shop-policies"},
			managers: by("argocd-application-controller"), want: "Argo CD application shop-policies"},
		{name: "argo cd instance label, object does not say who wrote it", labels: map[string]string{"argocd.argoproj.io/instance": "shop-policies"},
			want: "Argo CD application shop-policies"},
		{name: "argo cd instance label put on with kubectl", labels: map[string]string{"argocd.argoproj.io/instance": "shop-policies"},
			managers: by("kubectl-label", "sentinel")},
		{name: "the instance label of a chart, written by argo cd", labels: map[string]string{"app.kubernetes.io/instance": "shop-policies"},
			managers: by("argocd-controller"), want: "Argo CD application shop-policies"},
		{name: "the instance label of a chart", labels: map[string]string{"app.kubernetes.io/instance": "shop-policies"}},
		{name: "the instance label of a chart, written with kubectl", labels: map[string]string{"app.kubernetes.io/instance": "shop-policies"},
			managers: by("kubectl-client-side-apply")},
		{name: "flux kustomization", labels: map[string]string{"kustomize.toolkit.fluxcd.io/name": "policies", "kustomize.toolkit.fluxcd.io/namespace": "flux-system"},
			managers: by("kustomize-controller"), want: "Flux Kustomization flux-system/policies"},
		{name: "flux kustomization without its namespace", labels: map[string]string{"kustomize.toolkit.fluxcd.io/name": "policies"},
			managers: by("kustomize-controller")},
		{name: "flux labels put on with kubectl", labels: map[string]string{"kustomize.toolkit.fluxcd.io/name": "policies", "kustomize.toolkit.fluxcd.io/namespace": "flux-system"},
			managers: by("kubectl-edit")},
		{name: "flux helm release", labels: map[string]string{"helm.toolkit.fluxcd.io/name": "policies", "helm.toolkit.fluxcd.io/namespace": "flux-system", "app.kubernetes.io/managed-by": "Helm"},
			ann:      map[string]string{"meta.helm.sh/release-name": "policies", "meta.helm.sh/release-namespace": "shop"},
			managers: by("helm-controller"), want: "Flux HelmRelease flux-system/policies"},
		{name: "helm release", labels: map[string]string{"app.kubernetes.io/managed-by": "Helm"},
			ann:      map[string]string{"meta.helm.sh/release-name": "policies", "meta.helm.sh/release-namespace": "shop"},
			managers: by("helm"), want: "Helm release shop/policies"},
		{name: "helm label alone", labels: map[string]string{"app.kubernetes.io/managed-by": "Helm"}, managers: by("helm")},
		{name: "helm marks put on with kubectl", labels: map[string]string{"app.kubernetes.io/managed-by": "Helm"},
			ann:      map[string]string{"meta.helm.sh/release-name": "policies", "meta.helm.sh/release-namespace": "shop"},
			managers: by("kubectl-client-side-apply", "sentinel")},
	} {
		p := allows("web-allow", "Sigkill", "/bin/sh")
		p.SetLabels(tc.labels)
		p.SetAnnotations(tc.ann)
		p.SetManagedFields(tc.managers)
		got := ""
		if o := ownerOf(p); o != nil {
			got = o.Tool + " " + o.Kind + " " + o.Name
		}
		if got != tc.want {
			t.Errorf("%s: owner %q, want %q", tc.name, got, tc.want)
		}
	}
}
