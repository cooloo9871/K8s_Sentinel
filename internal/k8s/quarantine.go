package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
)

// Quarantine cuts a pod off from the network without killing it, so the process,
// its memory and its open files are still there to look at.
//
// It works by labelling the pod and letting one standing cluster-wide policy
// select that label — not by writing a policy per pod. A CiliumNetworkPolicy
// selects endpoints by label anyway, so a per-pod policy would need a unique
// label as well; this way there is one object to read, one to undo, and the
// cluster rather than Sentinel's storage is the record of who is contained.
// That also means a Sentinel restart cannot lose track of it.
const (
	// QuarantineLabel marks a pod as contained. Its presence is the whole
	// mechanism: remove it and the pod is released.
	QuarantineLabel = "sentinel.io/quarantine"
	// Who asked for it and when, kept on the pod so the record travels with the
	// object rather than living somewhere that a restart would clear.
	quarantineByAnnotation = "sentinel.io/quarantined-by"
	quarantineAtAnnotation = "sentinel.io/quarantined-at"

	// Keep: the label a ReplicaSet selects its pods by is given KeptHash, so
	// the ReplicaSet no longer counts the pod and neither a rollout nor a
	// scale-down deletes it. The Deployment starts a replacement. Every other
	// label stays, and they are what the Tracing Policies select the pod by.
	podTemplateHashLabel = "pod-template-hash"
	// KeptHash is what pod-template-hash reads on a kept pod.
	KeptHash = "quarantined"
	// The Deployment and the hash the pod had, as "web/7c9d8f6b5", for the record.
	keptFromAnnotation = "sentinel.io/kept-from"

	quarantinePolicyName = "sentinel-quarantine"
	// QuarantinePolicyName is the policy that isolates quarantined pods.
	QuarantinePolicyName = quarantinePolicyName
)

// What a quarantine has come to. The label is on the pod at once, but Cilium
// applies the policy only when it has given the pod's endpoint an identity
// that carries the label, and until then the pod is still on the network.
const (
	QuarantineIsolating = "isolating"
	QuarantineIsolated  = "isolated"
	// Not applied after quarantineStallAfter: waiting longer will not do it.
	QuarantineStalled = "stalled"

	quarantineStallAfter = time.Minute
)

var ciliumEndpointGVR = schema.GroupVersionResource{
	Group: "cilium.io", Version: "v2", Resource: "ciliumendpoints",
}

// QuarantinedPod is a contained pod as reported to the UI.
type QuarantinedPod struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Node      string `json:"node,omitempty"`
	By        string `json:"by,omitempty"`
	At        string `json:"at,omitempty"`
	// State is one of the Quarantine* states, and empty where it cannot be
	// read: no Cilium, or a ClusterRole from before v0.94.22.
	State string `json:"state,omitempty"`
	// Kept is whether the pod was taken out of its Deployment, and absent
	// for a pod that is no Deployment's: there is nothing to keep it from.
	Kept *bool `json:"kept,omitempty"`
	// Deployment is the one it is in, or was kept from, where that is known.
	Deployment string `json:"deployment,omitempty"`
}

// quarantinePolicy is the one policy that does the containing.
//
// Ingress is an allow-list, which is what switches the endpoint to default-deny,
// and the only thing allowed in is the node. That is deliberate: the kubelet's
// probes come from there, and blocking them would fail the pod's readiness and
// then its liveness, so the container would be restarted and the Deployment
// would hand back a fresh, unquarantined pod — losing both the containment and the
// evidence. Egress is denied outright, because a deny rule beats any allow and
// there is nothing a contained pod should be reaching.
func quarantinePolicy() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumClusterwideNetworkPolicy",
		"metadata": map[string]any{
			"name": quarantinePolicyName,
			"annotations": map[string]any{
				annotationCreatedBy: "sentinel-quarantine",
			},
		},
		"spec": map[string]any{
			"description": "Managed by K8s Sentinel. Selects pods labelled " +
				QuarantineLabel + "=true and cuts them off from the network, " +
				"except for the kubelet probes that keep them alive.",
			"endpointSelector": map[string]any{
				"matchLabels": map[string]any{QuarantineLabel: "true"},
			},
			"ingress": []any{
				map[string]any{"fromEntities": []any{"host", "health"}},
			},
			"egressDeny": []any{
				map[string]any{"toEntities": []any{"all"}},
			},
		},
	}}
}

// anpGVR is the cluster-wide policy kind a CNI other than Cilium may serve.
var anpGVR = schema.GroupVersionResource{
	Group: "policy.networking.k8s.io", Version: "v1alpha1", Resource: "adminnetworkpolicies",
}

// adminQuarantinePolicy does the containing where there is no Cilium but the
// cluster serves AdminNetworkPolicy. A NetworkPolicy would not do: its rules
// only add up, so a pod another policy allows traffic to would stay reachable.
// An AdminNetworkPolicy can deny, and at priority 0 nothing overrides it.
//
// Ingress is denied from every pod, and a node is not a pod, so the kubelet's
// probes still arrive, for the reason given on quarantinePolicy.
func adminQuarantinePolicy() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "policy.networking.k8s.io/v1alpha1",
		"kind":       "AdminNetworkPolicy",
		"metadata": map[string]any{
			"name": quarantinePolicyName,
			"annotations": map[string]any{
				annotationCreatedBy: "sentinel-quarantine",
			},
		},
		"spec": map[string]any{
			"priority": int64(0),
			"subject": map[string]any{
				"pods": map[string]any{
					"namespaceSelector": map[string]any{},
					"podSelector": map[string]any{
						"matchLabels": map[string]any{QuarantineLabel: "true"},
					},
				},
			},
			"ingress": []any{
				map[string]any{
					"name":   "deny-in",
					"action": "Deny",
					"from":   []any{map[string]any{"namespaces": map[string]any{}}},
				},
			},
			"egress": []any{
				map[string]any{
					"name":   "deny-out",
					"action": "Deny",
					"to":     []any{map[string]any{"networks": []any{"0.0.0.0/0", "::/0"}}},
				},
			},
		},
	}}
}

// serves reports whether the cluster has the resource. Asked of the cluster
// rather than inferred from its version or its CNI's name.
func (s *Store) serves(gvr schema.GroupVersionResource) bool {
	list, err := s.typed.Discovery().ServerResourcesForGroupVersion(gvr.GroupVersion().String())
	if err != nil {
		return false
	}
	for _, r := range list.APIResources {
		if r.Name == gvr.Resource {
			return true
		}
	}
	return false
}

// ensureQuarantinePolicy creates the standing policy if it is not there yet, so
// the first quarantine does not silently do nothing. Cilium's kind where the
// cluster has it, as before; otherwise AdminNetworkPolicy.
//
// It says which policy that is, and whether this call made it.
func (s *Store) ensureQuarantinePolicy(ctx context.Context) (name string, created bool, err error) {
	if s.typed == nil {
		return "", false, fmt.Errorf("kubernetes client not initialised")
	}
	gvr, policy := ccnpGVR, quarantinePolicy
	if !s.serves(ccnpGVR) {
		if !s.serves(anpGVR) {
			return "", false, fmt.Errorf("quarantine needs Cilium or the AdminNetworkPolicy API, and this cluster has neither")
		}
		gvr, policy = anpGVR, adminQuarantinePolicy
	}
	made := policy()
	name = made.GetKind() + " " + quarantinePolicyName
	_, err = s.client.Resource(gvr).Get(ctx, quarantinePolicyName, metav1.GetOptions{})
	if err == nil {
		return name, false, nil
	}
	if !k8serrors.IsNotFound(err) {
		return "", false, fmt.Errorf("check quarantine policy: %w", err)
	}
	if _, err := s.client.Resource(gvr).Create(ctx, made, metav1.CreateOptions{}); err != nil {
		if k8serrors.IsAlreadyExists(err) {
			return name, false, nil // another request got there first
		}
		return "", false, fmt.Errorf("create quarantine policy: %w", err)
	}
	return name, true, nil
}

// Quarantined is what quarantine puts on a pod, and the cluster-wide policy
// that makes the label mean something. Empty is a pod that is not contained.
type Quarantined struct {
	Label  string `json:"label,omitempty"`
	By     string `json:"quarantinedBy,omitempty"`
	At     string `json:"quarantinedAt,omitempty"`
	Policy string `json:"policy,omitempty"`
	// What keeping changes: see KeptHash.
	TemplateHash string `json:"podTemplateHash,omitempty"`
	Kept         string `json:"kept,omitempty"`
	KeptFrom     string `json:"keptFrom,omitempty"`
	// Why not, when keep was asked for and the pod is quarantined without it.
	NotKept string `json:"notKept,omitempty"`
}

func quarantinedOf(p *corev1.Pod, policy string) Quarantined {
	q := Quarantined{
		By: p.Annotations[quarantineByAnnotation], At: p.Annotations[quarantineAtAnnotation], Policy: policy,
		TemplateHash: p.Labels[podTemplateHashLabel], KeptFrom: p.Annotations[keptFromAnnotation],
	}
	if v, ok := p.Labels[QuarantineLabel]; ok {
		q.Label = QuarantineLabel + "=" + v
	}
	if isKept(p) {
		q.Kept = "yes"
	}
	return q
}

func isKept(p *corev1.Pod) bool { return p.Labels[podTemplateHashLabel] == KeptHash }

// deploymentOf names the Deployment whose pod this is: one owned by a
// ReplicaSet that selects by pod-template-hash and is itself a Deployment's.
// Empty for any other pod.
func (s *Store) deploymentOf(ctx context.Context, p *corev1.Pod) (string, error) {
	owner := metav1.GetControllerOf(p)
	if owner == nil || owner.Kind != "ReplicaSet" {
		return "", nil
	}
	rs, err := s.typed.AppsV1().ReplicaSets(p.Namespace).Get(ctx, owner.Name, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("read ReplicaSet %s/%s: %w", p.Namespace, owner.Name, err)
	}
	if rs.Spec.Selector == nil || rs.Spec.Selector.MatchLabels[podTemplateHashLabel] == "" {
		return "", nil
	}
	if dep := metav1.GetControllerOf(rs); dep != nil && dep.Kind == "Deployment" {
		return dep.Name, nil
	}
	return "", nil
}

// Why a pod was quarantined and not kept, in words that are Sentinel's own:
// they go to whoever asked and into the Audit Log, and what the cluster says
// can quote what was sent to it.
const (
	// NotADeployments is the one reason that is not a failure: for such a pod
	// keep is never offered.
	NotADeployments = "it is not a Deployment's"

	notKeptDeleting = "it is already being deleted"
	notKeptUnread   = "its ReplicaSet could not be read"
	notKeptBusy     = "it kept changing while Sentinel tried"
	notKeptReleased = "it is no longer quarantined"
	notKeptRefused  = "the cluster refused the change"
)

// keptFrom is what the kept-from annotation of this pod would say, or why
// the pod cannot be kept.
//
// Only a Deployment's pod can. A StatefulSet would never replace the member
// taken out of it, and for a DaemonSet or a Job the label to change is often
// the one a Tracing Policy selects by, so keeping would end the protection.
func (s *Store) keptFrom(ctx context.Context, p *corev1.Pod) (from, not string) {
	if p.DeletionTimestamp != nil {
		return "", notKeptDeleting
	}
	dep, err := s.deploymentOf(ctx, p)
	if err != nil {
		return "", notKeptUnread
	}
	if dep == "" {
		return "", NotADeployments
	}
	return dep + "/" + p.Labels[podTemplateHashLabel], ""
}

// Keepable reports whether keep is offered for the pod.
func (s *Store) Keepable(ctx context.Context, namespace, pod string) bool {
	if s.typed == nil {
		return false
	}
	p, err := s.typed.CoreV1().Pods(namespace).Get(ctx, pod, metav1.GetOptions{})
	if err != nil {
		return false
	}
	_, not := s.keptFrom(ctx, p)
	return not == ""
}

// podMeta is the metadata of a merge patch of a pod.
type podMeta struct {
	// Set, the patch is refused when the pod has changed since it was read.
	ResourceVersion string             `json:"resourceVersion,omitempty"`
	Labels          map[string]*string `json:"labels"`
	Annotations     map[string]*string `json:"annotations,omitempty"`
}

// keep takes a quarantined pod out of its ReplicaSet, and says why not when
// it could not. p is the pod as it was last read.
//
// The change is made on the condition that the pod is still as it was read:
// between the two a rollout may have begun to delete it, or someone released
// it, and neither is to be reported as kept. A pod that changed is read again
// and decided again, four times in about a third of a second; one that
// changes faster than that is not kept, and is quarantined all the same.
func (s *Store) keep(ctx context.Context, p *corev1.Pod) (last *corev1.Pod, not string) {
	namespace, name := p.Namespace, p.Name
	last = p
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		if p == nil {
			read, err := s.typed.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				not = notKeptRefused
				return nil
			}
			p, last = read, read
		}
		not = ""
		if isKept(p) {
			return nil
		}
		if p.Labels[QuarantineLabel] != "true" {
			not = notKeptReleased
			return nil
		}
		from, why := s.keptFrom(ctx, p)
		if why != "" {
			not = why
			return nil
		}
		hash := KeptHash
		after, err := s.patchPod(ctx, namespace, name, podMeta{
			ResourceVersion: p.ResourceVersion,
			Labels:          map[string]*string{podTemplateHashLabel: &hash},
			Annotations:     map[string]*string{keptFromAnnotation: &from},
		})
		switch {
		case err == nil:
			last = after
		case k8serrors.IsConflict(err):
			p = nil
			return err
		default:
			not = notKeptRefused
		}
		return nil
	})
	if err != nil {
		not = notKeptBusy
	}
	return last, not
}

// Quarantine contains a pod. The policy is ensured first: labelling a pod when
// nothing selects the label would report success and contain nothing.
//
// It returns what the pod carried before and carries now, for the Audit Log.
// The policy is in the first only when it was there already: the first
// quarantine on a cluster is what creates it.
//
// Isolation comes first. With keep, the pod is quarantined by the same single
// change as without, and only then taken out of its Deployment (see KeptHash)
// by a second. Whatever stops the second, the pod is quarantined: now says
// that it was not kept and why, and there is no error. The state in between,
// quarantined and not kept, is what every quarantine was before there was
// keep; kept and not quarantined never occurs.
//
// To keep a pod that is quarantined already, and not quarantine it: see Keep.
func (s *Store) Quarantine(ctx context.Context, namespace, pod, by string, keep bool) (was, now Quarantined, err error) {
	if namespace == "" || pod == "" {
		return was, now, fmt.Errorf("namespace and pod are required")
	}
	policy, created, err := s.ensureQuarantinePolicy(ctx)
	if err != nil {
		return was, now, err
	}
	at := s.typed.CoreV1().Pods(namespace)
	p, err := at.Get(ctx, pod, metav1.GetOptions{})
	if err == nil {
		was = quarantinedOf(p, policy)
	}
	if created {
		was.Policy = ""
	}
	yes, when := "true", time.Now().UTC().Format(time.RFC3339)
	p, err = s.patchPod(ctx, namespace, pod, podMeta{
		Labels:      map[string]*string{QuarantineLabel: &yes},
		Annotations: map[string]*string{quarantineByAnnotation: &by, quarantineAtAnnotation: &when},
	})
	if err != nil {
		if created {
			// The pod is as it was, and the policy is there that was not.
			return Quarantined{}, Quarantined{Policy: policy}, err
		}
		return was, now, err
	}
	s.invalidateAttribution()
	if !keep {
		return was, quarantinedOf(p, policy), nil
	}
	kept, not := s.keep(ctx, p)
	now = quarantinedOf(kept, policy)
	if not != "" {
		now.Kept, now.NotKept = "no", not
	}
	return was, now, nil
}

// Keep takes a pod that is quarantined out of its Deployment, and does
// nothing else: for a pod quarantined without keep, or by v0.99. Who
// quarantined it and when stay as they are.
//
// It never quarantines. The list it is asked from may be older than a
// release, and a pod somebody let go is not to be cut off again by a button
// that says Keep: not says so, and the pod is as it was. The change carries
// the version the pod was read at (see keep), so a release in between is seen.
func (s *Store) Keep(ctx context.Context, namespace, pod string) (was, now Quarantined, not string, err error) {
	if s.typed == nil {
		return was, now, "", fmt.Errorf("no cluster connection")
	}
	p, err := s.typed.CoreV1().Pods(namespace).Get(ctx, pod, metav1.GetOptions{})
	if err != nil {
		return was, now, "", podError(namespace, pod, err)
	}
	last, not := s.keep(ctx, p)
	return quarantinedOf(p, ""), quarantinedOf(last, ""), not, nil
}

// Release lets a pod back onto the network by removing the label. The
// annotations go with it, so a pod quarantined again later does not carry the
// previous decision's timestamp.
//
// A kept pod stays outside its Deployment: put back, its ReplicaSet would
// have one pod too many and delete one at once, possibly a healthy one. And
// Sentinel deletes no pod.
//
// It returns what the pod carried before and carries now, for the Audit Log.
func (s *Store) Release(ctx context.Context, namespace, pod string) (was, now Quarantined, err error) {
	if s.typed != nil {
		if before, err := s.typed.CoreV1().Pods(namespace).Get(ctx, pod, metav1.GetOptions{}); err == nil {
			was = quarantinedOf(before, "")
		}
	}
	after, err := s.patchPod(ctx, namespace, pod, podMeta{
		Labels:      map[string]*string{QuarantineLabel: nil},
		Annotations: map[string]*string{quarantineByAnnotation: nil, quarantineAtAnnotation: nil},
	})
	if err != nil {
		return was, now, err
	}
	s.invalidateAttribution()
	// The denials in the topology buffer were caused by the policy just lifted,
	// so they describe a state that no longer exists.
	s.PruneBlockedFor(namespace, pod)
	return was, quarantinedOf(after, ""), nil
}

func (s *Store) patchPod(ctx context.Context, namespace, pod string, m podMeta) (*corev1.Pod, error) {
	if s.typed == nil {
		return nil, fmt.Errorf("kubernetes client not initialised")
	}
	patch, _ := json.Marshal(map[string]podMeta{"metadata": m})
	patched, err := s.typed.CoreV1().Pods(namespace).Patch(
		ctx, pod, types.MergePatchType, patch, metav1.PatchOptions{})
	if err != nil {
		return nil, podError(namespace, pod, err)
	}
	return patched, nil
}

// podError says why a pod could not be read or labelled.
func podError(namespace, pod string, err error) error {
	switch {
	case k8serrors.IsNotFound(err):
		// The commonest refusal by far: events outlive the pods that raised them,
		// so the button is still there on an event whose workload was replaced
		// hours ago. "not found" alone reads like a bug in Sentinel.
		return fmt.Errorf("pod %s/%s no longer exists; it was probably replaced since this event",
			namespace, pod)
	case k8serrors.IsForbidden(err) && strings.Contains(err.Error(), "security context constraint"):
		// OpenShift checks a pod again when it is changed, against what the
		// one changing it and the pod's own ServiceAccount may use. A pod an
		// administrator made directly runs under the administrator's rights,
		// which neither has.
		return fmt.Errorf("OpenShift refused the label on pod %s/%s: it runs under a security context constraint that neither its ServiceAccount nor Sentinel may use, as a pod created directly by an administrator does",
			namespace, pod)
	case k8serrors.IsForbidden(err):
		return fmt.Errorf("not allowed to label pod %s/%s; the ClusterRole needs pods/patch: %w",
			namespace, pod, err)
	default:
		return fmt.Errorf("label pod %s/%s: %w", namespace, pod, err)
	}
}

// ListQuarantined returns every contained pod, read from the cluster rather than
// from anything Sentinel keeps — the label is the state.
func (s *Store) ListQuarantined(ctx context.Context) ([]QuarantinedPod, error) {
	if s.typed == nil {
		return nil, fmt.Errorf("kubernetes client not initialised")
	}
	list, err := s.typed.CoreV1().Pods("").List(ctx, metav1.ListOptions{
		LabelSelector: QuarantineLabel + "=true",
	})
	if err != nil {
		return nil, err
	}
	readsState := len(list.Items) > 0 && s.serves(ciliumEndpointGVR)
	out := make([]QuarantinedPod, 0, len(list.Items))
	for _, p := range list.Items {
		state := ""
		if readsState {
			state = s.quarantineState(ctx, p.Namespace, p.Name, p.Annotations[quarantineAtAnnotation])
		}
		q := QuarantinedPod{
			Namespace: p.Namespace,
			Pod:       p.Name,
			Node:      p.Spec.NodeName,
			By:        p.Annotations[quarantineByAnnotation],
			At:        p.Annotations[quarantineAtAnnotation],
			State:     state,
		}
		if kept := isKept(&p); kept {
			q.Kept = &kept
			q.Deployment, _, _ = strings.Cut(p.Annotations[keptFromAnnotation], "/")
		} else if p.DeletionTimestamp != nil {
			// It cannot be kept any more, so there is nothing to offer.
		} else if dep, _ := s.deploymentOf(ctx, &p); dep != "" {
			q.Kept, q.Deployment = &kept, dep
		}
		out = append(out, q)
	}
	return out, nil
}

// quarantineState reads from the pod's CiliumEndpoint whether the quarantine
// is in force. The endpoint's identity carrying the label is the moment new
// connections are refused and open ones are cut; both were measured against it.
func (s *Store) quarantineState(ctx context.Context, namespace, pod, at string) string {
	cep, err := s.client.Resource(ciliumEndpointGVR).Namespace(namespace).Get(ctx, pod, metav1.GetOptions{})
	switch {
	case err == nil:
		labels, _, _ := unstructured.NestedStringSlice(cep.Object, "status", "identity", "labels")
		for _, l := range labels {
			if l == "k8s:"+QuarantineLabel+"=true" {
				return QuarantineIsolated
			}
		}
	case !k8serrors.IsNotFound(err):
		return "" // not allowed to read it, or the API server did not answer
	}
	// Not yet, or no endpoint at all, as a pod on the host network has none.
	if t, err := time.Parse(time.RFC3339, at); err == nil && time.Since(t) > quarantineStallAfter {
		return QuarantineStalled
	}
	return QuarantineIsolating
}

// IsQuarantined reports whether a pod is contained, from the attribution cache
// the topology already builds — the pod labels are in it, so this costs no
// extra call to the API server.
func (s *Store) IsQuarantined(ctx context.Context, namespace, pod string) bool {
	labels, ok := s.cachedAttribution(ctx).podLabels[namespace+"/"+pod]
	return ok && labels[QuarantineLabel] == "true"
}

// rereadAttribution has the policies and pod labels read again on their next
// use, at most every ten seconds, and reports whether it did.
func (s *Store) rereadAttribution() bool {
	s.attrMu.Lock()
	defer s.attrMu.Unlock()
	if time.Since(s.attrReread) < 10*time.Second {
		return false
	}
	s.attrReread = time.Now()
	s.attrExpiry = time.Time{}
	return true
}

// invalidateAttribution drops the cached pod labels so a quarantine shows on the
// topology at once rather than after the cache's own 30 seconds.
func (s *Store) invalidateAttribution() {
	s.attrMu.Lock()
	s.attrExpiry = time.Time{}
	s.attrMu.Unlock()
}
