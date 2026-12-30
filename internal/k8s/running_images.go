package k8s

import (
	"context"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/cooloo9871/K8s_Sentinel/internal/imagesig"
)

// RunningImage is an image a workload runs: the name as its Pod has it, and
// the digest the node reports for it; "" while no container has started,
// and when what the node reports is not a digest of that image's repository.
type RunningImage struct {
	Namespace string
	// Kind and Name are the workload, or "Pod" and the Pod's name for a Pod
	// that nothing owns.
	Kind   string
	Name   string
	Image  string
	Digest string
}

// RunningImages lists the images of every Pod, once for each workload, name
// and digest. Init and ephemeral containers are among them.
func (s *Store) RunningImages(ctx context.Context) ([]RunningImage, error) {
	if s.typed == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	pods, err := s.typed.CoreV1().Pods("").List(ctx, fromCache)
	if err != nil {
		return nil, err
	}
	return runningImages(pods.Items, s.CachedPodWorkloads(ctx)), nil
}

func runningImages(pods []corev1.Pod, workloads map[string]Workload) []RunningImage {
	seen := map[RunningImage]bool{}
	for _, pod := range pods {
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		w, ok := workloads[pod.Namespace+"/"+pod.Name]
		if !ok {
			w = Workload{Kind: "Pod", Name: pod.Name}
		}
		reported := map[string]string{}
		statuses := append(append(append([]corev1.ContainerStatus{}, pod.Status.InitContainerStatuses...), pod.Status.ContainerStatuses...), pod.Status.EphemeralContainerStatuses...)
		for _, st := range statuses {
			reported[st.Name] = st.ImageID
		}
		add := func(name, image string) {
			if image != "" {
				seen[RunningImage{Namespace: pod.Namespace, Kind: w.Kind, Name: w.Name, Image: image, Digest: runningDigest(image, reported[name])}] = true
			}
		}
		for _, c := range pod.Spec.InitContainers {
			add(c.Name, c.Image)
		}
		for _, c := range pod.Spec.Containers {
			add(c.Name, c.Image)
		}
		for _, c := range pod.Spec.EphemeralContainers {
			add(c.Name, c.Image)
		}
	}
	out := make([]RunningImage, 0, len(seen))
	for im := range seen {
		out = append(out, im)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case a.Namespace != b.Namespace:
			return a.Namespace < b.Namespace
		case a.Kind != b.Kind:
			return a.Kind < b.Kind
		case a.Name != b.Name:
			return a.Name < b.Name
		case a.Image != b.Image:
			return a.Image < b.Image
		}
		return a.Digest < b.Digest
	})
	return out
}

// runningDigest is the digest a node reports for a container, when it is one
// its image's registry can be asked about: "repository@sha256:…" of the
// repository the Pod names, with a runtime's prefix before it on older nodes.
//
// What a node reports is not always that. For an image loaded into the node
// it is the image's own ID, which no registry knows; for one pulled through a
// mirror it names the mirror. Neither says anything of a signature beside the
// image the Pod names, so for those there is no digest.
func runningDigest(image, imageID string) string {
	if i := strings.Index(imageID, "://"); i >= 0 {
		imageID = imageID[i+3:]
	}
	repo, digest, ok := strings.Cut(imageID, "@")
	if !ok || !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
		return ""
	}
	named, err := imagesig.ParseRef(image)
	if err != nil {
		return ""
	}
	from, err := imagesig.ParseRef(repo)
	if err != nil || from.Registry != named.Registry || from.Repository != named.Repository {
		return ""
	}
	return digest
}
