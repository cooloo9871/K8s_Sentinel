package k8s

import (
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestTheImagesAClusterRuns(t *testing.T) {
	d1, d2 := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	pod := func(ns, name string, phase corev1.PodPhase, images map[string]string, ids map[string]string) corev1.Pod {
		p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Status: corev1.PodStatus{Phase: phase}}
		for c, image := range images {
			p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: c, Image: image})
		}
		for c, id := range ids {
			p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, corev1.ContainerStatus{Name: c, ImageID: id})
		}
		return p
	}
	withInit := pod("shop", "cart-1", corev1.PodRunning, map[string]string{"app": "r.example.com/shop/cart:1"}, map[string]string{"app": "r.example.com/shop/cart@" + d1})
	withInit.Spec.InitContainers = []corev1.Container{{Name: "init", Image: "r.example.com/base/init:2"}}
	withInit.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "init", ImageID: "docker-pullable://r.example.com/base/init@" + d2}}
	withInit.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", Image: "busybox"}}}

	got := runningImages([]corev1.Pod{
		withInit,
		// A second replica is the same workload and image: one line.
		pod("shop", "cart-2", corev1.PodRunning, map[string]string{"app": "r.example.com/shop/cart:1"}, map[string]string{"app": "r.example.com/shop/cart@" + d1}),
		// Not started: no digest yet.
		pod("shop", "new-1", corev1.PodPending, map[string]string{"app": "r.example.com/shop/new:1"}, nil),
		// Nothing owns it.
		pod("pay", "alone", corev1.PodRunning, map[string]string{"app": "nginx"}, map[string]string{"app": "not a digest"}),
		// What the node reports is the ID of an image loaded into it, and the
		// name of a mirror it pulled from: neither is a digest of the
		// repository the Pod names.
		pod("pay", "loaded", corev1.PodRunning, map[string]string{"app": "r.example.com/pay/loaded:1"}, map[string]string{"app": d1}),
		pod("pay", "mirrored", corev1.PodRunning, map[string]string{"app": "r.example.com/pay/mirrored:1"}, map[string]string{"app": "mirror.example.com/pay/mirrored@" + d1}),
		// Docker Hub by its short name and its long one is one repository.
		pod("pay", "hub", corev1.PodRunning, map[string]string{"app": "nginx:1.29"}, map[string]string{"app": "docker.io/library/nginx@" + d2}),
		// Finished: it runs nothing.
		pod("pay", "done", corev1.PodSucceeded, map[string]string{"app": "r.example.com/pay/job:1"}, nil),
	}, map[string]Workload{
		"shop/cart-1": {Kind: "Deployment", Name: "cart"},
		"shop/cart-2": {Kind: "Deployment", Name: "cart"},
		"shop/new-1":  {Kind: "Deployment", Name: "new"},
	})
	want := []RunningImage{
		{"pay", "Pod", "alone", "nginx", ""},
		{"pay", "Pod", "hub", "nginx:1.29", d2},
		{"pay", "Pod", "loaded", "r.example.com/pay/loaded:1", ""},
		{"pay", "Pod", "mirrored", "r.example.com/pay/mirrored:1", ""},
		{"shop", "Deployment", "cart", "busybox", ""},
		{"shop", "Deployment", "cart", "r.example.com/base/init:2", d2},
		{"shop", "Deployment", "cart", "r.example.com/shop/cart:1", d1},
		{"shop", "Deployment", "new", "r.example.com/shop/new:1", ""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%+v\nwant\n%+v", got, want)
	}
}
