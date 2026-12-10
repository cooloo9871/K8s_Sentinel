package main

import "testing"

func TestAContainersMemoryLimitIsRead(t *testing.T) {
	for text, want := range map[string]int64{
		"268435456\n":         268435456, // 256Mi
		"max\n":               0,         // cgroup v2 without a limit
		"9223372036854771712": 0,         // cgroup v1 without a limit
		"":                    0,
	} {
		if got := containerMemoryLimit(text); got != want {
			t.Errorf("limit of %q = %d, want %d", text, got, want)
		}
	}
}
