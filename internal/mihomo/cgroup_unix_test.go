//go:build !windows

package mihomo

import "testing"

func TestIsTrappedCgroupContent(t *testing.T) {
	// Root cgroup on Android includes "2:freezer:/" and must NOT trigger false positive escape spam
	rootCgroup := "5:cpuset:/\n4:cpu:/\n2:freezer:/\n0::/\n"
	if isTrappedCgroupContent(rootCgroup) {
		t.Fatalf("root cgroup must not be reported as trapped: %q", rootCgroup)
	}
	// Real Android app uid cgroup
	if !isTrappedCgroupContent("0::/uid_10234/pid_9876\n") {
		t.Fatal("uid_ cgroup must be detected as trapped")
	}
	// Real non-root freezer cgroup
	if !isTrappedCgroupContent("2:freezer:/frozen\n0::/\n") {
		t.Fatal("non-root freezer cgroup must be detected as trapped")
	}
}
