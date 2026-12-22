package procs

import "testing"

func TestIsDaemonArgs(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"/data/adb/modules/ashflow/bin/flowgate", "service"}, true},
		{[]string{"/data/adb/modules_update/ashflow/bin/flowgate", "service"}, true},
		{[]string{"/data/adb/modules/ashflow/bin/flowgate", "api", "status"}, false},
		{[]string{"/data/adb/modules/ashflow/bin/flowgate", "_job", "x"}, false},
		{[]string{"/data/adb/modules/ashflow/bin/flowgate", "init"}, false},
		{[]string{"/data/adb/modules/ashflow/bin/flowgate"}, false},
		{[]string{"/data/adb/modules/ashflow/bin/mihomo", "-d", "/data/adb/ashflow/runtime"}, false},
		{nil, false},
	}
	for _, c := range cases {
		if got := IsDaemonArgs(c.args); got != c.want {
			t.Errorf("IsDaemonArgs(%v) = %v, want %v", c.args, got, c.want)
		}
	}
}

func TestIsMihomoArgs(t *testing.T) {
	if !IsMihomoArgs([]string{"/data/adb/modules/ashflow/bin/mihomo", "-d", "/x", "-f", "/y"}) {
		t.Error("mihomo cmdline should match")
	}
	if IsMihomoArgs([]string{"/data/adb/modules/ashflow/bin/flowgate", "service"}) {
		t.Error("flowgate cmdline should not match mihomo")
	}
	if IsMihomoArgs(nil) {
		t.Error("nil should not match")
	}
}
