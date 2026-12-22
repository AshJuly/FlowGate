package daemon

import "testing"

func TestParseStatStartTicks(t *testing.T) {
	// comm 含空格与括号的极端情况；starttime 为字段 22。
	stat := "1234 (system (server) proc) S 1 1234 1234 0 -1 4194560 100 0 0 0 10 5 0 0 20 0 50 0 987654 1000000"
	v, ok := parseStatStartTicks(stat)
	if !ok || v != 987654 {
		t.Fatalf("got %d ok=%v, want 987654", v, ok)
	}
	if _, ok := parseStatStartTicks("garbage"); ok {
		t.Fatal("garbage should not parse")
	}
	if _, ok := parseStatStartTicks("1 (init) S 0"); ok {
		t.Fatal("short stat should not parse")
	}
}
