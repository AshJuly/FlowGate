package logx

import (
	"bytes"
	"strings"
	"testing"
)

func TestEmitAndParseJSONL(t *testing.T) {
	var buf bytes.Buffer
	SetOutput(&buf)
	defer SetOutput(nil)

	Warn("watchdog", "rule missing, reinstalling", "attempt", 1)
	Error("daemon", "startup failed", "err", "boom")

	entries := ParseLines(buf.String(), "daemon")
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d: %+v", len(entries), entries)
	}
	if entries[0].Level != "warn" || entries[0].Component != "watchdog" || !strings.Contains(entries[0].Message, "attempt=1") {
		t.Fatalf("unexpected entry 0: %+v", entries[0])
	}
	if entries[1].Level != "error" || entries[1].Component != "daemon" || !strings.Contains(entries[1].Message, "boom") {
		t.Fatalf("unexpected entry 1: %+v", entries[1])
	}
}

func TestParseMihomoLogfmtDoesNotGuessFromMessageBody(t *testing.T) {
	// Line with explicit level=warning containing "error:" and "failed:" in msg must stay "warn"
	lineWarn := `time="2026-12-23T10:00:00+08:00" level=warning msg="[TCP] dial Proxy error: timeout failed"`
	e1 := ParseLine(lineWarn, "core")
	if e1.Level != "warn" {
		t.Fatalf("explicit level=warning must not be promoted to error by body keywords, got %q", e1.Level)
	}

	// Plain unstructured line containing "error" / "failed" must NOT be guessed as error
	plain := `[service] probe returned error=none failed=0`
	e2 := ParseLine(plain, "daemon")
	if e2.Level != "info" {
		t.Fatalf("unstructured line must default to info without text guessing, got %q", e2.Level)
	}

	// Known captive portal web-redir DIRECT dns resolve noise downgrades to debug
	noise := `time="2026-12-23T10:00:00+08:00" level=warning msg="[TCP] dial DIRECT (match SubRules/(IN-NAME,web-redir)) --> www.googleapis.cn:80 error: dns resolve failed: couldn't find ip"`
	e3 := ParseLine(noise, "core")
	if e3.Level != "debug" {
		t.Fatalf("expected web-redir direct dns noise downgraded to debug, got %q", e3.Level)
	}

	// Explicit level=error stays error
	errLine := `time="2026-12-23T10:00:00+08:00" level=error msg="listen tcp :17894: bind: address already in use"`
	e4 := ParseLine(errLine, "core")
	if e4.Level != "error" || !strings.Contains(e4.Message, "17894") {
		t.Fatalf("unexpected error entry: %+v", e4)
	}
}
