package diag

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flowgate/internal/config"
)

func TestReadLogTailAndTruncate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "boot.log")
	var b strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&b, "line-%d %s\n", i, strings.Repeat("x", 40))
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	tail := ReadLogTail(path, 5)
	if !strings.Contains(tail, "line-19999") || strings.Contains(tail, "line-19990") {
		t.Fatalf("unexpected tail: %q", tail)
	}
	if got := len(strings.Split(ReadLogTail(path, 99999), "\n")); got > 2000 {
		t.Fatalf("lines cap 2000 expected, got %d", got)
	}
	TruncateLogFile(path)
	info, err := os.Stat(path)
	if err != nil || info.Size() > MaxLogBytes {
		t.Fatalf("log must be truncated to <=512KB, size=%v err=%v", info.Size(), err)
	}
	if !strings.Contains(ReadLogTail(path, 3), "line-19999") {
		t.Fatal("truncate must keep the tail")
	}
}

func TestImportBackupRejectsInvalidSubContent(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	cfg := config.DefaultConfig()
	bad := `{"format":"ashflow_backup","config":{"selected_packages":["com.example.app"],"domain_rules":["github.com"],"subs":[{"id":"sub_bad1","name":"Bad","format":"clash","count":1,"updated_at":"2026-01-01T00:00:00Z"}],"active_sub":"sub_bad1"},"subs":[{"id":"sub_bad1","name":"Bad","format":"clash","count":1,"updated_at":"2026-01-01T00:00:00Z","content":"not a subscription at all !!!"}]}`
	if _, err := ImportBackup(cfg, ImportBackupRequest{Content: bad, ImportSubs: true, ImportSettings: true}); err == nil {
		t.Fatal("invalid sub content must be rejected before writing")
	}
	if _, err := os.Stat(config.SubFilePath("sub_bad1")); !os.IsNotExist(err) {
		t.Fatal("rejected backup must not write sub file")
	}
	badDomain := `{"format":"ashflow_backup","config":{"selected_packages":[],"domain_rules":["evil.com,DIRECT"]}}`
	if _, err := ImportBackup(cfg, ImportBackupRequest{Content: badDomain, ImportSettings: true}); err == nil {
		t.Fatal("domain rule with comma must be rejected")
	}
}

func TestDetectConflictModulesInDir(t *testing.T) {
	dir := t.TempDir()
	// Own module -> ignored
	_ = os.MkdirAll(filepath.Join(dir, "ashflow"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "ashflow", "module.prop"), []byte("id=ashflow\nname=FlowGate\n"), 0o644)
	// Enabled conflicting module -> detected
	_ = os.MkdirAll(filepath.Join(dir, "box_for_root"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "box_for_root", "module.prop"), []byte("id=box_for_root\nname=Box4Magisk\n"), 0o644)
	// Disabled conflicting module -> ignored
	_ = os.MkdirAll(filepath.Join(dir, "ksu_proxy"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "ksu_proxy", "disable"), []byte(""), 0o644)
	// Unrelated module -> ignored
	_ = os.MkdirAll(filepath.Join(dir, "zygisk_lsposed"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "zygisk_lsposed", "module.prop"), []byte("id=zygisk_lsposed\nname=LSPosed\n"), 0o644)

	got := detectConflictModulesInDir(dir)
	if len(got) != 1 || !strings.Contains(got[0], "box_for_root") {
		t.Fatalf("expected only box_for_root conflict, got %v", got)
	}
}

func TestCleanupStaleJobsAndParseTrace(t *testing.T) {
	dir := t.TempDir()
	oldTime := time.Now().Add(-4 * time.Hour)
	for i := 0; i < 6; i++ {
		p := filepath.Join(dir, fmt.Sprintf("job_%02d.json", i))
		_ = os.WriteFile(p, []byte("{}"), 0o600)
		if i < 2 {
			_ = os.Chtimes(p, oldTime, oldTime)
		} else {
			ts := time.Now().Add(-time.Duration(10-i) * time.Minute)
			_ = os.Chtimes(p, ts, ts)
		}
	}
	CleanupStaleJobs(dir, 2*time.Hour, 2)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 newest jobs kept after cleanup, got %d", len(entries))
	}

	ip, loc, colo := parseCloudflareTrace("fl=123\nip=203.0.113.10\nloc=JP\ncolo=NRT\n")
	if ip != "203.0.113.10" || loc != "JP" || colo != "NRT" {
		t.Fatalf("unexpected trace parse: ip=%q loc=%q colo=%q", ip, loc, colo)
	}
}
