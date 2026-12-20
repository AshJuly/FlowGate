package diag

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
