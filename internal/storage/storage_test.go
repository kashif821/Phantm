package storage

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kashif821/phantm/internal/config"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".phantm", "phantm.db")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestOpenCreatesPrivateDatabase(t *testing.T) {
	store := openTestStore(t)
	info, err := os.Stat(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("database mode = %o, want 600", got)
	}
	parent, err := os.Stat(filepath.Dir(store.Path()))
	if err != nil {
		t.Fatal(err)
	}
	if got := parent.Mode().Perm(); got != 0o700 {
		t.Fatalf("database directory mode = %o, want 700", got)
	}
}

func TestOpenRejectsInsecureDatabasePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "phantm.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions, got %v", err)
	}
}

func TestOpenRejectsSymlinkDatabase(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.db")
	if err := os.WriteFile(real, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error, got %v", err)
	}
}

func TestCreateScanRecordReturnsHexID(t *testing.T) {
	store := openTestStore(t)
	id, err := store.CreateScanRecord("/some/path", 42)
	if err != nil {
		t.Fatalf("CreateScanRecord: %v", err)
	}
	if len(id) != 32 {
		t.Fatalf("scan id length = %d", len(id))
	}
	if _, err := hex.DecodeString(id); err != nil {
		t.Fatalf("scan id is not hex: %v", err)
	}
}

func TestSaveFindingsAndSummary(t *testing.T) {
	store := openTestStore(t)
	scanID, err := store.CreateScanRecord("/target", 2)
	if err != nil {
		t.Fatal(err)
	}
	findings := []FindingRecord{
		{FilePath: "a.go", LineNumber: "10", Severity: "HIGH", VulnType: "RCE", Description: "bad"},
		{FilePath: "b.go", LineNumber: "20", Severity: "LOW", VulnType: "INFO", Description: "meh"},
	}
	if err := store.SaveFindings(scanID, findings); err != nil {
		t.Fatalf("SaveFindings: %v", err)
	}
	if err := store.UpdateScanSummary(scanID, len(findings)); err != nil {
		t.Fatalf("UpdateScanSummary: %v", err)
	}

	rows, err := store.FindingsForScan(scanID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("findings = %d, want 2", len(rows))
	}
	if rows[0].Severity != "HIGH" {
		t.Fatalf("first severity = %q, want HIGH", rows[0].Severity)
	}

	scans, err := store.RecentScans(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(scans) != 1 || scans[0].TotalFindings != 2 || scans[0].FilesScanned != 2 {
		t.Fatalf("unexpected scans: %+v", scans)
	}
}

func TestSaveFindingsEnforcesForeignKey(t *testing.T) {
	store := openTestStore(t)
	err := store.SaveFindings("missing-scan", []FindingRecord{{
		FilePath: "a.go", Severity: "HIGH", VulnType: "RCE", Description: "bad",
	}})
	if err == nil {
		t.Fatal("expected foreign key error")
	}
}

func TestIntelCacheRoundTripAndExpiry(t *testing.T) {
	store := openTestStore(t)
	payload := map[string]any{"malicious": true, "score": 85}
	if err := store.SetIntelCache("artifact:1", "url", payload); err != nil {
		t.Fatal(err)
	}
	result, err := store.GetIntelCache("artifact:1", 24)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || result["malicious"] != true || result["score"] != float64(85) {
		t.Fatalf("unexpected cache result: %#v", result)
	}

	old := time.Now().UTC().Add(-3 * time.Hour).Format(time.RFC3339Nano)
	if _, err := store.db.Exec("UPDATE intel_cache SET timestamp = ? WHERE artifact_id = ?", old, "artifact:1"); err != nil {
		t.Fatal(err)
	}
	expired, err := store.GetIntelCache("artifact:1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if expired != nil {
		t.Fatalf("expected expired cache miss, got %#v", expired)
	}
	var count int
	if err := store.db.QueryRow("SELECT COUNT(*) FROM intel_cache WHERE artifact_id = ?", "artifact:1").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expired row was not deleted")
	}
}

func TestIntelCacheOverwritesExistingEntry(t *testing.T) {
	store := openTestStore(t)
	if err := store.SetIntelCache("artifact", "ip", map[string]any{"abuseConfidenceScore": 10}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntelCache("artifact", "ip", map[string]any{"abuseConfidenceScore": 95}); err != nil {
		t.Fatal(err)
	}
	result, err := store.GetIntelCache("artifact", 48)
	if err != nil {
		t.Fatal(err)
	}
	if result["abuseConfidenceScore"] != float64(95) {
		t.Fatalf("score = %v", result["abuseConfidenceScore"])
	}
}

func TestScanByIDAndSeverityOrder(t *testing.T) {
	store := openTestStore(t)
	scanID, err := store.CreateScanRecord("/target", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveFindings(scanID, []FindingRecord{
		{FilePath: "a.go", Severity: "LOW", VulnType: "INFO", Description: "low"},
		{FilePath: "a.go", Severity: "CRITICAL", VulnType: "RCE", Description: "critical"},
		{FilePath: "a.go", Severity: "HIGH", VulnType: "RCE", Description: "high"},
		{FilePath: "a.go", Severity: "MEDIUM", VulnType: "LEAK", Description: "medium"},
	}); err != nil {
		t.Fatal(err)
	}

	scan, err := store.ScanByID(scanID)
	if err != nil {
		t.Fatalf("ScanByID: %v", err)
	}
	if scan.TargetPath != "/target" || scan.FilesScanned != 1 {
		t.Fatalf("unexpected scan: %+v", scan)
	}
	if _, err := store.ScanByID("missing"); !errors.Is(err, ErrScanNotFound) {
		t.Fatalf("expected ErrScanNotFound, got %v", err)
	}

	findings, err := store.FindingsForScan(scanID)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}
	for i, severity := range want {
		if findings[i].Severity != severity {
			t.Fatalf("position %d severity = %q, want %q", i, findings[i].Severity, severity)
		}
	}
}

func TestDatabasePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "phantm.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := DatabasePermissions(path); err != nil {
		t.Fatalf("private database rejected: %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := DatabasePermissions(path); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected permission error, got %v", err)
	}
	link := filepath.Join(t.TempDir(), "link.db")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := DatabasePermissions(link); !errors.Is(err, config.ErrSymlink) {
		t.Fatalf("expected symlink error, got %v", err)
	}
	if err := DatabasePermissions(filepath.Join(t.TempDir(), "missing.db")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected not-exist error, got %v", err)
	}
}

func TestLLMCacheRoundTripAndExpiry(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "phantm.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()
	if err := store.SetLLMCache("key", `[{"severity":"HIGH"}]`); err != nil {
		t.Fatalf("SetLLMCache: %v", err)
	}
	got, ok, err := store.GetLLMCache("key", time.Hour)
	if err != nil || !ok || got != `[{"severity":"HIGH"}]` {
		t.Fatalf("GetLLMCache = %q, %v, %v", got, ok, err)
	}
	if _, ok, err := store.GetLLMCache("missing", time.Hour); err != nil || ok {
		t.Fatalf("missing cache = ok:%v err:%v", ok, err)
	}
	if _, err := store.db.Exec("UPDATE llm_cache SET timestamp = ? WHERE cache_key = ?", time.Now().Add(-48*time.Hour).UTC().Format(time.RFC3339Nano), "key"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.GetLLMCache("key", time.Hour); err != nil || ok {
		t.Fatalf("expired cache = ok:%v err:%v", ok, err)
	}
}
