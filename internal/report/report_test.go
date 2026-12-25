package report

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/storage"
)

func seedDatabase(t *testing.T) (string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "phantm.db")
	store, err := storage.Open(path)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer store.Close()
	scanID, err := store.CreateScanRecord("/work/app", 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveFindings(scanID, []storage.FindingRecord{
		{
			FilePath:    "main.go",
			LineNumber:  "12",
			Severity:    "HIGH",
			VulnType:    "command injection",
			Description: "user input reaches exec.Command",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateScanSummary(scanID, 1); err != nil {
		t.Fatal(err)
	}
	return path, scanID
}

func TestLoadFromLatestAndByID(t *testing.T) {
	path, scanID := seedDatabase(t)

	data, err := LoadFrom(path, "")
	if err != nil {
		t.Fatalf("LoadFrom latest: %v", err)
	}
	if data == nil || data.Scan.ScanID != scanID || len(data.Findings) != 1 {
		t.Fatalf("unexpected latest data: %+v", data)
	}
	if data.Findings[0].FilePath != "main.go" || data.Scan.TotalFindings != 1 {
		t.Fatalf("unexpected finding or summary: %+v", data)
	}

	byID, err := LoadFrom(path, scanID)
	if err != nil || byID == nil || byID.Scan.ScanID != scanID {
		t.Fatalf("LoadFrom by ID: data=%+v err=%v", byID, err)
	}
	if _, err := LoadFrom(path, "missing"); !errors.Is(err, storage.ErrScanNotFound) {
		t.Fatalf("expected ErrScanNotFound, got %v", err)
	}
}

func TestLoadFromMissingOrEmptyDatabase(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.db")
	data, err := LoadFrom(missing, "")
	if err != nil || data != nil {
		t.Fatalf("missing database: data=%+v err=%v", data, err)
	}

	emptyPath := filepath.Join(t.TempDir(), "empty.db")
	store, err := storage.Open(emptyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	data, err = LoadFrom(emptyPath, "")
	if err != nil || data != nil {
		t.Fatalf("empty database: data=%+v err=%v", data, err)
	}
}

func TestLoadFromRejectsInsecureDatabase(t *testing.T) {
	path, _ := seedDatabase(t)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFrom(path, ""); !errors.Is(err, storage.ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions, got %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(t.TempDir(), "link.db")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFrom(link, ""); !errors.Is(err, config.ErrSymlink) {
		t.Fatalf("expected symlink error, got %v", err)
	}
}

func TestLoadFromPropagatesNotExistFromPermissionCheck(t *testing.T) {
	// A nonexistent path is handled before permission checks; ensure it stays a
	// clean miss rather than an error.
	data, err := LoadFrom(filepath.Join(t.TempDir(), "gone.db"), "id")
	if !errors.Is(err, fs.ErrNotExist) && err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if data != nil {
		t.Fatalf("expected nil data, got %+v", data)
	}
}

func TestPlainRendersReport(t *testing.T) {
	path, scanID := seedDatabase(t)
	data, err := LoadFrom(path, scanID)
	if err != nil {
		t.Fatal(err)
	}
	data.Findings[0].Description = "line one\tline two\nline three"

	var out bytes.Buffer
	if err := Plain(&out, data); err != nil {
		t.Fatalf("Plain: %v", err)
	}
	text := out.String()
	for _, expected := range []string{
		"Phantm Scan Report",
		"Scan ID: " + scanID,
		"Target: /work/app",
		"Total findings: 1",
		"FILE",
		"main.go",
		"HIGH",
		"command injection",
		"line one line two line three",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("missing %q in report:\n%s", expected, text)
		}
	}
}

func TestPlainNoScansAndNoFindings(t *testing.T) {
	var out bytes.Buffer
	if err := Plain(&out, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No scans") {
		t.Fatalf("unexpected output: %s", out.String())
	}

	out.Reset()
	data := &Data{Scan: storage.ScanSummary{ScanID: "abc", TargetPath: "/x"}}
	if err := Plain(&out, data); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No findings recorded") {
		t.Fatalf("unexpected output: %s", out.String())
	}
}
