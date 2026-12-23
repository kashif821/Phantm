package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kashif821/phantm/internal/policy"
)

func TestCollectGoFilesFiltersEntries(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, data string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	validSource := "package sample\n\nfunc run() {}\n"
	mustWrite("legit.go", validSource)
	mustWrite("small.go", "package x")
	mustWrite("notes.txt", validSource)
	mustWrite(".hidden.go", validSource)
	mustWrite(".git/hook.go", validSource)
	mustWrite("vendor/vendor.go", validSource)
	mustWrite("node_modules/module.go", validSource)
	mustWrite("venv/venv.go", validSource)
	mustWrite("large.go", "package large\n"+string(make([]byte, policy.MaxFileSize+1)))

	real := filepath.Join(root, ".git", "real.go")
	if err := os.Symlink(real, filepath.Join(root, "link.go")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	files, err := CollectGoFiles(root)
	if err != nil {
		t.Fatalf("CollectGoFiles: %v", err)
	}
	if len(files) != 1 || filepath.Base(files[0]) != "legit.go" {
		t.Fatalf("unexpected files: %v", files)
	}
}

func TestCollectGoFilesReturnsWalkError(t *testing.T) {
	if _, err := CollectGoFiles(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing directory")
	}
}
