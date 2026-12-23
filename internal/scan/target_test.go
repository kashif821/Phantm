package scan

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveTargetValidatesWorkspace(t *testing.T) {
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace")
	if err := os.MkdirAll(filepath.Join(workspace, "pkg"), 0o700); err != nil {
		t.Fatal(err)
	}
	source := "package sample\n\nfunc add(a, b int) int { return a + b }\n"
	file := filepath.Join(workspace, "pkg", "main.go")
	if err := os.WriteFile(file, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}

	dir, err := ResolveTarget(".", workspace)
	if err != nil {
		t.Fatalf("resolve directory: %v", err)
	}
	if !dir.IsDir {
		t.Fatal("expected directory target")
	}

	f, err := ResolveTarget("pkg/main.go", workspace)
	if err != nil {
		t.Fatalf("resolve file: %v", err)
	}
	if f.IsDir || f.Path != file || f.Size != int64(len(source)) {
		t.Fatalf("unexpected file target: %+v", f)
	}

	files, err := FilesForTarget(f)
	if err != nil || len(files) != 1 || files[0] != file {
		t.Fatalf("FilesForTarget(file) = %v, %v", files, err)
	}
	files, err = FilesForTarget(dir)
	if err != nil || len(files) != 1 || files[0] != file {
		t.Fatalf("FilesForTarget(dir) = %v, %v", files, err)
	}
}

func TestResolveTargetRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "real.go")
	if err := os.WriteFile(file, []byte("package x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.go")
	if err := os.Symlink(file, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := ResolveTarget("link.go", root); !errors.Is(err, ErrSymlinkTarget) {
		t.Fatalf("expected ErrSymlinkTarget, got %v", err)
	}
}

func TestResolveTargetRejectsEscape(t *testing.T) {
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace")
	outside := filepath.Join(root, "outside.go")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("package x\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := ResolveTarget("../outside.go", workspace); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape, got %v", err)
	}
	if _, err := ResolveTarget(outside, workspace); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected absolute escape error, got %v", err)
	}
	if err := os.Symlink(root, filepath.Join(workspace, "linkdir")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := ResolveTarget("linkdir/outside.go", workspace); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected intermediate symlink escape, got %v", err)
	}
}

func TestResolveTargetRejectsInvalidInputs(t *testing.T) {
	workspace := t.TempDir()
	for _, target := range []string{"", "missing.go", "bad\x00name.go"} {
		if _, err := ResolveTarget(target, workspace); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("ResolveTarget(%q) err = %v, want ErrInvalidTarget", target, err)
		}
	}
}

func TestFilesForTargetFiltersDirectFile(t *testing.T) {
	root := t.TempDir()
	textFile := filepath.Join(root, "notes.txt")
	if err := os.WriteFile(textFile, []byte("package sample\n\nfunc x() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := ResolveTarget("notes.txt", root)
	if err != nil {
		t.Fatal(err)
	}
	if files, err := FilesForTarget(info); err != nil || len(files) != 0 {
		t.Fatalf("non-Go file = %v, %v", files, err)
	}

	smallGo := filepath.Join(root, "small.go")
	if err := os.WriteFile(smallGo, []byte("package x"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err = ResolveTarget("small.go", root)
	if err != nil {
		t.Fatal(err)
	}
	if files, err := FilesForTarget(info); err != nil || len(files) != 0 {
		t.Fatalf("small Go file = %v, %v", files, err)
	}
}

func TestExtractRiskyBlocksCheckedErrors(t *testing.T) {
	root := t.TempDir()
	if _, err := ExtractRiskyBlocksChecked(filepath.Join(root, "missing.go")); err == nil {
		t.Fatal("expected missing file error")
	}
	real := filepath.Join(root, "real.go")
	if err := os.WriteFile(real, []byte("package x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.go")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := ExtractRiskyBlocksChecked(link); !errors.Is(err, ErrSymlinkTarget) {
		t.Fatalf("expected ErrSymlinkTarget, got %v", err)
	}
}
