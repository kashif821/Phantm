package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSource(t *testing.T, name, source string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExtractRiskyBlocks(t *testing.T) {
	source := `package sample

import (
	"os/exec"
	"net/http"
)

func deploy() {
	exec.Command("rm", "-rf", "/")
}

type Server struct{}

func (s *Server) fetch() {
	http.Get("https://example.com")
}
`
	path := writeSource(t, "sample.go", source)
	blocks := ExtractRiskyBlocks(path)
	if len(blocks) != 2 {
		t.Fatalf("blocks = %d, want 2: %+v", len(blocks), blocks)
	}
	if blocks[0].Enclosing != "deploy" {
		t.Errorf("first enclosing = %q", blocks[0].Enclosing)
	}
	if !strings.Contains(blocks[0].Snippet, "exec.Command") {
		t.Errorf("first snippet = %q", blocks[0].Snippet)
	}
	if blocks[1].Enclosing != "Server.fetch" {
		t.Errorf("second enclosing = %q", blocks[1].Enclosing)
	}
	if !strings.Contains(blocks[1].Snippet, "http.Get") {
		t.Errorf("second snippet = %q", blocks[1].Snippet)
	}
	if blocks[0].Line != 9 {
		t.Errorf("first line = %d, want 9", blocks[0].Line)
	}
}

func TestExtractRiskyBlocksResolvesImportAliases(t *testing.T) {
	source := `package sample

import runner "os/exec"

func run() {
	runner.Command("ls")
}
`
	blocks := ExtractRiskyBlocks(writeSource(t, "alias.go", source))
	if len(blocks) != 1 || !strings.Contains(blocks[0].Snippet, "runner.Command") {
		t.Fatalf("unexpected blocks: %+v", blocks)
	}
}

func TestExtractRiskyBlocksCleanFile(t *testing.T) {
	source := "package sample\n\nfunc add(a, b int) int { return a + b }\n"
	if blocks := ExtractRiskyBlocks(writeSource(t, "clean.go", source)); len(blocks) != 0 {
		t.Fatalf("expected no blocks, got %+v", blocks)
	}
}

func TestExtractRiskyBlocksMissingFile(t *testing.T) {
	if blocks := ExtractRiskyBlocks(filepath.Join(t.TempDir(), "missing.go")); len(blocks) != 0 {
		t.Fatalf("expected no blocks, got %+v", blocks)
	}
}

func TestExtractRiskyBlocksSyntaxErrorFallback(t *testing.T) {
	source := "package broken\n\nimport \"os/exec\"\n\nfunc broken( {\n\texec.Command(\"ls\")\n}\n"
	blocks := ExtractRiskyBlocks(writeSource(t, "broken.go", source))
	if len(blocks) == 0 {
		t.Fatal("expected fallback block")
	}
	if blocks[0].Enclosing != "<fallback>" || !strings.Contains(blocks[0].Snippet, "exec.Command") {
		t.Fatalf("unexpected fallback block: %+v", blocks[0])
	}
	if blocks[0].Line != 6 {
		t.Errorf("line = %d, want 6", blocks[0].Line)
	}
}

func TestExtractRiskyBlocksTruncatesLongSnippet(t *testing.T) {
	long := strings.Repeat("a", 400)
	source := "package sample\n\nimport \"os/exec\"\n\nfunc run() {\n\texec.Command(\"" + long + "\")\n}\n"
	blocks := ExtractRiskyBlocks(writeSource(t, "long.go", source))
	if len(blocks) != 1 {
		t.Fatalf("blocks = %d", len(blocks))
	}
	if !strings.HasSuffix(blocks[0].Snippet, "...") || len([]rune(blocks[0].Snippet)) != maxSnippetRunes+3 {
		t.Fatalf("snippet not truncated correctly: len=%d", len([]rune(blocks[0].Snippet)))
	}
}
