package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func FuzzExtractRiskyBlocks(f *testing.F) {
	seeds := []string{
		"def f(x):\n    os.system(x)\n",
		"function f(x) { eval(x); }\n",
		"import { exec } from 'child_process';\nexec(x);\n",
		"class A { void run(Statement s) { s.executeQuery(q); } }\n",
		"def run(cmd)\n  system \"ls #{cmd}\"\nend\n",
		"<?php function run($x) { system($x); }\n",
		"using System.Diagnostics; class A { void Run() { Process.Start(cmd); } }\n",
		"package main\nfunc main() { }\n",
		strings.Repeat("(", 64),
		"invalid syntax \x00 \xff\n",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	extensions := []string{".go", ".js", ".ts", ".py", ".java", ".rb", ".php", ".cs"}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 4096 {
			t.Skip()
		}
		dir := t.TempDir()
		for _, ext := range extensions {
			path := filepath.Join(dir, "fuzz"+ext)
			if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			blocks, err := ExtractRiskyBlocksChecked(path)
			if err != nil {
				t.Fatalf("extract %s: %v", ext, err)
			}
			for _, block := range blocks {
				if block.Line < 1 || block.StartLine < 1 || block.EndLine < block.StartLine {
					t.Fatalf("invalid block lines for %s: %+v", ext, block)
				}
				if block.File != path || block.Snippet == "" {
					t.Fatalf("invalid block metadata for %s: %+v", ext, block)
				}
				if len([]rune(block.Snippet)) > maxSnippetRunes+3 {
					t.Fatalf("snippet too long for %s: %d", ext, len([]rune(block.Snippet)))
				}
			}
		}
	})
}
