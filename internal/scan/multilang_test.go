package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/policy"
	"github.com/kashif821/phantm/internal/ui"
)

func TestExtractMultiLanguageRiskBlocks(t *testing.T) {
	cases := []struct {
		name      string
		file      string
		source    string
		wantLines []int
		wantText  []string
		wantScope []string
	}{
		{
			name: "python",
			file: "app.py",
			source: `import os
import subprocess as sp
import requests

def shell(cmd):
    os.system(cmd)
    sp.run(cmd, shell=True)

def fetch(url):
    requests.get(url)
`,
			wantLines: []int{6, 7, 10},
			wantText:  []string{"os.system(cmd)", "sp.run(cmd, shell=True)", "requests.get(url)"},
			wantScope: []string{"shell", "shell", "fetch"},
		},
		{
			name: "javascript",
			file: "app.js",
			source: `const cp = require('node:child_process');

function run(input) {
  cp.exec(input);
  eval(input);
}

const load = (url) => {
  fetch(url);
};
`,
			wantLines: []int{4, 5, 9},
			wantText:  []string{"cp.exec(input)", "eval(input)", "fetch(url)"},
			wantScope: []string{"run", "run", "load"},
		},
		{
			name: "typescript",
			file: "app.ts",
			source: `import { exec as runCommand } from 'child_process';

function run(input: string): void {
  runCommand(input);
}
`,
			wantLines: []int{4},
			wantText:  []string{"runCommand(input)"},
			wantScope: []string{"run"},
		},
		{
			name: "java",
			file: "Runner.java",
			source: `import java.io.ObjectInputStream;

class Runner {
    void run(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
        new ProcessBuilder("sh", "-c", cmd).start();
        new ObjectInputStream(System.in).readObject();
        java.lang.Runtime.getRuntime().exec(cmd);
    }
}
`,
			wantLines: []int{5, 6, 7, 8},
			wantText:  []string{"Runtime.getRuntime().exec(cmd)", "new ProcessBuilder", "new ObjectInputStream(System.in).readObject()", "java.lang.Runtime.getRuntime().exec(cmd)"},
			wantScope: []string{"run", "run", "run", "run"},
		},
		{
			name: "ruby",
			file: "runner.rb",
			source: `class Runner
  def run(cmd)
    system(cmd)
    output = ` + "`ls #{cmd}`" + `
    eval(cmd)
  end
end
`,
			wantLines: []int{3, 4, 5},
			wantText:  []string{"system(cmd)", "`ls #{cmd}`", "eval(cmd)"},
			wantScope: []string{"run", "run", "run"},
		},
		{
			name: "php",
			file: "runner.php",
			source: `<?php
function run($cmd) {
    system($cmd);
    $out = ` + "`ls $cmd`" + `;
    include $cmd;
    unserialize($cmd);
}
`,
			wantLines: []int{3, 4, 5, 6},
			wantText:  []string{"system($cmd)", "`ls $cmd`", "include $cmd", "unserialize($cmd)"},
			wantScope: []string{"run", "run", "run", "run"},
		},
		{
			name: "csharp",
			file: "Runner.cs",
			source: `using System.Diagnostics;

class Runner {
    void Run(string cmd) {
        Process.Start("sh", cmd);
        System.Diagnostics.Process.Start(cmd);
        var payload = new BinaryFormatter().Deserialize(stream);
    }
}
`,
			wantLines: []int{5, 6, 7},
			wantText:  []string{`Process.Start("sh", cmd)`, "System.Diagnostics.Process.Start(cmd)", "new BinaryFormatter().Deserialize(stream)"},
			wantScope: []string{"Run", "Run", "Run"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeSource(t, tc.file, tc.source)
			blocks, err := ExtractRiskyBlocksChecked(path)
			if err != nil {
				t.Fatalf("ExtractRiskyBlocksChecked: %v", err)
			}
			if len(blocks) != len(tc.wantLines) {
				t.Fatalf("blocks = %d, want %d: %+v", len(blocks), len(tc.wantLines), blocks)
			}
			for i, block := range blocks {
				if block.Line != tc.wantLines[i] {
					t.Errorf("block %d line = %d, want %d", i, block.Line, tc.wantLines[i])
				}
				if !strings.Contains(block.Snippet, tc.wantText[i]) {
					t.Errorf("block %d snippet = %q, want substring %q", i, block.Snippet, tc.wantText[i])
				}
				if block.Enclosing != tc.wantScope[i] {
					t.Errorf("block %d enclosing = %q, want %q", i, block.Enclosing, tc.wantScope[i])
				}
				if block.File != path {
					t.Errorf("block %d file = %q, want %q", i, block.File, path)
				}
			}
		})
	}
}

func TestExtractMultiLanguageIgnoresCommentsAndStrings(t *testing.T) {
	cases := []struct {
		file   string
		source string
	}{
		{
			file: "safe.py",
			source: `def safe():
    # os.system("rm -rf /")
    text = "subprocess.run(['ls'], shell=True)"
    return text
`,
		},
		{
			file: "safe.js",
			source: `function safe() {
  // child_process.exec("rm -rf /");
  /* eval("1+1") */
  const text = "eval('1+1')";
  return text;
}
`,
		},
		{
			file: "safe.rb",
			source: `def safe
  # system("rm -rf /")
  text = 'eval("1+1")'
  text
end
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			blocks := ExtractRiskyBlocks(writeSource(t, tc.file, tc.source))
			if len(blocks) != 0 {
				t.Fatalf("expected no blocks, got %+v", blocks)
			}
		})
	}
}

func TestExtractMultiLanguageAliasesAndDirectRequire(t *testing.T) {
	js := `const { execSync: run } = require('child_process');
run("ls");
require('node:child_process').spawn("sh");
const cp = require('child_process');
cp.execFile("ls");
`
	blocks := ExtractRiskyBlocks(writeSource(t, "aliases.js", js))
	if len(blocks) != 3 {
		t.Fatalf("blocks = %d, want 3: %+v", len(blocks), blocks)
	}
	if !strings.Contains(blocks[0].Snippet, `run("ls")`) {
		t.Errorf("first snippet = %q", blocks[0].Snippet)
	}
	if !strings.Contains(blocks[2].Snippet, `cp.execFile("ls")`) {
		t.Errorf("third snippet = %q", blocks[2].Snippet)
	}

	py := `from os import system as shell_out
shell_out("ls")
from subprocess import Popen
Popen(["ls"])
`
	blocks = ExtractRiskyBlocks(writeSource(t, "aliases.py", py))
	if len(blocks) != 2 {
		t.Fatalf("blocks = %d, want 2: %+v", len(blocks), blocks)
	}
	if blocks[0].Enclosing != "<module>" || blocks[1].Enclosing != "<module>" {
		t.Fatalf("unexpected scopes: %+v", blocks)
	}
}

func TestExtractMultiLanguageMultilineCall(t *testing.T) {
	source := `import subprocess

def run(cmd):
    subprocess.run(
        ["sh", "-c", cmd],
        shell=True,
    )
`
	blocks := ExtractRiskyBlocks(writeSource(t, "multiline.py", source))
	if len(blocks) != 1 {
		t.Fatalf("blocks = %d, want 1: %+v", len(blocks), blocks)
	}
	block := blocks[0]
	if block.Line != 4 || block.StartLine != 4 || block.EndLine != 7 {
		t.Fatalf("unexpected line range: %+v", block)
	}
	if block.Enclosing != "run" {
		t.Fatalf("enclosing = %q, want run", block.Enclosing)
	}
	if !strings.Contains(block.Snippet, `["sh", "-c", cmd]`) {
		t.Fatalf("snippet missing multiline args: %q", block.Snippet)
	}
}

func TestCollectSourceFilesSupportsMultipleLanguages(t *testing.T) {
	root := t.TempDir()
	valid := "package sample\n\nfunc run() {}\n"
	write := func(rel, data string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{
		"a.go", "b.py", "c.js", "d.ts", "e.java", "f.rb", "g.php", "h.cs",
	}
	for _, name := range names {
		write(name, valid)
	}
	write("notes.txt", valid)
	write(".hidden.py", valid)
	write("node_modules/module.js", valid)
	write("venv/app.py", valid)
	write("vendor/vendor.go", valid)
	write("tiny.py", "x")
	write("large.py", "package large\n"+string(make([]byte, policy.MaxFileSize+1)))
	real := filepath.Join(root, ".git", "real.py")
	if err := os.Symlink(real, filepath.Join(root, "link.py")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	files, err := CollectSourceFiles(root)
	if err != nil {
		t.Fatalf("CollectSourceFiles: %v", err)
	}
	if len(files) != len(names) {
		t.Fatalf("files = %v, want %d entries", files, len(names))
	}
	for i, name := range names {
		if filepath.Base(files[i]) != name {
			t.Errorf("file %d = %s, want %s", i, files[i], name)
		}
	}

	goFiles, err := CollectGoFiles(root)
	if err != nil {
		t.Fatalf("CollectGoFiles: %v", err)
	}
	if len(goFiles) != 1 || filepath.Base(goFiles[0]) != "a.go" {
		t.Fatalf("CollectGoFiles = %v, want only a.go", goFiles)
	}
}

func TestFilesForTargetAcceptsMultiLanguageFile(t *testing.T) {
	root := t.TempDir()
	source := "import os\n\ndef run(cmd):\n    os.system(cmd)\n"
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := ResolveTarget("app.py", root)
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	files, err := FilesForTarget(info)
	if err != nil || len(files) != 1 || files[0] != info.Path {
		t.Fatalf("FilesForTarget = %v, %v", files, err)
	}
}

func TestRunMixedLanguageWorkspace(t *testing.T) {
	workspace, store, out := setupScanTest(t)
	writeFile(t, workspace, "clean.go", "package app\n\nfunc add(a, b int) int { return a + b }\n")
	writeFile(t, workspace, "risky.js", "function load(url) {\n  fetch(url);\n}\n")
	writeFile(t, workspace, "risky.py", "import os\n\ndef run(cmd):\n    os.system(cmd)\n")
	completer := &stubCompleter{respond: func(_, userPrompt, _ string) (string, error) {
		file := ""
		if strings.Contains(userPrompt, "File: risky.js") {
			file = "risky.js"
		} else if strings.Contains(userPrompt, "File: risky.py") {
			file = "risky.py"
		}
		return `[{"severity":"HIGH","type":"injection","description":"unsafe","line":2,"file":"` + file + `"}]`, nil
	}}
	result, err := Run(context.Background(), Options{
		Target: ".", WorkDir: workspace, Store: store,
		Settings: config.Defaults(), LLM: completer, Out: ui.New(out, out),
		MaxWorkers: 2,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.FilesScanned != 3 || result.FilesWithRiskyBlocks != 2 || result.Tier1EarlyExits != 1 {
		t.Fatalf("unexpected metrics: %+v", result)
	}
	if completer.Calls() != 2 || len(result.Findings) != 2 {
		t.Fatalf("calls=%d findings=%+v", completer.Calls(), result.Findings)
	}
	users := completer.Users()
	joined := strings.Join(users, "\n")
	for _, expected := range []string{"os.system(cmd)", "fetch(url)"} {
		if !strings.Contains(joined, expected) {
			t.Errorf("prompts missing %q:\n%s", expected, joined)
		}
	}
	if result.Findings[0].File != "risky.js" || result.Findings[1].File != "risky.py" {
		t.Fatalf("unexpected finding order/files: %+v", result.Findings)
	}
}
