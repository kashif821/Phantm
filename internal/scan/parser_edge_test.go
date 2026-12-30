package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kashif821/phantm/internal/policy"
)

func TestPythonImportsAliasesAndRelativeImports(t *testing.T) {
	source := `from os import (
    system as run,
    path,
)
from subprocess import Popen
from . import relative_only
from .localmod import helper as local_helper
run("ls")
Popen(["ls"])
relative_only()
local_helper()
`
	blocks := ExtractRiskyBlocks(writeSource(t, "imports.py", source))
	if len(blocks) != 2 {
		t.Fatalf("blocks = %+v, want 2", blocks)
	}
	if !strings.Contains(blocks[0].Snippet, "run(\"ls\")") || !strings.Contains(blocks[1].Snippet, `Popen(["ls"])`) {
		t.Fatalf("unexpected blocks: %+v", blocks)
	}
}

func TestJSTSRegexTemplateAndPathAliases(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tsconfig.json"), []byte(`{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": { "@cp": ["child_process"], "@lib/*": ["src/lib/*"] }
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	source := `import { exec as run } from '@cp';
const re = /eval\(/;
const text = "eval('no')";
const tpl = ` + "`value: ${eval(input)}`" + `;
run(input);
`
	path := filepath.Join(dir, "app.ts")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	blocks, err := ExtractRiskyBlocksChecked(path)
	if err != nil {
		t.Fatalf("ExtractRiskyBlocksChecked: %v", err)
	}
	if len(blocks) != 2 {
		t.Fatalf("blocks = %+v, want 2", blocks)
	}
	if !strings.Contains(blocks[0].Snippet, "eval(input)") || !strings.Contains(blocks[1].Snippet, "run(input)") {
		t.Fatalf("unexpected blocks: %+v", blocks)
	}
}

func TestJavaAndCSharpResolveTypesInsteadOfSuffixMatching(t *testing.T) {
	java := `import java.sql.Statement;
class Runner {
    void run(Statement stmt, Unknown unknown) throws Exception {
        stmt.executeQuery(q);
        unknown.executeQuery(q);
        unknownRuntime.exec(cmd);
        Runtime.getRuntime().exec(cmd);
    }
}
`
	blocks := ExtractRiskyBlocks(writeSource(t, "Runner.java", java))
	if len(blocks) != 2 {
		t.Fatalf("java blocks = %+v, want 2", blocks)
	}
	if !strings.Contains(blocks[0].Snippet, "stmt.executeQuery") || !strings.Contains(blocks[1].Snippet, "Runtime.getRuntime().exec") {
		t.Fatalf("unexpected java blocks: %+v", blocks)
	}

	csharp := `using System.IO;
using MyProcess = System.Diagnostics.Process;
class Runner {
    void Run(string cmd) {
        Delete(cmd);
        unknown.Delete(cmd);
        MyProcess.Start(cmd);
        File.Delete(cmd);
        Delete(cmd);
    }
}
`
	blocks = ExtractRiskyBlocks(writeSource(t, "Runner.cs", csharp))
	if len(blocks) != 2 {
		t.Fatalf("csharp blocks = %+v, want 2", blocks)
	}
	if !strings.Contains(blocks[0].Snippet, "MyProcess.Start(cmd)") || !strings.Contains(blocks[1].Snippet, "File.Delete(cmd)") {
		t.Fatalf("unexpected csharp blocks: %+v", blocks)
	}
}

func TestRubyParentheseslessCallsAndInterpolation(t *testing.T) {
	source := `system "ls #{cmd}"
system(:ls)
Kernel.exec(cmd)
` + "`ls #{cmd}`" + `
`
	blocks := ExtractRiskyBlocks(writeSource(t, "edge.rb", source))
	if len(blocks) != 4 {
		t.Fatalf("blocks = %+v, want 4", blocks)
	}
	for _, want := range []string{`system "ls #{cmd}"`, "system(:ls)", "Kernel.exec(cmd)", "`ls #{cmd}`"} {
		found := false
		for _, block := range blocks {
			if strings.Contains(block.Snippet, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing block containing %q: %+v", want, blocks)
		}
	}
}

func TestPHPUseAliasesAndNamespacedCalls(t *testing.T) {
	source := `<?php
namespace App;
use function system as shell_out;
use Foo\Shell as Sh;
shell_out($cmd);
Sh::run($cmd);
\system($cmd);
Foo\system($cmd);
`
	blocks := ExtractRiskyBlocks(writeSource(t, "edge.php", source))
	if len(blocks) != 2 {
		t.Fatalf("blocks = %+v, want 2", blocks)
	}
	if !strings.Contains(blocks[0].Snippet, "shell_out($cmd)") || !strings.Contains(blocks[1].Snippet, `\system($cmd)`) {
		t.Fatalf("unexpected blocks: %+v", blocks)
	}
}

func TestCSharpVerbatimAndInterpolatedStrings(t *testing.T) {
	source := `using MyProc = System.Diagnostics.Process;
class Runner {
    void Run(string cmd) {
        var raw = @"MyProc.Start(cmd)";
        var text = $"value={MyProc.Start(cmd)}";
    }
}
`
	blocks := ExtractRiskyBlocks(writeSource(t, "Runner.cs", source))
	if len(blocks) != 1 || !strings.Contains(blocks[0].Snippet, "MyProc.Start(cmd)") || blocks[0].Line != 5 {
		t.Fatalf("unexpected blocks: %+v", blocks)
	}
}

func TestCustomRuleBookControlsLanguageExtraction(t *testing.T) {
	rules, err := policy.NewRuleBook([]policy.Rule{{
		Language: "python",
		Call:     "local_helper",
		Category: "custom sink",
		Severity: "HIGH",
	}}, []string{"python:os.system"})
	if err != nil {
		t.Fatalf("NewRuleBook: %v", err)
	}
	path := writeSource(t, "custom.py", `import os
local_helper(cmd)
os.system(cmd)
`)
	blocks, err := ExtractRiskyBlocksCheckedWithRules(path, rules)
	if err != nil {
		t.Fatalf("ExtractRiskyBlocksCheckedWithRules: %v", err)
	}
	if len(blocks) != 1 || !strings.Contains(blocks[0].Snippet, "local_helper(cmd)") {
		t.Fatalf("blocks = %+v, want only custom helper", blocks)
	}

	goPath := writeSource(t, "custom.go", `package app

func run() {
	customDanger("x")
}
`)
	goBlocks, err := ExtractRiskyBlocksCheckedWithRules(goPath, rules)
	if err != nil {
		t.Fatalf("go custom extraction: %v", err)
	}
	if len(goBlocks) != 0 {
		t.Fatalf("python-only rule matched Go: %+v", goBlocks)
	}
	goRules, err := policy.NewRuleBook([]policy.Rule{{Language: "go", Call: "customDanger"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	goBlocks, err = ExtractRiskyBlocksCheckedWithRules(goPath, goRules)
	if err != nil {
		t.Fatal(err)
	}
	if len(goBlocks) != 1 || !strings.Contains(goBlocks[0].Snippet, "customDanger") {
		t.Fatalf("go custom blocks = %+v", goBlocks)
	}
}
