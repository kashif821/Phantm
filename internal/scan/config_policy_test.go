package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/llm"
	"github.com/kashif821/phantm/internal/policy"
	"github.com/kashif821/phantm/internal/ui"
)

func TestFileFilterLanguagesAndGlobs(t *testing.T) {
	workspace := t.TempDir()
	writeFile(t, workspace, "src/app.py", "import os\n\ndef run(cmd):\n    os.system(cmd)\n")
	writeFile(t, workspace, "src/generated/gen.py", "import os\n\ndef run(cmd):\n    os.system(cmd)\n")
	writeFile(t, workspace, "web/app.js", "function run(url) {\n  fetch(url);\n}\n")
	writeFile(t, workspace, "src/app.rb", "def run(cmd)\n  system(cmd)\nend\n")

	filter := FileFilter{
		Include:           []string{"src/**/*.py", "web/*.js"},
		Exclude:           []string{"**/generated/**"},
		Languages:         []string{"python", "javascript"},
		DisabledLanguages: []string{"javascript"},
	}
	files, err := CollectSourceFilesFiltered(workspace, filter)
	if err != nil {
		t.Fatalf("CollectSourceFilesFiltered: %v", err)
	}
	if len(files) != 1 || filepath.ToSlash(files[0]) != filepath.ToSlash(filepath.Join(workspace, "src", "app.py")) {
		t.Fatalf("files = %v", files)
	}
	if _, err := CollectSourceFilesFiltered(workspace, FileFilter{Include: []string{"[bad"}}); err == nil {
		t.Fatal("expected invalid glob error")
	}

	target, err := ResolveTarget("web/app.js", workspace)
	if err != nil {
		t.Fatal(err)
	}
	files, err = FilesForTargetWithFilter(target, FileFilter{Exclude: []string{"*.js"}})
	if err != nil || len(files) != 0 {
		t.Fatalf("direct file excluded = %v, %v", files, err)
	}
}

func TestBaselineWriteLoadAndMatch(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "baseline.json")
	findings := []llm.Finding{
		{File: "app.py", Line: 10, Severity: "HIGH", Type: "command injection", Description: "unsafe shell"},
		{File: "app.py", Line: 20, Severity: "MEDIUM", Type: "SQL injection", Description: "raw query"},
		{File: "app.py", Line: 10, Severity: "HIGH", Type: "command injection", Description: "unsafe shell"},
	}
	if err := WriteBaseline(path, findings); err != nil {
		t.Fatalf("WriteBaseline: %v", err)
	}
	baseline, err := LoadBaseline(path)
	if err != nil {
		t.Fatalf("LoadBaseline: %v", err)
	}
	if baseline.Version != baselineVersion || len(baseline.Findings) != 2 {
		t.Fatalf("baseline = %+v", baseline)
	}
	if !baseline.Match(llm.Finding{File: "./app.py", Line: 99, Type: "command injection", Description: "unsafe   shell"}) {
		t.Fatal("expected line-shifted finding to match baseline")
	}
	if baseline.Match(llm.Finding{File: "other.py", Line: 10, Type: "command injection", Description: "unsafe shell"}) {
		t.Fatal("unexpected baseline match for different file")
	}
	if baseline.Match(llm.Finding{File: "app.py", Line: 10, Type: "command injection", Description: "different"}) {
		t.Fatal("unexpected baseline match for different description")
	}

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("baseline mode = %v, err=%v", info.Mode().Perm(), err)
	}
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(path); err == nil {
		t.Fatal("expected malformed baseline error")
	}
	link := filepath.Join(root, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := LoadBaseline(link); err == nil {
		t.Fatal("expected symlink baseline error")
	}
}

func TestFindingThresholds(t *testing.T) {
	if _, err := NormalizeFailOn("URGENT"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NormalizeFailOn err = %v", err)
	}
	if _, err := NormalizeMinConfidence("CERTAIN"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NormalizeMinConfidence err = %v", err)
	}
	cases := []struct {
		name     string
		finding  llm.Finding
		failOn   string
		minConf  string
		expected bool
	}{
		{"high passes high", llm.Finding{Severity: "HIGH", Confidence: "high"}, "HIGH", "low", true},
		{"medium fails high", llm.Finding{Severity: "MEDIUM", Confidence: "high"}, "HIGH", "low", false},
		{"none disables", llm.Finding{Severity: "CRITICAL", Confidence: "high"}, "NONE", "low", false},
		{"low confidence fails medium", llm.Finding{Severity: "HIGH", Confidence: "low"}, "LOW", "medium", false},
		{"missing confidence fails medium", llm.Finding{Severity: "HIGH"}, "LOW", "medium", false},
		{"missing confidence passes low", llm.Finding{Severity: "HIGH"}, "LOW", "low", true},
		{"critical passes medium high", llm.Finding{Severity: "CRITICAL", Confidence: "medium"}, "HIGH", "medium", true},
	}
	for _, tc := range cases {
		if got := FindingMeetsThreshold(tc.finding, tc.failOn, tc.minConf); got != tc.expected {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.expected)
		}
	}
	if !HasFailingFinding([]llm.Finding{{Severity: "LOW", Confidence: "high"}}, "LOW", "low") {
		t.Fatal("expected failing finding")
	}
	if HasFailingFinding(nil, "LOW", "low") {
		t.Fatal("unexpected failing finding for empty list")
	}
}

func TestRunAppliesFilterBaselineThresholdsAndRules(t *testing.T) {
	workspace, store, out := setupScanTest(t)
	writeFile(t, workspace, "a.py", "import os\n\ndef run(cmd):\n    os.system(cmd)\n    local_helper(cmd)\n")
	writeFile(t, workspace, "b.js", "function load(url) {\n  fetch(url);\n}\n")

	completer := &stubCompleter{respond: func(_, userPrompt, _ string) (string, error) {
		file := "a.py"
		if strings.Contains(userPrompt, "File: b.js") {
			file = "b.js"
		}
		return `[{"severity":"HIGH","type":"command injection","description":"unsafe","line":4,"confidence":"high","file":"` + file + `"}]`, nil
	}}
	result, err := Run(context.Background(), Options{
		Target: ".", WorkDir: workspace, Store: store,
		Settings: config.Defaults(), LLM: completer, Out: ui.New(out, out),
		FileFilter: FileFilter{Languages: []string{"python"}},
	})
	if err != nil {
		t.Fatalf("Run filtered: %v", err)
	}
	if result.FilesScanned != 1 || result.FilesWithRiskyBlocks != 1 || len(result.Findings) != 1 || result.Findings[0].File != "a.py" {
		t.Fatalf("unexpected filtered result: %+v", result)
	}
	if result.ExitCode != ExitFindings {
		t.Fatalf("exit = %d, want %d", result.ExitCode, ExitFindings)
	}

	baselinePath := filepath.Join(t.TempDir(), "baseline.json")
	if err := WriteBaseline(baselinePath, result.Findings); err != nil {
		t.Fatal(err)
	}
	result, err = Run(context.Background(), Options{
		Target: ".", WorkDir: workspace, Store: store,
		Settings: config.Defaults(), LLM: completer, Out: ui.New(out, out),
		FileFilter:   FileFilter{Languages: []string{"python"}},
		BaselinePath: baselinePath,
	})
	if err != nil {
		t.Fatalf("Run baseline: %v", err)
	}
	if len(result.Findings) != 0 || result.BaselineSuppressed != 1 || result.ExitCode != ExitClean {
		t.Fatalf("unexpected baseline result: %+v", result)
	}

	// High-severity finding with LOW confidence remains reported but does not fail.
	lowConfidence := &stubCompleter{respond: func(_, userPrompt, _ string) (string, error) {
		return `[{"severity":"HIGH","type":"command injection","description":"unsafe","line":4,"confidence":"low"}]`, nil
	}}
	result, err = Run(context.Background(), Options{
		Target: "a.py", WorkDir: workspace, Store: store,
		Settings: config.Defaults(), LLM: lowConfidence, Out: ui.New(out, out),
		FailOn: "HIGH", MinConfidence: "MEDIUM",
	})
	if err != nil {
		t.Fatalf("Run threshold: %v", err)
	}
	if len(result.Findings) != 1 || result.ExitCode != ExitClean {
		t.Fatalf("unexpected threshold result: %+v", result)
	}

	book, err := policy.NewRuleBook([]policy.Rule{{Language: "python", Call: "local_helper", Category: "custom sink"}}, []string{"python:os.system"})
	if err != nil {
		t.Fatal(err)
	}
	customCompleter := &stubCompleter{respond: func(_, userPrompt, _ string) (string, error) {
		if !strings.Contains(userPrompt, "local_helper(cmd)") || strings.Contains(userPrompt, "os.system(cmd)") {
			t.Errorf("unexpected prompt after rule filtering:\n%s", userPrompt)
		}
		return `[]`, nil
	}}
	result, err = Run(context.Background(), Options{
		Target: "a.py", WorkDir: workspace, Store: store,
		Settings: config.Defaults(), LLM: customCompleter, Out: ui.New(out, out),
		Rules: book,
	})
	if err != nil {
		t.Fatalf("Run custom rules: %v", err)
	}
	if result.FilesWithRiskyBlocks != 1 || customCompleter.Calls() != 1 {
		t.Fatalf("unexpected custom rule result: %+v calls=%d", result, customCompleter.Calls())
	}

	_, err = Run(context.Background(), Options{
		Target: ".", WorkDir: workspace, Store: store, Out: ui.New(out, out),
		BaselinePath: filepath.Join(t.TempDir(), "missing.json"),
	})
	if !errors.Is(err, ErrInvalidConfig) || ExitCodeForError(err) != ExitInvalid {
		t.Fatalf("missing baseline err = %v, exit = %d", err, ExitCodeForError(err))
	}
	_, err = Run(context.Background(), Options{
		Target: ".", WorkDir: workspace, Store: store, Out: ui.New(out, out),
		FileFilter: FileFilter{Exclude: []string{"[bad"}},
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("bad glob err = %v", err)
	}
}
