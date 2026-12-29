package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeProjectFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadProjectDefaults(t *testing.T) {
	root := t.TempDir()
	project, err := LoadProject(root, "")
	if err != nil {
		t.Fatalf("LoadProject: %v", err)
	}
	if project.ConfigPath != "" || project.FailOn != "LOW" || project.MinConfidence != "LOW" || project.LLMCache || project.LLMCacheTTL != 24*time.Hour {
		t.Fatalf("unexpected defaults: %+v", project)
	}
	if project.Root != root {
		t.Fatalf("root = %q, want %q", project.Root, root)
	}
}

func TestLoadProjectConfigAndRulePacks(t *testing.T) {
	root := t.TempDir()
	writeProjectFile(t, root, "rules/pack.toml", `[[rules]]
language = "python"
call = "local_helper"
category = "custom sink"
severity = "HIGH"
`)
	configPath := writeProjectFile(t, root, ProjectName, `[scan]
include = ["src/**/*.py"]
exclude = ["**/generated/**"]
languages = ["python", "Ruby"]
disabled_languages = ["ruby"]
baseline = "baselines/main.json"

[ci]
fail_on = "high"
min_confidence = "medium"

[llm]
cache = true
cache_ttl_hours = 12

[rules]
disabled = ["python:os.system"]
rule_files = ["rules/pack.toml"]

[[custom_rules]]
language = "go"
call = "customDanger"
category = "custom go sink"
severity = "HIGH"
`)
	project, err := LoadProject(root, "")
	if err != nil {
		t.Fatalf("LoadProject: %v", err)
	}
	if project.ConfigPath != configPath {
		t.Errorf("config path = %q, want %q", project.ConfigPath, configPath)
	}
	if len(project.Include) != 1 || project.Include[0] != "src/**/*.py" {
		t.Errorf("include = %v", project.Include)
	}
	if len(project.Exclude) != 1 || project.Exclude[0] != "**/generated/**" {
		t.Errorf("exclude = %v", project.Exclude)
	}
	if len(project.Languages) != 2 || project.Languages[0] != "python" || project.Languages[1] != "ruby" {
		t.Errorf("languages = %v", project.Languages)
	}
	if len(project.DisabledLanguages) != 1 || project.DisabledLanguages[0] != "ruby" {
		t.Errorf("disabled languages = %v", project.DisabledLanguages)
	}
	if want := filepath.Join(root, "baselines", "main.json"); project.BaselinePath != want {
		t.Errorf("baseline path = %q, want %q", project.BaselinePath, want)
	}
	if project.FailOn != "HIGH" || project.MinConfidence != "MEDIUM" {
		t.Errorf("thresholds = %q/%q", project.FailOn, project.MinConfidence)
	}
	if !project.LLMCache || project.LLMCacheTTL != 12*time.Hour {
		t.Errorf("llm cache = %v/%s", project.LLMCache, project.LLMCacheTTL)
	}
	if len(project.CustomRules) != 2 || len(project.DisabledRules) != 1 {
		t.Fatalf("rules = %+v disabled=%v", project.CustomRules, project.DisabledRules)
	}
	book, err := project.RuleBook()
	if err != nil {
		t.Fatalf("RuleBook: %v", err)
	}
	if matched, _ := book.MatchCall("python", "local_helper", "", false); !matched {
		t.Error("rule pack custom rule did not match")
	}
	if matched, _ := book.MatchCall("go", "customDanger", "", false); !matched {
		t.Error("inline custom rule did not match")
	}
	if matched, _ := book.MatchCall("python", "os.system", "", false); matched {
		t.Error("disabled python:os.system should not match")
	}
	if matched, _ := book.MatchCall("python", "subprocess.Popen", "", false); !matched {
		t.Error("built-in python rule should remain enabled")
	}
}

func TestLoadProjectExplicitPath(t *testing.T) {
	root := t.TempDir()
	other := t.TempDir()
	explicit := writeProjectFile(t, other, "custom.toml", "[ci]\nfail_on = \"CRITICAL\"\n")
	project, err := LoadProject(root, explicit)
	if err != nil {
		t.Fatalf("LoadProject: %v", err)
	}
	if project.FailOn != "CRITICAL" || project.Root != other {
		t.Fatalf("unexpected project: %+v", project)
	}
}

func TestLoadProjectErrors(t *testing.T) {
	t.Run("missing explicit", func(t *testing.T) {
		root := t.TempDir()
		if _, err := LoadProject(root, "missing.toml"); err == nil {
			t.Fatal("expected missing config error")
		}
	})
	t.Run("symlink config", func(t *testing.T) {
		root := t.TempDir()
		real := writeProjectFile(t, root, "real.toml", "[ci]\nfail_on = \"HIGH\"\n")
		if err := os.Symlink(real, filepath.Join(root, ProjectName)); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := LoadProject(root, ""); !errors.Is(err, ErrSymlink) {
			t.Fatalf("err = %v, want ErrSymlink", err)
		}
	})
	t.Run("invalid values", func(t *testing.T) {
		cases := map[string]string{
			"language":        "[scan]\nlanguages = [\"cobol\"]\n",
			"disabled lang":   "[scan]\ndisabled_languages = [\"cobol\"]\n",
			"glob":            "[scan]\ninclude = [\"[broken\"]\n",
			"fail_on":         "[ci]\nfail_on = \"URGENT\"\n",
			"min_confidence":  "[ci]\nmin_confidence = \"CERTAIN\"\n",
			"ttl":             "[llm]\ncache_ttl_hours = 100000\n",
			"rule severity":   "[[custom_rules]]\nlanguage = \"python\"\ncall = \"x\"\nseverity = \"URGENT\"\n",
			"rule missing":    "[[custom_rules]]\nlanguage = \"python\"\n",
			"rule regex":      "[[custom_rules]]\nlanguage = \"python\"\npattern = \"(\"\n",
			"missing pack":    "[rules]\nrule_files = [\"nope.toml\"]\n",
			"bad pack syntax": "[rules]\nrule_files = [\"bad.toml\"]\n",
		}
		for name, content := range cases {
			t.Run(name, func(t *testing.T) {
				root := t.TempDir()
				if name == "bad pack syntax" {
					writeProjectFile(t, root, "bad.toml", "[[rules]\nbroken")
				}
				writeProjectFile(t, root, ProjectName, content)
				if _, err := LoadProject(root, ""); err == nil {
					t.Fatalf("expected error for %s", name)
				}
			})
		}
	})
}

func TestNormalizeLanguageLowersAndDeduplicates(t *testing.T) {
	values, err := normalizeLanguageList([]string{" Python ", "python", "GO"}, "scan.languages")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(values, ",") != "python,go" {
		t.Fatalf("values = %v", values)
	}
}
