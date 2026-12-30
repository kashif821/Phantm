package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestScanProjectConfigRulesFiltersAndThreshold(t *testing.T) {
	_, workspace := newCLIEnv(t)
	writeWorkspaceFile(t, workspace, ".phantm.toml", `[scan]
languages = ["python"]
exclude = ["ignored/**"]

[ci]
fail_on = "HIGH"
min_confidence = "medium"

[rules]
disabled = ["python:os.system"]

[[custom_rules]]
language = "python"
call = "local_helper"
category = "custom sink"
severity = "HIGH"
`)
	writeWorkspaceFile(t, workspace, "app.py", "import os\n\ndef run(cmd):\n    os.system(cmd)\n    local_helper(cmd)\n")
	writeWorkspaceFile(t, workspace, "ignored/skip.py", "def run(cmd):\n    local_helper(cmd)\n")
	writeWorkspaceFile(t, workspace, "web.js", "function load(url) {\n  fetch(url);\n}\n")

	var calls atomic.Int32
	var prompt atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var payload struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		if len(payload.Messages) == 2 {
			prompt.Store(payload.Messages[1].Content)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"content": `[{"severity":"MEDIUM","type":"custom sink","description":"found","line":5,"confidence":"high"}]`}}},
		})
	}))
	defer server.Close()
	t.Setenv("NVIDIA_NIM_API_KEY", "test-key")
	t.Setenv("NVIDIA_NIM_BASE_URL", server.URL+"/v1")

	code, out, errOut := runCLI(t, "scan", ".")
	if code != 0 || errOut != "" {
		t.Fatalf("scan: code=%d err=%q\nout:\n%s", code, errOut, out)
	}
	if calls.Load() != 1 {
		t.Fatalf("LLM calls = %d, want 1", calls.Load())
	}
	gotPrompt, _ := prompt.Load().(string)
	if !strings.Contains(gotPrompt, "local_helper(cmd)") || strings.Contains(gotPrompt, "os.system(cmd)") || strings.Contains(gotPrompt, "ignored/skip.py") || strings.Contains(gotPrompt, "web.js") {
		t.Fatalf("unexpected prompt:\n%s", gotPrompt)
	}
	if !strings.Contains(out, "Detected 1 vulnerability") || !strings.Contains(out, "Scan Summary") {
		t.Fatalf("unexpected output:\n%s", out)
	}

	// A LOW-confidence finding is below the configured confidence threshold.
	code, out, errOut = runCLI(t, "scan", "app.py", "--min-confidence", "high")
	if code != 0 || errOut != "" {
		t.Fatalf("threshold override: code=%d err=%q\n%s", code, errOut, out)
	}

	code, _, errOut = runCLI(t, "scan", "app.py", "--fail-on", "URGENT")
	if code != 2 || !strings.Contains(errOut, "fail_on") {
		t.Fatalf("invalid fail_on: code=%d err=%q", code, errOut)
	}
}

func TestScanBaselineUpdateAndSuppress(t *testing.T) {
	_, workspace := newCLIEnv(t)
	writeWorkspaceFile(t, workspace, "main.go", riskyMain)
	writeWorkspaceFile(t, workspace, "risky.py", "import os\n\ndef run(cmd):\n    os.system(cmd)\n")

	var calls atomic.Int32
	server := newMockLLMServer(t, `[{"severity":"HIGH","type":"command injection","description":"unsafe exec","line":6,"confidence":"high"}]`, &calls)
	defer server.Close()
	t.Setenv("NVIDIA_NIM_API_KEY", "test-key")
	t.Setenv("NVIDIA_NIM_BASE_URL", server.URL+"/v1")

	code, out, errOut := runCLI(t, "scan", "main.go", "--update-baseline", "--baseline", "baseline.json")
	if code != 0 || errOut != "" {
		t.Fatalf("update baseline: code=%d err=%q\nout:\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "Wrote baseline with 1 finding") {
		t.Fatalf("missing baseline output:\n%s", out)
	}
	data, err := os.ReadFile(filepath.Join(workspace, "baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "command injection") || !strings.Contains(string(data), "main.go") {
		t.Fatalf("unexpected baseline contents:\n%s", data)
	}

	code, out, errOut = runCLI(t, "scan", "main.go", "--baseline", "baseline.json")
	if code != 0 || errOut != "" {
		t.Fatalf("suppressed scan: code=%d err=%q\nout:\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "No vulnerabilities reported by the audit.") {
		t.Fatalf("expected suppressed findings to be absent:\n%s", out)
	}

	// A baseline file missing from disk is a configuration error.
	code, _, errOut = runCLI(t, "scan", "main.go", "--baseline", "missing-baseline.json")
	if code != 2 || !strings.Contains(errOut, "baseline") {
		t.Fatalf("missing baseline: code=%d err=%q", code, errOut)
	}
}

func TestScanUsesConfiguredLLMCache(t *testing.T) {
	_, workspace := newCLIEnv(t)
	writeWorkspaceFile(t, workspace, ".phantm.toml", "[llm]\ncache = true\ncache_ttl_hours = 1\n")
	writeWorkspaceFile(t, workspace, "main.go", riskyMain)
	var calls atomic.Int32
	server := newMockLLMServer(t, `[{"severity":"HIGH","type":"command injection","description":"unsafe exec","line":6,"confidence":"high"}]`, &calls)
	defer server.Close()
	t.Setenv("NVIDIA_NIM_API_KEY", "test-key")
	t.Setenv("NVIDIA_NIM_BASE_URL", server.URL+"/v1")

	for run := 1; run <= 2; run++ {
		code, out, errOut := runCLI(t, "scan", "main.go")
		if code != 1 || errOut != "" || !strings.Contains(out, "Detected 1 vulnerability") {
			t.Fatalf("run %d: code=%d err=%q\n%s", run, code, errOut, out)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("LLM calls = %d, want 1 due to cache", calls.Load())
	}
}
