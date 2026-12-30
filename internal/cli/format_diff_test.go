package cli

import (
	"encoding/json"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
)

func TestScanJSONAndSARIFFormats(t *testing.T) {
	for _, format := range []string{"json", "sarif"} {
		t.Run(format, func(t *testing.T) {
			_, workspace := newCLIEnv(t)
			writeWorkspaceFile(t, workspace, "main.go", riskyMain)
			var calls atomic.Int32
			server := newMockLLMServer(t, `[{"severity":"HIGH","type":"command injection","description":"unsafe exec","line":6,"confidence":"high","fix":"avoid shell"}]`, &calls)
			defer server.Close()
			t.Setenv("NVIDIA_NIM_API_KEY", "test-key")
			t.Setenv("NVIDIA_NIM_BASE_URL", server.URL+"/v1")

			code, out, errOut := runCLI(t, "scan", "main.go", "--format", format)
			if code != 1 {
				t.Fatalf("code = %d, want 1; err=%q out=%q", code, errOut, out)
			}
			if !strings.Contains(errOut, "Detected 1 vulnerability") {
				t.Fatalf("progress missing from stderr:\n%s", errOut)
			}
			var payload map[string]any
			if err := json.Unmarshal([]byte(out), &payload); err != nil {
				t.Fatalf("stdout is not valid JSON: %v\n%s", err, out)
			}
			if format == "json" {
				if payload["version"].(float64) != 1 {
					t.Fatalf("unexpected json payload: %+v", payload)
				}
			} else if payload["version"] != "2.1.0" {
				t.Fatalf("unexpected sarif payload: %+v", payload)
			}
		})
	}
}

func TestScanInvalidFormat(t *testing.T) {
	newCLIEnv(t)
	code, _, errOut := runCLI(t, "scan", ".", "--format", "xml")
	if code != 2 || !strings.Contains(errOut, "format") {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
}

func initGitRepo(t *testing.T, dir string) {
	t.Helper()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("git unavailable or failed: %v: %s", err, out)
		}
	}
	runGit("init", "-q")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
}

func TestDiffScansOnlyChangedFiles(t *testing.T) {
	_, workspace := newCLIEnv(t)
	initGitRepo(t, workspace)
	writeWorkspaceFile(t, workspace, "unchanged.go", riskyMain)
	writeWorkspaceFile(t, workspace, "updated.py", "import os\n\ndef run(cmd):\n    os.system(cmd)\n")
	if out, err := exec.Command("git", "-C", workspace, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v: %s", err, out)
	}
	if out, err := exec.Command("git", "-C", workspace, "commit", "-q", "-m", "base").CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v: %s", err, out)
	}

	writeWorkspaceFile(t, workspace, "updated.py", "import os\n\ndef run(cmd):\n    os.system(cmd)\n    os.system(cmd)\n")
	writeWorkspaceFile(t, workspace, "added.js", "function load(url) {\n  fetch(url);\n}\n")
	writeWorkspaceFile(t, workspace, "docs.txt", "changed text\n")

	var calls atomic.Int32
	var prompts atomic.Value
	server := newPromptCaptureServer(t, &calls, &prompts, "[]")
	defer server.Close()
	t.Setenv("NVIDIA_NIM_API_KEY", "test-key")
	t.Setenv("NVIDIA_NIM_BASE_URL", server.URL+"/v1")

	code, out, errOut := runCLI(t, "diff")
	if code != 0 {
		t.Fatalf("diff: code=%d err=%q\nout:\n%s", code, errOut, out)
	}
	if calls.Load() != 2 {
		t.Fatalf("LLM calls = %d, want 2; prompts=%v", calls.Load(), prompts.Load())
	}
	joined, _ := prompts.Load().(string)
	if strings.Contains(joined, "updated.go") || strings.Contains(joined, "unchanged.go") || strings.Contains(joined, "docs.txt") {
		t.Fatalf("unchanged/non-source files were scanned:\n%s", joined)
	}
	if !strings.Contains(out, "Files scanned") || !strings.Contains(out, "2") {
		t.Fatalf("unexpected diff workdir output:\n%s", out)
	}
}

func TestDiffRejectsOptionLikeBase(t *testing.T) {
	newCLIEnv(t)
	code, _, errOut := runCLI(t, "diff", "--", "-not-a-ref")
	if code != 2 || !strings.Contains(errOut, "invalid git base") {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
}

func newPromptCaptureServer(t *testing.T, calls *atomic.Int32, prompts *atomic.Value, content string) *testServer {
	return newTestServer(t, calls, prompts, content)
}
