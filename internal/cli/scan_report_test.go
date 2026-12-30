package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const riskyMain = `package main

import "os/exec"

func main() {
	exec.Command("sh", "-c", "id")
}
`

func writeWorkspaceFile(t *testing.T, root, rel, content string) string {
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

func newMockLLMServer(t *testing.T, content string, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		var payload struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if payload.Model != "meta/llama-3.1-8b-instruct" {
			t.Errorf("model = %q", payload.Model)
		}
		if len(payload.Messages) != 2 || payload.Messages[0].Role != "system" || payload.Messages[1].Role != "user" {
			t.Errorf("unexpected messages: %+v", payload.Messages)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{
				map[string]any{"message": map[string]any{"content": content}},
			},
		})
	}))
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func TestScanWithMockLLMAndReport(t *testing.T) {
	home, workspace := newCLIEnv(t)
	writeWorkspaceFile(t, workspace, "main.go", riskyMain)

	var calls atomic.Int32
	server := newMockLLMServer(t, `[{"severity":"HIGH","type":"command injection","description":"unsafe exec","line":6,"confidence":"high"}]`, &calls)
	defer server.Close()
	t.Setenv("NVIDIA_NIM_API_KEY", "test-key")
	t.Setenv("NVIDIA_NIM_BASE_URL", server.URL+"/v1")

	code, out, errOut := runCLI(t, "scan", "main.go")
	if code != 1 || errOut != "" {
		t.Fatalf("scan: code=%d err=%q\nout:\n%s", code, errOut, out)
	}
	for _, expected := range []string{
		"Starting 3-tier audit",
		"Detected 1 vulnerability",
		"main.go:6 [HIGH] command injection - unsafe exec",
		"Scan Summary",
		"Tier 1 context reduction",
	} {
		if !strings.Contains(out, expected) {
			t.Errorf("scan output missing %q:\n%s", expected, out)
		}
	}
	if !strings.Contains(collapseSpaces(out), "Exit code: 1") {
		t.Errorf("scan output missing exit code:\n%s", out)
	}
	if calls.Load() != 1 {
		t.Fatalf("LLM calls = %d, want 1", calls.Load())
	}

	dbPath := filepath.Join(home, ".phantm", "phantm.db")
	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("database mode = %o, want 600", got)
	}

	code, out, errOut = runCLI(t, "report")
	if code != 0 || errOut != "" {
		t.Fatalf("report: code=%d err=%q\nout:\n%s", code, errOut, out)
	}
	for _, expected := range []string{
		"Phantm Scan Report",
		"Target:",
		"Total findings: 1",
		"main.go",
		"HIGH",
		"command injection",
		"unsafe exec",
	} {
		if !strings.Contains(out, expected) {
			t.Errorf("report missing %q:\n%s", expected, out)
		}
	}
	if strings.Contains(out, "q/esc quit") {
		t.Fatalf("non-TTY report opened the TUI:\n%s", out)
	}

	code, out, _ = runCLI(t, "report", "--plain")
	if code != 0 || !strings.Contains(out, "command injection") {
		t.Fatalf("plain report: code=%d out=%q", code, out)
	}

	code, _, errOut = runCLI(t, "report", "missing-scan-id")
	if code != 2 || !strings.Contains(errOut, "scan not found") {
		t.Fatalf("unknown scan: code=%d err=%q", code, errOut)
	}

	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(t, "report")
	if code != 4 || !strings.Contains(errOut, "insecure permissions") {
		t.Fatalf("insecure database: code=%d err=%q", code, errOut)
	}
}

func TestScanMissingKeyReturnsExit2(t *testing.T) {
	_, workspace := newCLIEnv(t)
	writeWorkspaceFile(t, workspace, "main.go", riskyMain)

	code, out, errOut := runCLI(t, "scan", "main.go")
	if code != 2 || !strings.Contains(errOut, "one or more LLM audits failed") {
		t.Fatalf("scan: code=%d err=%q\nout:\n%s", code, errOut, out)
	}
	for _, expected := range []string{"NVIDIA_NIM_API_KEY"} {
		if !strings.Contains(out, expected) {
			t.Errorf("scan output missing %q:\n%s", expected, out)
		}
	}
	if !strings.Contains(collapseSpaces(out), "Exit code: 2") {
		t.Errorf("scan output missing exit code:\n%s", out)
	}
}

func TestScanUntrustedConfiguredModelReturnsExit2(t *testing.T) {
	_, workspace := newCLIEnv(t)
	writeWorkspaceFile(t, workspace, "main.go", riskyMain)
	if code, out, errOut := runCLI(t, "config", "set", "default_model", "unknown/model"); code != 0 {
		t.Fatalf("config set: code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut := runCLI(t, "scan", "main.go")
	if code != 2 || !strings.Contains(errOut, "one or more LLM audits failed") {
		t.Fatalf("scan: code=%d err=%q\nout:\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "untrusted LLM provider") {
		t.Fatalf("missing provider error:\n%s", out)
	}
}

func TestScanLLMFailuresReturnExit3(t *testing.T) {
	t.Run("auth", func(t *testing.T) {
		_, workspace := newCLIEnv(t)
		writeWorkspaceFile(t, workspace, "main.go", riskyMain)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer server.Close()
		t.Setenv("NVIDIA_NIM_API_KEY", "super-secret")
		t.Setenv("NVIDIA_NIM_BASE_URL", server.URL+"/v1")

		code, out, errOut := runCLI(t, "scan", "main.go")
		if code != 3 || !strings.Contains(errOut, "one or more LLM audits failed") {
			t.Fatalf("scan: code=%d err=%q\nout:\n%s", code, errOut, out)
		}
		if !strings.Contains(out, "authentication failed") || strings.Contains(out, "super-secret") || strings.Contains(errOut, "super-secret") {
			t.Fatalf("unexpected auth output:\n%s", out)
		}
	})

	t.Run("invalid output", func(t *testing.T) {
		_, workspace := newCLIEnv(t)
		writeWorkspaceFile(t, workspace, "main.go", riskyMain)
		server := newMockLLMServer(t, "not json", &atomic.Int32{})
		defer server.Close()
		t.Setenv("NVIDIA_NIM_API_KEY", "test-key")
		t.Setenv("NVIDIA_NIM_BASE_URL", server.URL+"/v1")

		code, out, errOut := runCLI(t, "scan", "main.go")
		if code != 3 || !strings.Contains(errOut, "one or more LLM audits failed") {
			t.Fatalf("scan: code=%d err=%q\nout:\n%s", code, errOut, out)
		}
		if !strings.Contains(out, "parse LLM findings") {
			t.Fatalf("missing parse error:\n%s", out)
		}
	})
}

func TestScanCleanSkipsLLMAndPersists(t *testing.T) {
	_, workspace := newCLIEnv(t)
	writeWorkspaceFile(t, workspace, "clean.go", "package clean\n\nfunc add(a, b int) int { return a + b }\n")

	var calls atomic.Int32
	server := newMockLLMServer(t, "[]", &calls)
	defer server.Close()
	t.Setenv("NVIDIA_NIM_API_KEY", "test-key")
	t.Setenv("NVIDIA_NIM_BASE_URL", server.URL+"/v1")

	code, out, errOut := runCLI(t, "scan", "clean.go")
	if code != 0 || errOut != "" {
		t.Fatalf("scan: code=%d err=%q\nout:\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "No risky patterns") {
		t.Fatalf("unexpected clean output:\n%s", out)
	}
	if calls.Load() != 0 {
		t.Fatalf("LLM calls = %d, want 0", calls.Load())
	}

	code, out, errOut = runCLI(t, "report")
	if code != 0 || errOut != "" {
		t.Fatalf("report: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(out, "Total findings: 0") || !strings.Contains(out, "No findings recorded") {
		t.Fatalf("unexpected clean report:\n%s", out)
	}
}

func TestScanPathSecurityErrors(t *testing.T) {
	_, workspace := newCLIEnv(t)
	writeWorkspaceFile(t, workspace, "main.go", riskyMain)

	outside := filepath.Join(filepath.Dir(workspace), "outside.go")
	if err := os.WriteFile(outside, []byte(riskyMain), 0o600); err != nil {
		t.Fatal(err)
	}

	code, _, errOut := runCLI(t, "scan", "missing.go")
	if code != 2 || !strings.Contains(errOut, "does not exist") {
		t.Fatalf("missing target: code=%d err=%q", code, errOut)
	}

	code, _, errOut = runCLI(t, "scan", "../outside.go")
	if code != 4 || !strings.Contains(errOut, "escapes workspace") {
		t.Fatalf("path escape: code=%d err=%q", code, errOut)
	}

	code, _, errOut = runCLI(t, "scan", outside)
	if code != 4 || !strings.Contains(errOut, "escapes workspace") {
		t.Fatalf("absolute escape: code=%d err=%q", code, errOut)
	}

	link := filepath.Join(workspace, "link.go")
	if err := os.Symlink(filepath.Join(workspace, "main.go"), link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	code, _, errOut = runCLI(t, "scan", "link.go")
	if code != 4 || !strings.Contains(errOut, "symlink") {
		t.Fatalf("symlink target: code=%d err=%q", code, errOut)
	}
}
