package cli

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func unsetEnvForTest(t *testing.T, key string) {
	t.Helper()
	old, ok := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if ok {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func newCLIEnv(t *testing.T) (home, workspace string) {
	t.Helper()
	home = t.TempDir()
	workspace = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, key := range []string{
		"PHANTM_DEFAULT_MODEL",
		"PHANTM_GITHUB_TOKEN",
		"PHANTM_VIRUSTOTAL_API_KEY",
		"PHANTM_ABUSEIPDB_API_KEY",
		"PHANTM_NVD_API_KEY",
		"PHANTM_CACHE_VIRUSTOTAL_TTL_HOURS",
		"PHANTM_CACHE_ABUSEIPDB_TTL_HOURS",
		"PHANTM_CACHE_NVD_TTL_DAYS",
		"NVIDIA_NIM_API_KEY",
		"NVIDIA_NIM_BASE_URL",
		"OPENROUTER_API_KEY",
		"OPENROUTER_BASE_URL",
		"OPENAI_API_KEY",
		"OPENAI_BASE_URL",
		"DEEPSEEK_API_KEY",
		"DEEPSEEK_BASE_URL",
		"GROQ_API_KEY",
		"GROQ_BASE_URL",
	} {
		unsetEnvForTest(t, key)
	}
	t.Chdir(workspace)
	return home, workspace
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestConfigCommandsThroughRoot(t *testing.T) {
	newCLIEnv(t)

	code, out, errOut := runCLI(t, "config", "show")
	if code != 0 || errOut != "" {
		t.Fatalf("config show: code=%d err=%q", code, errOut)
	}
	for _, expected := range []string{"Phantm Configuration", "default_model", "nvidia_nim/meta/llama-3.1-8b-instruct", "[UNSET]"} {
		if !strings.Contains(out, expected) {
			t.Errorf("config show missing %q:\n%s", expected, out)
		}
	}

	code, out, errOut = runCLI(t, "config", "set", "cache_virustotal_ttl_hours", "12")
	if code != 0 || errOut != "" || !strings.Contains(out, "Set cache_virustotal_ttl_hours = 12") {
		t.Fatalf("config set: code=%d out=%q err=%q", code, out, errOut)
	}
	_, out, _ = runCLI(t, "config", "show")
	if !strings.Contains(out, "12") {
		t.Fatalf("config show did not include updated TTL:\n%s", out)
	}

	code, _, errOut = runCLI(t, "config", "set", "system.malicious_flag", "true")
	if code != 2 {
		t.Fatalf("disallowed config set code = %d, want 2", code)
	}
	if !strings.Contains(errOut, "not permitted") {
		t.Fatalf("unexpected error: %q", errOut)
	}
}

func TestReportWithoutDatabaseIsClean(t *testing.T) {
	home, _ := newCLIEnv(t)
	code, out, errOut := runCLI(t, "report")
	if code != 0 || errOut != "" {
		t.Fatalf("report: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(out, "No scans have been run yet.") {
		t.Fatalf("unexpected report output: %q", out)
	}
	dbPath := filepath.Join(home, ".phantm", "phantm.db")
	if _, err := os.Stat(dbPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("report created database or unexpected error: %v", err)
	}
}

func TestRootHelpAndVersion(t *testing.T) {
	newCLIEnv(t)
	code, out, errOut := runCLI(t, "--help")
	if code != 0 || errOut != "" {
		t.Fatalf("--help: code=%d err=%q", code, errOut)
	}
	for _, expected := range []string{"Usage:", "scan", "report", "config"} {
		if !strings.Contains(out, expected) {
			t.Errorf("help missing %q:\n%s", expected, out)
		}
	}

	code, out, errOut = runCLI(t, "--version")
	if code != 0 || errOut != "" || !strings.Contains(out, Version) {
		t.Fatalf("--version: code=%d out=%q err=%q", code, out, errOut)
	}

	code, _, errOut = runCLI(t, "not-a-command")
	if code != 2 || !strings.Contains(errOut, "unknown command") {
		t.Fatalf("unknown command: code=%d err=%q", code, errOut)
	}
}
