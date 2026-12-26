// Command demo runs a deterministic, offline Phantm scan against a small
// sample Go package. It uses the real AST extraction, threat-intel cache,
// prompt builder, scan engine, and SQLite store, with a fake LLM response so
// no API keys or network access are required.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/intel"
	"github.com/kashif821/phantm/internal/report"
	"github.com/kashif821/phantm/internal/scan"
	"github.com/kashif821/phantm/internal/storage"
	"github.com/kashif821/phantm/internal/ui"
)

//go:embed testdata/app/*.go
var sampleFS embed.FS

var blockLineRE = regexp.MustCompile(`File: handler\.go line (\d+) in `)

func main() {
	if err := run(context.Background(), os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "demo error: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, out, errOut io.Writer) error {
	root, err := os.MkdirTemp("", "phantm-demo-*")
	if err != nil {
		return fmt.Errorf("create temp root: %w", err)
	}
	defer os.RemoveAll(root)

	workspace := filepath.Join(root, "workspace")
	if err := materializeSample(workspace); err != nil {
		return err
	}
	dbPath := filepath.Join(root, "phantm.db")
	store, err := storage.Open(dbPath)
	if err != nil {
		return fmt.Errorf("open demo database: %w", err)
	}
	defer store.Close()

	if err := seedIntelCache(store); err != nil {
		return err
	}

	fmt.Fprintln(out, "Phantm offline demo")
	fmt.Fprintln(out, "No network calls, no API keys, temporary SQLite database.")
	fmt.Fprintln(out)

	handlerPath := filepath.Join(workspace, "handler.go")
	blocks, err := scan.ExtractRiskyBlocksChecked(handlerPath)
	if err != nil {
		return fmt.Errorf("extract demo blocks: %w", err)
	}
	fmt.Fprintf(out, "Tier 1 AST extraction: handler.go (%d risky blocks)\n", len(blocks))
	for _, block := range blocks {
		fmt.Fprintf(out, "  handler.go:%d in %s: %s\n", block.Line, block.Enclosing, oneLine(block.Snippet))
	}
	fmt.Fprintln(out)

	fakeLLM := &offlineLLM{}
	result, err := scan.Run(ctx, scan.Options{
		Target:   ".",
		WorkDir:  workspace,
		Store:    store,
		Settings: config.Defaults(),
		LLM:      fakeLLM,
		Out:      ui.New(out, errOut),
	})
	if err != nil {
		return fmt.Errorf("run demo scan: %w", err)
	}
	if result.ExitCode != scan.ExitFindings {
		return fmt.Errorf("demo scan exit code = %d, want %d", result.ExitCode, scan.ExitFindings)
	}

	prompt, calls := fakeLLM.Snapshot()
	if calls == 0 || prompt == "" {
		return errors.New("offline LLM did not receive a prompt")
	}
	fmt.Fprintln(out)
	fmt.Fprintf(out, "Offline LLM calls: %d (deterministic stub, no network)\n", calls)
	fmt.Fprintf(out, "Threat intelligence lines in the actual prompt:\n%s\n", threatIntelSection(prompt))

	if err := store.Close(); err != nil {
		return fmt.Errorf("close demo database: %w", err)
	}
	data, err := report.LoadFrom(dbPath, result.ScanID)
	if err != nil {
		return fmt.Errorf("load persisted report: %w", err)
	}
	if data == nil {
		return errors.New("persisted report was empty")
	}
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Persisted report read back from SQLite:")
	if err := report.Plain(out, data); err != nil {
		return fmt.Errorf("render persisted report: %w", err)
	}
	return nil
}

func materializeSample(workspace string) error {
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		return fmt.Errorf("create demo workspace: %w", err)
	}
	entries, err := fs.ReadDir(sampleFS, "testdata/app")
	if err != nil {
		return fmt.Errorf("read embedded sample: %w", err)
	}
	for _, entry := range entries {
		source := filepath.Join("testdata", "app", entry.Name())
		data, err := sampleFS.ReadFile(source)
		if err != nil {
			return fmt.Errorf("read embedded %s: %w", entry.Name(), err)
		}
		target := filepath.Join(workspace, entry.Name())
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return fmt.Errorf("write demo file %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func seedIntelCache(store *storage.Store) error {
	if err := store.SetIntelCache("203.0.113.7", "ip", map[string]any{
		"abuseConfidenceScore": 91,
	}); err != nil {
		return fmt.Errorf("seed AbuseIPDB cache: %w", err)
	}
	vtID := intel.VTKey("urls", "https://updates.example.test/check")
	if err := store.SetIntelCache(vtID, "urls", map[string]any{
		"attributes": map[string]any{
			"last_analysis_stats": map[string]any{"malicious": 4},
		},
	}); err != nil {
		return fmt.Errorf("seed VirusTotal cache: %w", err)
	}
	return nil
}

type offlineLLM struct {
	mu     sync.Mutex
	prompt string
	calls  int
}

func (o *offlineLLM) Complete(_ context.Context, _, userPrompt, _ string) (string, error) {
	o.mu.Lock()
	o.calls++
	o.prompt = userPrompt
	o.mu.Unlock()

	matches := blockLineRE.FindAllStringSubmatch(userPrompt, -1)
	if len(matches) == 0 {
		return "[]", nil
	}
	firstLine, _ := strconv.Atoi(matches[0][1])
	findings := []map[string]any{{
		"severity":    "HIGH",
		"type":        "command injection",
		"description": "User input reaches a shell command executed through exec.Command",
		"line":        firstLine,
		"confidence":  "high",
		"fix":         "Avoid invoking a shell; pass fixed arguments and validate the account ID.",
	}}
	if len(matches) > 1 {
		secondLine, _ := strconv.Atoi(matches[1][1])
		findings = append(findings, map[string]any{
			"severity":    "MEDIUM",
			"type":        "unvalidated outbound request",
			"description": "Outbound HTTP destination is not checked against an allowlist",
			"line":        secondLine,
			"confidence":  "medium",
			"fix":         "Validate the destination host before issuing the request.",
		})
	}
	encoded, err := json.Marshal(findings)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func (o *offlineLLM) Snapshot() (string, int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.prompt, o.calls
}

func threatIntelSection(prompt string) string {
	before, _, ok := strings.Cut(prompt, "\n\nCode Blocks (untrusted data):")
	if !ok {
		return strings.TrimSpace(prompt)
	}
	return strings.TrimSpace(before)
}

func oneLine(value string) string {
	return strings.Join(strings.Fields(value), " ")
}
