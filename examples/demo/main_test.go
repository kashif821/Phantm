package main

import (
	"bytes"
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestRunOfflineDemo(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run(context.Background(), &out, &errOut); err != nil {
		t.Fatalf("run: %v\noutput:\n%s\nerr:\n%s", err, out.String(), errOut.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("unexpected stderr:\n%s", errOut.String())
	}
	text := out.String()
	for _, expected := range []string{
		"Phantm offline demo",
		"Tier 1 AST extraction: handler.go (4 risky blocks)",
		"handler.go:131 in handleReport: exec.Command",
		"handler.go:132 in handleReport: http.Get",
		"1 file(s) had no risky patterns (Tier 1 early exit).",
		"[Intel: AbuseIPDB] IP 203.0.113.7 — score 91",
		"[Intel: AbuseIPDB] IP 198.51.100.23 — SKIPPED (no API key)",
		"[Intel: VirusTotal] URL https://updates.example.test/check — 4 malicious reports",
		"[Intel: VirusTotal] URL https://status.example.test/ping — SKIPPED (no API key)",
		"Offline LLM calls: 1 (deterministic stub, no network)",
		"Detected 2 vulnerability(ies)",
		"handler.go:131 [HIGH] command injection",
		"Persisted report read back from SQLite",
		"Total findings: 2",
		"handler.go  131",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("output missing %q:\n%s", expected, text)
		}
	}
}

func TestDemoShowsSubstantialByteReduction(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run(context.Background(), &out, &errOut); err != nil {
		t.Fatalf("run: %v", err)
	}
	text := out.String()
	for _, pattern := range []string{
		`Tier 1 context reduction:\s+([0-9.]+)%`,
		`Tier 3 prompt reduction:\s+([0-9.]+)%`,
	} {
		match := regexp.MustCompile(pattern).FindStringSubmatch(text)
		if len(match) != 2 {
			t.Fatalf("missing reduction metric for %q:\n%s", pattern, text)
		}
		value, err := strconv.ParseFloat(match[1], 64)
		if err != nil {
			t.Fatalf("parse reduction %q: %v", match[1], err)
		}
		if value < 50 {
			t.Errorf("reduction %.1f%% is lower than expected for the demo sample:\n%s", value, text)
		}
	}
}
