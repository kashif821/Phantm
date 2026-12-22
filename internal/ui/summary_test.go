package ui

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrintScanSummary(t *testing.T) {
	var out bytes.Buffer
	p := New(&out, &bytes.Buffer{})
	p.PrintScanSummary(ScanSummary{
		Target:               "/work/app",
		FilesScanned:         10,
		FilesWithRiskyBlocks: 2,
		Tier1EarlyExits:      8,
		Findings:             1,
		SourceBytes:          10000,
		SnippetBytes:         250,
		PromptBytes:          1250,
		ExitCode:             1,
	})
	text := out.String()
	for _, expected := range []string{
		"Scan Summary",
		"Target:",
		"/work/app",
		"Tier 1 context reduction:",
		"97.5% (250 of 10000 source bytes)",
		"Tier 3 prompt reduction:",
		"87.5% (1250 of 10000 source bytes)",
		"Exit code:",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("missing %q in:\n%s", expected, text)
		}
	}
}

func TestReductionPercentEdgeCases(t *testing.T) {
	if got := ReductionPercent(0, 10); got != 0 {
		t.Fatalf("zero source reduction = %v", got)
	}
	if got := ReductionPercent(100, 0); got != 100 {
		t.Fatalf("zero reduced reduction = %v", got)
	}
	if got := ReductionPercent(100, 200); got != -100 {
		t.Fatalf("oversized reduced reduction = %v", got)
	}
}

func TestPrinterHandlesNilWriters(t *testing.T) {
	p := &Printer{}
	p.Info("ignored")
	p.Error("ignored")
	p.Line("ignored")
	p.PrintScanSummary(ScanSummary{Target: "x"})
}
