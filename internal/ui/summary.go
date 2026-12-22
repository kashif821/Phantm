package ui

import (
	"fmt"
	"text/tabwriter"
)

type ScanSummary struct {
	Target               string
	FilesScanned         int
	FilesWithRiskyBlocks int
	Tier1EarlyExits      int
	Findings             int
	SourceBytes          int
	SnippetBytes         int
	PromptBytes          int
	ExitCode             int
}

// PrintScanSummary writes a plain summary; no terminal styling is used.
func (p *Printer) PrintScanSummary(summary ScanSummary) {
	if p == nil || p.Out == nil {
		return
	}
	fmt.Fprintln(p.Out, "\nScan Summary")
	tw := tabwriter.NewWriter(p.Out, 0, 4, 2, ' ', 0)
	rows := [][2]string{
		{"Target", summary.Target},
		{"Files scanned", fmt.Sprint(summary.FilesScanned)},
		{"Files with risky blocks", fmt.Sprint(summary.FilesWithRiskyBlocks)},
		{"Tier 1 early exits", fmt.Sprint(summary.Tier1EarlyExits)},
		{"Findings", fmt.Sprint(summary.Findings)},
		{
			"Tier 1 context reduction",
			fmt.Sprintf("%.1f%% (%d of %d source bytes)", ReductionPercent(summary.SourceBytes, summary.SnippetBytes), summary.SnippetBytes, summary.SourceBytes),
		},
		{
			"Tier 3 prompt reduction",
			fmt.Sprintf("%.1f%% (%d of %d source bytes)", ReductionPercent(summary.SourceBytes, summary.PromptBytes), summary.PromptBytes, summary.SourceBytes),
		},
		{"Exit code", fmt.Sprint(summary.ExitCode)},
	}
	for _, row := range rows {
		fmt.Fprintf(tw, "%s:\t%s\n", row[0], row[1])
	}
	_ = tw.Flush()
}

// ReductionPercent reports how much smaller reduced is than original.
// Negative values mean the reduced payload is larger than the source.
func ReductionPercent(original, reduced int) float64 {
	if original <= 0 {
		return 0
	}
	return (1 - float64(reduced)/float64(original)) * 100
}
