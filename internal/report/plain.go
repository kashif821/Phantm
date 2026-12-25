package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// Plain writes a non-interactive text report.
func Plain(out io.Writer, data *Data) error {
	if out == nil {
		return nil
	}
	if data == nil {
		_, err := fmt.Fprintln(out, "No scans have been run yet.")
		return err
	}

	scan := data.Scan
	if _, err := fmt.Fprintln(out, "Phantm Scan Report"); err != nil {
		return err
	}
	rows := [][2]string{
		{"Scan ID", cell(scan.ScanID)},
		{"Target", cell(scan.TargetPath)},
		{"Timestamp", cell(scan.Timestamp)},
		{"Files scanned", fmt.Sprint(scan.FilesScanned)},
		{"Total findings", fmt.Sprint(scan.TotalFindings)},
	}
	for _, row := range rows {
		if _, err := fmt.Fprintf(out, "%s: %s\n", row[0], row[1]); err != nil {
			return err
		}
	}

	if len(data.Findings) == 0 {
		_, err := fmt.Fprintln(out, "\nNo findings recorded for this scan.")
		return err
	}

	if _, err := fmt.Fprintln(out); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	header := []string{"FILE", "LINE", "SEVERITY", "TYPE", "DESCRIPTION"}
	if _, err := fmt.Fprintln(tw, strings.Join(header, "\t")); err != nil {
		return err
	}
	for _, finding := range data.Findings {
		line := cell(finding.LineNumber)
		if line == "" {
			line = "-"
		}
		row := []string{
			cell(finding.FilePath),
			line,
			strings.ToUpper(cell(finding.Severity)),
			cell(finding.VulnType),
			cell(finding.Description),
		}
		if _, err := fmt.Fprintln(tw, strings.Join(row, "\t")); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func cell(value string) string {
	return strings.Join(strings.Fields(value), " ")
}
