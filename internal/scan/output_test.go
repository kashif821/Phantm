package scan

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kashif821/phantm/internal/llm"
)

func TestNormalizeFormat(t *testing.T) {
	for _, value := range []string{"", "TEXT", "json", " Sarif "} {
		if _, err := NormalizeFormat(value); err != nil {
			t.Errorf("NormalizeFormat(%q): %v", value, err)
		}
	}
	if _, err := NormalizeFormat("xml"); err == nil {
		t.Fatal("expected unsupported format error")
	}
}

func TestWriteJSONOutput(t *testing.T) {
	result := &Result{
		Target: "repo", ScanID: "scan-1", FilesScanned: 3, FilesWithRiskyBlocks: 2,
		Tier1EarlyExits: 1, BaselineSuppressed: 2, ExitCode: ExitFindings,
		Findings: []llm.Finding{{File: "app.py", Line: 4, Severity: "HIGH", Type: "command injection", Description: "unsafe", Confidence: "high", Fix: "use subprocess", Evidence: "os.system(cmd)"}},
	}
	var out bytes.Buffer
	if err := WriteJSON(&out, result); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var decoded struct {
		Version int    `json:"version"`
		Target  string `json:"target"`
		ScanID  string `json:"scan_id"`
		Summary struct {
			FilesScanned       int `json:"files_scanned"`
			Findings           int `json:"findings"`
			BaselineSuppressed int `json:"baseline_suppressed"`
			ExitCode           int `json:"exit_code"`
		} `json:"summary"`
		Findings []llm.Finding `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("decode output: %v\n%s", err, out.String())
	}
	if decoded.Version != 1 || decoded.Target != "repo" || decoded.ScanID != "scan-1" || decoded.Summary.Findings != 1 || decoded.Summary.BaselineSuppressed != 2 || decoded.Summary.ExitCode != ExitFindings {
		t.Fatalf("unexpected json output: %+v", decoded)
	}
	if len(decoded.Findings) != 1 || decoded.Findings[0].Fix != "use subprocess" || decoded.Findings[0].Evidence != "os.system(cmd)" {
		t.Fatalf("unexpected findings: %+v", decoded.Findings)
	}
}

func TestWriteSARIFOutput(t *testing.T) {
	result := &Result{
		Target: "repo", FilesScanned: 1, ExitCode: ExitFindings,
		Findings: []llm.Finding{
			{File: "app.py", Line: 4, Severity: "CRITICAL", Type: "command injection", Description: "unsafe", Confidence: "high"},
			{File: "app.js", Line: 0, Severity: "MEDIUM", Type: "SSRF", Description: "fetch", Confidence: "medium"},
			{File: "app.rb", Line: 3, Severity: "LOW", Type: "weak crypto", Description: "md5"},
			{File: "app.py", Line: 9, Severity: "HIGH", Type: "command injection", Description: "unsafe again", Fix: "sandbox"},
		},
	}
	var out bytes.Buffer
	if err := WriteSARIF(&out, result, "v2.1.0"); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}
	var decoded struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					Rules   []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("decode sarif: %v\n%s", err, out.String())
	}
	if decoded.Schema != "https://json.schemastore.org/sarif-2.1.0.json" || decoded.Version != "2.1.0" {
		t.Fatalf("unexpected header: %+v", decoded)
	}
	if len(decoded.Runs) != 1 || decoded.Runs[0].Tool.Driver.Name != "Phantm" || decoded.Runs[0].Tool.Driver.Version != "2.1.0" {
		t.Fatalf("unexpected driver: %+v", decoded.Runs)
	}
	if len(decoded.Runs[0].Tool.Driver.Rules) != 3 {
		t.Fatalf("rules = %+v, want 3", decoded.Runs[0].Tool.Driver.Rules)
	}
	results := decoded.Runs[0].Results
	if len(results) != 4 {
		t.Fatalf("results = %+v", results)
	}
	if results[0].Level != "error" || results[0].RuleID != "phantm-command-injection" || results[0].Locations[0].PhysicalLocation.Region.StartLine != 4 {
		t.Errorf("unexpected critical result: %+v", results[0])
	}
	if results[1].Level != "warning" || results[1].Locations[0].PhysicalLocation.Region.StartLine != 1 {
		t.Errorf("unexpected medium result: %+v", results[1])
	}
	if results[2].Level != "note" {
		t.Errorf("unexpected low result: %+v", results[2])
	}
	if !strings.Contains(out.String(), `"fix": "sandbox"`) {
		t.Errorf("missing fix property:\n%s", out.String())
	}
}
