package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"

	"github.com/kashif821/phantm/internal/llm"
)

const (
	FormatText  = "text"
	FormatJSON  = "json"
	FormatSARIF = "sarif"
)

// NormalizeFormat validates a scan output format name.
func NormalizeFormat(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return FormatText, nil
	}
	switch value {
	case FormatText, FormatJSON, FormatSARIF:
		return value, nil
	default:
		return "", fmt.Errorf("%w: format must be text, json, or sarif", ErrInvalidConfig)
	}
}

type jsonSummary struct {
	FilesScanned         int `json:"files_scanned"`
	FilesWithRiskyBlocks int `json:"files_with_risky_blocks"`
	Tier1EarlyExits      int `json:"tier1_early_exits"`
	Findings             int `json:"findings"`
	BaselineSuppressed   int `json:"baseline_suppressed"`
	ExitCode             int `json:"exit_code"`
}

type jsonOutput struct {
	Version  int           `json:"version"`
	Target   string        `json:"target"`
	ScanID   string        `json:"scan_id,omitempty"`
	Summary  jsonSummary   `json:"summary"`
	Findings []llm.Finding `json:"findings"`
}

// WriteJSON writes a machine-readable scan result to w.
func WriteJSON(w io.Writer, result *Result) error {
	if w == nil {
		return nil
	}
	if result == nil {
		result = &Result{}
	}
	findings := result.Findings
	if findings == nil {
		findings = []llm.Finding{}
	}
	payload := jsonOutput{
		Version: 1,
		Target:  result.Target,
		ScanID:  result.ScanID,
		Summary: jsonSummary{
			FilesScanned:         result.FilesScanned,
			FilesWithRiskyBlocks: result.FilesWithRiskyBlocks,
			Tier1EarlyExits:      result.Tier1EarlyExits,
			Findings:             len(result.Findings),
			BaselineSuppressed:   result.BaselineSuppressed,
			ExitCode:             result.ExitCode,
		},
		Findings: findings,
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(payload)
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name,omitempty"`
	ShortDescription     sarifMessage    `json:"shortDescription"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	RuleIndex  int             `json:"ruleIndex"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

func sarifLevel(severity string) string {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM", "warning":
		return "warning"
	default:
		return "note"
	}
}

func sarifRuleID(vulnType string) string {
	var b strings.Builder
	b.WriteString("phantm-")
	for _, r := range strings.ToLower(strings.TrimSpace(vulnType)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		} else if b.Len() > len("phantm-") && b.String()[b.Len()-1] != '-' {
			b.WriteByte('-')
		}
	}
	id := strings.TrimSuffix(b.String(), "-")
	if id == "phantm-" || id == "phantm" {
		return "phantm-unknown"
	}
	return id
}

// WriteSARIF writes a SARIF 2.1.0 log for GitHub Code Scanning and other CI tools.
func WriteSARIF(w io.Writer, result *Result, version string) error {
	if w == nil {
		return nil
	}
	if result == nil {
		result = &Result{}
	}
	ruleIDs := make(map[string]string, len(result.Findings))
	for _, finding := range result.Findings {
		id := sarifRuleID(finding.Type)
		if _, ok := ruleIDs[finding.Type]; !ok {
			ruleIDs[finding.Type] = id
		}
	}
	types := make([]string, 0, len(ruleIDs))
	for vulnType := range ruleIDs {
		types = append(types, vulnType)
	}
	sort.Slice(types, func(i, j int) bool {
		left, right := strings.ToLower(types[i]), strings.ToLower(types[j])
		if left != right {
			return left < right
		}
		return types[i] < types[j]
	})
	rules := make([]sarifRule, 0, len(types))
	ruleIndex := make(map[string]int, len(types))
	ruleLevel := make(map[string]string, len(types))
	for _, vulnType := range types {
		level := "note"
		for _, finding := range result.Findings {
			if finding.Type == vulnType && sarifLevel(finding.Severity) == "error" {
				level = "error"
				break
			}
			if finding.Type == vulnType && sarifLevel(finding.Severity) == "warning" {
				level = "warning"
			}
		}
		label := vulnType
		if strings.TrimSpace(label) == "" {
			label = "unknown"
		}
		ruleIndex[vulnType] = len(rules)
		ruleLevel[vulnType] = level
		rules = append(rules, sarifRule{
			ID:               ruleIDs[vulnType],
			Name:             vulnType,
			ShortDescription: sarifMessage{Text: label},
			DefaultConfiguration: sarifRuleConfig{
				Level: level,
			},
		})
	}
	results := make([]sarifResult, 0, len(result.Findings))
	for _, finding := range result.Findings {
		line := finding.Line
		if line < 1 {
			line = 1
		}
		properties := map[string]any{
			"severity": finding.Severity,
		}
		if finding.Confidence != "" {
			properties["confidence"] = finding.Confidence
		}
		if finding.Fix != "" {
			properties["fix"] = finding.Fix
		}
		if finding.Evidence != "" {
			properties["evidence"] = finding.Evidence
		}
		results = append(results, sarifResult{
			RuleID:    ruleIDs[finding.Type],
			RuleIndex: ruleIndex[finding.Type],
			Level:     sarifLevel(finding.Severity),
			Message:   sarifMessage{Text: finding.Description},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: finding.File},
					Region:           sarifRegion{StartLine: line},
				},
			}},
			Properties: properties,
		})
	}
	payload := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "Phantm",
				Version:        strings.TrimPrefix(strings.TrimSpace(version), "v"),
				InformationURI: "https://github.com/kashif821/Phantm",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(payload)
}
