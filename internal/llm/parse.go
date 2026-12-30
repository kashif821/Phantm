package llm

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kashif821/phantm/internal/policy"
)

type Finding struct {
	File        string `json:"file"`
	Line        int    `json:"line,omitempty"`
	Severity    string `json:"severity"`
	Type        string `json:"type"`
	Description string `json:"description"`
	Confidence  string `json:"confidence,omitempty"`
	Fix         string `json:"fix,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
}

// ParseFindings extracts the first JSON array from an LLM response and validates findings.
func ParseFindings(raw, relPath string) ([]Finding, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty LLM response")
	}

	start := strings.Index(trimmed, "[")
	end := strings.LastIndex(trimmed, "]")
	if start >= 0 && end > start {
		return decodeFindings(trimmed[start:end+1], relPath)
	}
	if objStart := strings.Index(trimmed, "{"); objStart >= 0 {
		if objEnd := strings.LastIndex(trimmed, "}"); objEnd > objStart {
			return decodeSingleFinding(trimmed[objStart:objEnd+1], relPath)
		}
	}
	return nil, errors.New("no JSON array found in LLM response")
}

func decodeFindings(payload, relPath string) ([]Finding, error) {
	var items []map[string]any
	if err := json.Unmarshal([]byte(payload), &items); err != nil {
		return nil, fmt.Errorf("decode LLM findings: %w", err)
	}
	findings := make([]Finding, 0, len(items))
	for _, item := range items {
		if finding, ok := findingFromMap(item, relPath); ok {
			findings = append(findings, finding)
		}
	}
	return findings, nil
}

func decodeSingleFinding(payload, relPath string) ([]Finding, error) {
	var item map[string]any
	if err := json.Unmarshal([]byte(payload), &item); err != nil {
		return nil, fmt.Errorf("decode LLM finding: %w", err)
	}
	if finding, ok := findingFromMap(item, relPath); ok {
		return []Finding{finding}, nil
	}
	return []Finding{}, nil
}

func findingFromMap(item map[string]any, relPath string) (Finding, bool) {
	severity, _ := item["severity"].(string)
	if !policy.ValidSeverity(severity) {
		return Finding{}, false
	}
	finding := Finding{
		File:        relPath,
		Severity:    strings.ToUpper(severity),
		Type:        stringField(item, "type"),
		Description: stringField(item, "description"),
		Confidence:  stringField(item, "confidence"),
		Fix:         stringField(item, "fix"),
		Evidence:    stringField(item, "evidence"),
		Line:        intField(item["line"]),
	}
	if finding.Type == "" {
		finding.Type = "unknown"
	}
	return finding, true
}

func stringField(item map[string]any, key string) string {
	value, ok := item[key]
	if !ok || value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return fmt.Sprint(value)
}

func intField(value any) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case int:
		return typed
	case json.Number:
		parsed, _ := typed.Int64()
		return int(parsed)
	case string:
		parsed, _ := strconv.Atoi(strings.TrimSpace(typed))
		return parsed
	default:
		return 0
	}
}
