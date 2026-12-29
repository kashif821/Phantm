package scan

import (
	"fmt"
	"strings"

	"github.com/kashif821/phantm/internal/llm"
	"github.com/kashif821/phantm/internal/policy"
)

// NormalizeFailOn validates a CI fail-on threshold. Empty defaults to LOW and
// NONE disables finding-based failure exits.
func NormalizeFailOn(value string) (string, error) {
	value = strings.ToUpper(strings.TrimSpace(value))
	if value == "" {
		return "LOW", nil
	}
	if value == "NONE" || policy.ValidSeverity(value) {
		return value, nil
	}
	return "", fmt.Errorf("%w: fail_on must be CRITICAL, HIGH, MEDIUM, LOW, or NONE", ErrInvalidConfig)
}

// NormalizeMinConfidence validates a minimum-confidence threshold.
func NormalizeMinConfidence(value string) (string, error) {
	value = strings.ToUpper(strings.TrimSpace(value))
	if value == "" {
		return "LOW", nil
	}
	switch value {
	case "HIGH", "MEDIUM", "LOW":
		return value, nil
	default:
		return "", fmt.Errorf("%w: min_confidence must be HIGH, MEDIUM, or LOW", ErrInvalidConfig)
	}
}

func severityRank(value string) int {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "LOW":
		return 1
	case "MEDIUM":
		return 2
	case "HIGH":
		return 3
	case "CRITICAL":
		return 4
	default:
		return 0
	}
}

func confidenceRank(value string) int {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 1
	}
}

// FindingMeetsThreshold reports whether a finding should fail CI under the
// severity and confidence thresholds.
func FindingMeetsThreshold(finding llm.Finding, failOn, minConfidence string) bool {
	failOn, err := NormalizeFailOn(failOn)
	if err != nil || failOn == "NONE" {
		return false
	}
	minConfidence, err = NormalizeMinConfidence(minConfidence)
	if err != nil {
		return false
	}
	if severityRank(finding.Severity) < severityRank(failOn) {
		return false
	}
	return confidenceRank(finding.Confidence) >= confidenceRank(minConfidence)
}

// HasFailingFinding reports whether any finding meets the configured CI exit
// thresholds.
func HasFailingFinding(findings []llm.Finding, failOn, minConfidence string) bool {
	for _, finding := range findings {
		if FindingMeetsThreshold(finding, failOn, minConfidence) {
			return true
		}
	}
	return false
}
