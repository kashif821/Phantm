package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kashif821/phantm/internal/llm"
)

const (
	baselineVersion      = 1
	maxBaselineFileBytes = 4 << 20
)

// BaselineFinding is one accepted finding entry. Matching uses file and type,
// plus description when present; line is kept as documentation and ignored for
// matching so code movement does not invalidate a baseline.
type BaselineFinding struct {
	File        string `json:"file"`
	Line        int    `json:"line,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Type        string `json:"type,omitempty"`
	Description string `json:"description,omitempty"`
}

// Baseline stores accepted findings suppressed during scans.
type Baseline struct {
	Version   int               `json:"version"`
	UpdatedAt string            `json:"updated_at,omitempty"`
	Findings  []BaselineFinding `json:"findings"`
}

// LoadBaseline reads and validates a baseline JSON file.
func LoadBaseline(path string) (*Baseline, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("baseline file does not exist: %s", path)
		}
		return nil, fmt.Errorf("inspect baseline: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("baseline path is a symlink: %s", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("baseline path is not a regular file: %s", path)
	}
	if info.Size() > maxBaselineFileBytes {
		return nil, fmt.Errorf("baseline file is too large: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return &Baseline{Version: baselineVersion}, nil
	}
	var baseline Baseline
	if err := json.Unmarshal(data, &baseline); err != nil {
		return nil, fmt.Errorf("parse baseline: %w", err)
	}
	if baseline.Version == 0 {
		baseline.Version = baselineVersion
	}
	if baseline.Version != baselineVersion {
		return nil, fmt.Errorf("unsupported baseline version %d", baseline.Version)
	}
	return &baseline, nil
}

// WriteBaseline writes accepted findings to a baseline JSON file.
func WriteBaseline(path string, findings []llm.Finding) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("baseline path is empty")
	}
	parent := filepath.Dir(path)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if err := os.MkdirAll(parent, 0o700); err != nil {
				return fmt.Errorf("create baseline directory: %w", err)
			}
		} else {
			return fmt.Errorf("inspect baseline directory: %w", err)
		}
	} else if parentInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("baseline directory is a symlink: %s", parent)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("baseline path is a symlink: %s", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("baseline path is not a regular file: %s", path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect baseline: %w", err)
	}

	entries := make([]BaselineFinding, 0, len(findings))
	seen := make(map[string]struct{}, len(findings))
	for _, finding := range findings {
		entry := BaselineFinding{
			File:        filepath.ToSlash(finding.File),
			Line:        finding.Line,
			Severity:    strings.ToUpper(finding.Severity),
			Type:        finding.Type,
			Description: finding.Description,
		}
		key := strings.Join([]string{entry.File, strings.ToLower(entry.Type), normalizeBaselineText(entry.Description)}, "\x00")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		entries = append(entries, entry)
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].File != entries[j].File {
			return entries[i].File < entries[j].File
		}
		if entries[i].Line != entries[j].Line {
			return entries[i].Line < entries[j].Line
		}
		if entries[i].Type != entries[j].Type {
			return entries[i].Type < entries[j].Type
		}
		return entries[i].Description < entries[j].Description
	})
	baseline := Baseline{
		Version:   baselineVersion,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Findings:  entries,
	}
	data, err := json.MarshalIndent(baseline, "", "  ")
	if err != nil {
		return fmt.Errorf("encode baseline: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(parent, ".phantm-baseline-*")
	if err != nil {
		return fmt.Errorf("create baseline temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("write baseline: %w", err)
	}
	return nil
}

// Match reports whether a finding is covered by the baseline.
func (b *Baseline) Match(finding llm.Finding) bool {
	if b == nil {
		return false
	}
	file := filepath.ToSlash(filepath.Clean(finding.File))
	for _, entry := range b.Findings {
		entryFile := filepath.ToSlash(filepath.Clean(entry.File))
		if entryFile != file {
			continue
		}
		if strings.TrimSpace(entry.Type) != "" && !strings.EqualFold(strings.TrimSpace(entry.Type), strings.TrimSpace(finding.Type)) {
			continue
		}
		if strings.TrimSpace(entry.Description) != "" && !strings.EqualFold(normalizeBaselineText(entry.Description), normalizeBaselineText(finding.Description)) {
			continue
		}
		return true
	}
	return false
}

func normalizeBaselineText(value string) string {
	return strings.Join(strings.Fields(value), " ")
}
