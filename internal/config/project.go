package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/pelletier/go-toml/v2"

	"github.com/kashif821/phantm/internal/policy"
)

// ProjectName is the default project configuration filename discovered in the
// current workspace root.
const ProjectName = ".phantm.toml"

const defaultLLMCacheTTLHours = 24

// Project is the resolved project-level scanning policy from .phantm.toml,
// custom rule packs, and CLI overrides.
type Project struct {
	ConfigPath        string
	Root              string
	Include           []string
	Exclude           []string
	Languages         []string
	DisabledLanguages []string
	BaselinePath      string
	FailOn            string
	MinConfidence     string
	LLMCache          bool
	LLMCacheTTL       time.Duration
	CustomRules       []policy.Rule
	DisabledRules     []string
}

type projectFile struct {
	Scan struct {
		Include           []string `toml:"include"`
		Exclude           []string `toml:"exclude"`
		Languages         []string `toml:"languages"`
		DisabledLanguages []string `toml:"disabled_languages"`
		Baseline          string   `toml:"baseline"`
	} `toml:"scan"`
	CI struct {
		FailOn        string `toml:"fail_on"`
		MinConfidence string `toml:"min_confidence"`
	} `toml:"ci"`
	LLM struct {
		Cache         bool `toml:"cache"`
		CacheTTLHours int  `toml:"cache_ttl_hours"`
	} `toml:"llm"`
	Rules struct {
		Disabled  []string `toml:"disabled"`
		RuleFiles []string `toml:"rule_files"`
	} `toml:"rules"`
	CustomRules []policy.Rule `toml:"custom_rules"`
}

type rulePack struct {
	Rules []policy.Rule `toml:"rules"`
}

// DefaultProject returns the zero-policy project config used when no
// .phantm.toml exists.
func DefaultProject() Project {
	return Project{
		Root:          ".",
		FailOn:        "LOW",
		MinConfidence: "LOW",
		LLMCacheTTL:   defaultLLMCacheTTLHours * time.Hour,
	}
}

// LoadProject loads .phantm.toml from workDir, or an explicit path if given.
// Missing automatic config is not an error. Relative paths in the config are
// resolved against the config file's directory.
func LoadProject(workDir, explicitPath string) (Project, error) {
	if workDir == "" {
		var err error
		workDir, err = os.Getwd()
		if err != nil {
			return Project{}, fmt.Errorf("resolve workspace: %w", err)
		}
	}
	absWork, err := filepath.Abs(workDir)
	if err != nil {
		return Project{}, fmt.Errorf("resolve workspace: %w", err)
	}
	project := DefaultProject()
	project.Root = absWork

	configPath := ""
	if explicitPath != "" {
		configPath = explicitPath
		if !filepath.IsAbs(configPath) {
			configPath = filepath.Join(absWork, configPath)
		}
	} else {
		candidate := filepath.Join(absWork, ProjectName)
		if _, statErr := os.Lstat(candidate); statErr == nil {
			configPath = candidate
		} else if !errors.Is(statErr, fs.ErrNotExist) {
			return Project{}, fmt.Errorf("inspect project config: %w", statErr)
		}
	}
	if configPath == "" {
		return project, nil
	}
	configPath = filepath.Clean(configPath)
	project.ConfigPath = configPath
	project.Root = filepath.Dir(configPath)

	data, err := readProjectFile(configPath)
	if err != nil {
		return Project{}, err
	}
	var raw projectFile
	if len(data) > 0 {
		if err := toml.Unmarshal(data, &raw); err != nil {
			return Project{}, fmt.Errorf("parse project config %s: %w", filepath.Base(configPath), err)
		}
	}

	project.Include = normalizePatterns(raw.Scan.Include)
	project.Exclude = normalizePatterns(raw.Scan.Exclude)
	for _, pattern := range append(append([]string(nil), project.Include...), project.Exclude...) {
		if _, err := doublestar.Match(pattern, "probe"); err != nil {
			return Project{}, fmt.Errorf("invalid glob pattern %q: %w", pattern, err)
		}
	}

	project.Languages, err = normalizeLanguageList(raw.Scan.Languages, "scan.languages")
	if err != nil {
		return Project{}, err
	}
	project.DisabledLanguages, err = normalizeLanguageList(raw.Scan.DisabledLanguages, "scan.disabled_languages")
	if err != nil {
		return Project{}, err
	}

	if strings.TrimSpace(raw.Scan.Baseline) != "" {
		baseline := strings.TrimSpace(raw.Scan.Baseline)
		if !filepath.IsAbs(baseline) {
			baseline = filepath.Join(project.Root, baseline)
		}
		project.BaselinePath = filepath.Clean(baseline)
	}

	project.FailOn, err = normalizeFailOn(raw.CI.FailOn)
	if err != nil {
		return Project{}, err
	}
	project.MinConfidence, err = normalizeConfidence(raw.CI.MinConfidence)
	if err != nil {
		return Project{}, err
	}

	project.LLMCache = raw.LLM.Cache
	ttlHours := raw.LLM.CacheTTLHours
	if ttlHours <= 0 {
		ttlHours = defaultLLMCacheTTLHours
	}
	if ttlHours > 24*365 {
		return Project{}, fmt.Errorf("invalid llm.cache_ttl_hours %d: must be between 1 and 8760", ttlHours)
	}
	project.LLMCacheTTL = time.Duration(ttlHours) * time.Hour

	project.DisabledRules = append(project.DisabledRules, raw.Rules.Disabled...)
	project.CustomRules = append(project.CustomRules, raw.CustomRules...)
	for _, ruleFile := range raw.Rules.RuleFiles {
		ruleFile = strings.TrimSpace(ruleFile)
		if ruleFile == "" {
			continue
		}
		path := ruleFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(project.Root, path)
		}
		rules, err := loadRulePack(filepath.Clean(path))
		if err != nil {
			return Project{}, err
		}
		project.CustomRules = append(project.CustomRules, rules...)
	}
	if _, err := project.RuleBook(); err != nil {
		return Project{}, fmt.Errorf("invalid project rules: %w", err)
	}
	return project, nil
}

func readProjectFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("project config does not exist: %s", path)
		}
		return nil, fmt.Errorf("inspect project config: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("project config path is a directory: %s", path)
	}
	if info.Size() > maxConfigFileSize {
		return nil, fmt.Errorf("project config file is too large: %s", path)
	}
	return os.ReadFile(path)
}

func loadRulePack(path string) ([]policy.Rule, error) {
	data, err := readProjectFile(path)
	if err != nil {
		return nil, fmt.Errorf("load rule pack %s: %w", filepath.Base(path), err)
	}
	var pack rulePack
	if len(data) > 0 {
		if err := toml.Unmarshal(data, &pack); err != nil {
			return nil, fmt.Errorf("parse rule pack %s: %w", filepath.Base(path), err)
		}
	}
	return pack.Rules, nil
}

func normalizePatterns(patterns []string) []string {
	out := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(filepath.ToSlash(pattern))
		pattern = strings.TrimPrefix(pattern, "./")
		if pattern == "" {
			continue
		}
		out = append(out, pattern)
	}
	return out
}

func normalizeLanguageList(values []string, field string) ([]string, error) {
	valid := make(map[string]struct{})
	for _, language := range policy.SupportedLanguages() {
		valid[language.ID] = struct{}{}
	}
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{})
	for _, value := range values {
		id := strings.ToLower(strings.TrimSpace(value))
		if id == "" {
			continue
		}
		if _, ok := valid[id]; !ok {
			return nil, fmt.Errorf("invalid %s entry %q: unknown language", field, value)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

func normalizeFailOn(value string) (string, error) {
	value = strings.ToUpper(strings.TrimSpace(value))
	if value == "" {
		return "LOW", nil
	}
	if value == "NONE" || policy.ValidSeverity(value) {
		return value, nil
	}
	return "", fmt.Errorf("invalid ci.fail_on %q: expected CRITICAL, HIGH, MEDIUM, LOW, or NONE", value)
}

func normalizeConfidence(value string) (string, error) {
	value = strings.ToUpper(strings.TrimSpace(value))
	if value == "" {
		return "LOW", nil
	}
	switch value {
	case "HIGH", "MEDIUM", "LOW":
		return value, nil
	default:
		return "", fmt.Errorf("invalid ci.min_confidence %q: expected HIGH, MEDIUM, or LOW", value)
	}
}

// RuleBook builds the configured rule book for this project.
func (p Project) RuleBook() (*policy.RuleBook, error) {
	return policy.NewRuleBook(p.CustomRules, p.DisabledRules)
}
