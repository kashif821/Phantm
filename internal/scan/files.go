package scan

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/kashif821/phantm/internal/policy"
)

var skippedDirs = map[string]struct{}{
	"venv":         {},
	"env":          {},
	"__pycache__":  {},
	"node_modules": {},
	"vendor":       {},
}

// CollectGoFiles walks a directory and returns eligible Go source files.
func CollectGoFiles(target string) ([]string, error) {
	return collectFiles(target, func(path string) bool {
		language, ok := policy.LanguageForPath(path)
		return ok && language.ID == "go"
	})
}

// CollectSourceFiles walks a directory and returns eligible source files for
// every supported language.
func CollectSourceFiles(target string) ([]string, error) {
	return CollectSourceFilesFiltered(target, FileFilter{})
}

// FileFilter controls language selection and include/exclude glob matching.
// Globs are matched against slash-separated paths relative to the scan root.
type FileFilter struct {
	Include           []string
	Exclude           []string
	Languages         []string
	DisabledLanguages []string
}

// Validate reports malformed glob patterns.
func (f FileFilter) Validate() error {
	for _, pattern := range append(append([]string(nil), f.Include...), f.Exclude...) {
		if strings.TrimSpace(pattern) == "" {
			continue
		}
		if _, err := doublestar.Match(filepath.ToSlash(pattern), "probe"); err != nil {
			return fmt.Errorf("invalid glob pattern %q: %w", pattern, err)
		}
	}
	return nil
}

// AllowsLanguage reports whether a language is enabled by the filter.
func (f FileFilter) AllowsLanguage(id string) bool {
	if len(f.Languages) > 0 {
		found := false
		for _, lang := range f.Languages {
			if strings.EqualFold(strings.TrimSpace(lang), id) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	for _, lang := range f.DisabledLanguages {
		if strings.EqualFold(strings.TrimSpace(lang), id) {
			return false
		}
	}
	return true
}

// AllowsPath reports whether rel (slash-separated, relative to the scan root)
// passes the include/exclude globs.
func (f FileFilter) AllowsPath(rel string) bool {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	if len(f.Include) > 0 {
		matched := false
		for _, pattern := range f.Include {
			if matchPathPattern(pattern, rel) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for _, pattern := range f.Exclude {
		if matchPathPattern(pattern, rel) {
			return false
		}
	}
	return true
}

func matchPathPattern(pattern, rel string) bool {
	pattern = strings.TrimSpace(filepath.ToSlash(pattern))
	pattern = strings.TrimPrefix(pattern, "./")
	if pattern == "" {
		return false
	}
	if matched, err := doublestar.Match(pattern, rel); err == nil && matched {
		return true
	}
	if !strings.Contains(pattern, "/") {
		if matched, err := doublestar.Match(pattern, filepath.Base(rel)); err == nil && matched {
			return true
		}
	}
	return false
}

// CollectSourceFilesFiltered walks a directory and returns eligible source
// files matching the configured languages and globs.
func CollectSourceFilesFiltered(target string, filter FileFilter) ([]string, error) {
	if err := filter.Validate(); err != nil {
		return nil, err
	}
	return collectFiles(target, func(path string) bool {
		language, ok := policy.LanguageForPath(path)
		if !ok || !filter.AllowsLanguage(language.ID) {
			return false
		}
		rel, err := filepath.Rel(target, path)
		if err != nil {
			return false
		}
		return filter.AllowsPath(filepath.ToSlash(rel))
	})
}

func collectFiles(target string, accept func(path string) bool) ([]string, error) {
	var files []string
	err := filepath.WalkDir(target, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path != target && entry.IsDir() {
			if shouldSkipDir(entry.Name()) {
				return filepath.SkipDir
			}
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		if !accept(path) {
			return nil
		}
		rel, err := filepath.Rel(target, path)
		if err != nil {
			return err
		}
		if hasHiddenSegment(rel) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return nil
		}
		if info.Size() < policy.MinFileSize || info.Size() > policy.MaxFileSize {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

func shouldSkipDir(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	_, skip := skippedDirs[name]
	return skip
}

func hasHiddenSegment(rel string) bool {
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if strings.HasPrefix(part, ".") {
			return true
		}
	}
	return false
}
