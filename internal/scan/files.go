package scan

import (
	"io/fs"
	"path/filepath"
	"strings"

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
	return collectFiles(target, func(path string) bool {
		_, ok := policy.LanguageForPath(path)
		return ok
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
