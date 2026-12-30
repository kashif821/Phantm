package scan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/kashif821/phantm/internal/policy"
)

type TargetInfo struct {
	Path  string
	IsDir bool
	Size  int64
}

// ResolveTarget validates a scan target against the current workspace.
func ResolveTarget(raw, workDir string) (TargetInfo, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') {
		return TargetInfo{}, fmt.Errorf("%w: path is empty or contains a null byte", ErrInvalidTarget)
	}
	if workDir == "" {
		var err error
		workDir, err = os.Getwd()
		if err != nil {
			return TargetInfo{}, fmt.Errorf("resolve workspace: %w", err)
		}
	}
	workspaceAbs, err := filepath.Abs(workDir)
	if err != nil {
		return TargetInfo{}, fmt.Errorf("resolve workspace: %w", err)
	}
	workspaceReal, err := filepath.EvalSymlinks(workspaceAbs)
	if err != nil {
		return TargetInfo{}, fmt.Errorf("resolve workspace: %w", err)
	}

	candidate := raw
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(workspaceReal, candidate)
	}
	info, err := os.Lstat(candidate)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return TargetInfo{}, fmt.Errorf("%w: %s does not exist", ErrInvalidTarget, raw)
		}
		return TargetInfo{}, fmt.Errorf("inspect target: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return TargetInfo{}, fmt.Errorf("%w: %s", ErrSymlinkTarget, raw)
	}

	realPath, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return TargetInfo{}, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	rel, err := filepath.Rel(workspaceReal, realPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return TargetInfo{}, fmt.Errorf("%w: %s", ErrPathEscape, raw)
	}

	realInfo, err := os.Lstat(realPath)
	if err != nil {
		return TargetInfo{}, fmt.Errorf("inspect target: %w", err)
	}
	if realInfo.IsDir() {
		return TargetInfo{Path: realPath, IsDir: true}, nil
	}
	if realInfo.Mode().IsRegular() {
		return TargetInfo{Path: realPath, Size: realInfo.Size()}, nil
	}
	return TargetInfo{}, fmt.Errorf("%w: target is not a regular file or directory", ErrInvalidTarget)
}

// FilesForTarget returns eligible source files for a validated target.
func FilesForTarget(target TargetInfo) ([]string, error) {
	return FilesForTargetWithFilter(target, FileFilter{})
}

// FilesForTargetWithFilter returns eligible source files matching filter.
func FilesForTargetWithFilter(target TargetInfo, filter FileFilter) ([]string, error) {
	if err := filter.Validate(); err != nil {
		return nil, err
	}
	if target.IsDir {
		return CollectSourceFilesFiltered(target.Path, filter)
	}
	language, ok := policy.LanguageForPath(target.Path)
	if !ok || !filter.AllowsLanguage(language.ID) {
		return nil, nil
	}
	if !filter.AllowsPath(filepath.Base(target.Path)) {
		return nil, nil
	}
	if target.Size < policy.MinFileSize || target.Size > policy.MaxFileSize {
		return nil, nil
	}
	return []string{target.Path}, nil
}
