package cli

import (
	"bytes"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"
)

func newDiffCommand(out, errOut io.Writer) *cobra.Command {
	flags := &scanFlags{}
	cmd := &cobra.Command{
		Use:   "diff [base]",
		Short: "Scan only source files changed since a git revision",
		Long:  "Scan source files that differ from base (default HEAD, including staged, unstaged, and untracked files). Uses the same flags, policy config, rules, baseline, thresholds, and output formats as scan.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base := "HEAD"
			if len(args) == 1 {
				base = args[0]
			}
			if base == "" || strings.HasPrefix(base, "-") {
				return configError(fmt.Errorf("invalid git base revision %q", base))
			}
			workDir, err := workDirFromGetwd()
			if err != nil {
				return configError(err)
			}
			files, err := changedFiles(workDir, base)
			if err != nil {
				return configError(err)
			}
			if len(files) == 0 {
				return nil
			}
			return executeScan(cmd, out, errOut, ".", flags, files)
		},
	}
	flags.register(cmd)
	return cmd
}

func workDirFromGetwd() (string, error) {
	return filepath.Abs(".")
}

func changedFiles(workDir, base string) ([]string, error) {
	workDir, err := filepath.Abs(workDir)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace: %w", err)
	}
	rootOut, err := gitOutput(workDir, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("diff requires a git repository: %w", err)
	}
	repoRoot := strings.TrimSpace(rootOut)
	if repoRoot == "" {
		return nil, fmt.Errorf("diff requires a git repository")
	}
	diffOut, err := gitOutput(workDir, "diff", "--name-only", "--diff-filter=ACMR", base, "--")
	if err != nil {
		return nil, fmt.Errorf("git diff against %s: %w", base, err)
	}
	untrackedOut, err := gitOutput(workDir, "ls-files", "--others", "--exclude-standard")
	if err != nil {
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	names := append(splitLines(diffOut), splitLines(untrackedOut)...)
	seen := make(map[string]struct{}, len(names))
	relFiles := make([]string, 0, len(names))
	for _, name := range names {
		if name == "" {
			continue
		}
		abs := name
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(repoRoot, filepath.FromSlash(name))
		}
		rel, err := filepath.Rel(workDir, abs)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		rel = filepath.ToSlash(rel)
		if _, ok := seen[rel]; ok {
			continue
		}
		seen[rel] = struct{}{}
		relFiles = append(relFiles, rel)
	}
	sort.Strings(relFiles)
	return relFiles, nil
}

func gitOutput(workDir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", workDir}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		message := strings.TrimSpace(stderr.String())
		if message != "" {
			return "", fmt.Errorf("%v: %s", err, message)
		}
		return "", err
	}
	return stdout.String(), nil
}

func splitLines(value string) []string {
	raw := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
