package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/scan"
	"github.com/kashif821/phantm/internal/storage"
	"github.com/kashif821/phantm/internal/ui"
)

type scanFlags struct {
	configPath     string
	baseline       string
	updateBaseline bool
	failOn         string
	minConfidence  string
	format         string
}

func (f *scanFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.configPath, "config", "", "Path to a .phantm.toml project config")
	cmd.Flags().StringVar(&f.baseline, "baseline", "", "Suppress accepted findings recorded in this baseline JSON file")
	cmd.Flags().BoolVar(&f.updateBaseline, "update-baseline", false, "Write current findings to the baseline file and exit clean")
	cmd.Flags().StringVar(&f.failOn, "fail-on", "", "Minimum severity that fails CI: CRITICAL, HIGH, MEDIUM, LOW, or NONE")
	cmd.Flags().StringVar(&f.minConfidence, "min-confidence", "", "Minimum finding confidence for CI failure: HIGH, MEDIUM, or LOW")
	cmd.Flags().StringVar(&f.format, "format", "text", "Output format: text, json, or sarif")
}

func newScanCommand(out, errOut io.Writer) *cobra.Command {
	flags := &scanFlags{}
	cmd := &cobra.Command{
		Use:   "scan [path]",
		Short: "Scan a source file or directory",
		Long:  "Scan a file or directory inside the current workspace for Go, JavaScript/TypeScript, Python, Java, Ruby, PHP, or C# risks. Progress and findings are printed as plain text so the command is safe in CI.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "."
			if len(args) == 1 {
				target = args[0]
			}
			return executeScan(cmd, out, errOut, target, flags, nil)
		},
	}
	flags.register(cmd)
	return cmd
}

func executeScan(cmd *cobra.Command, out, errOut io.Writer, target string, flags *scanFlags, onlyFiles []string) error {
	format, err := scan.NormalizeFormat(flags.format)
	if err != nil {
		return configError(err)
	}
	workDir, err := os.Getwd()
	if err != nil {
		return configError(fmt.Errorf("resolve workspace: %w", err))
	}
	project, err := config.LoadProject(workDir, flags.configPath)
	if err != nil {
		return configError(err)
	}
	ruleBook, err := project.RuleBook()
	if err != nil {
		return configError(err)
	}

	failOn := project.FailOn
	if flags.failOn != "" {
		failOn = flags.failOn
	}
	minConfidence := project.MinConfidence
	if flags.minConfidence != "" {
		minConfidence = flags.minConfidence
	}
	if _, err := scan.NormalizeFailOn(failOn); err != nil {
		return configError(err)
	}
	if _, err := scan.NormalizeMinConfidence(minConfidence); err != nil {
		return configError(err)
	}

	baselinePath := project.BaselinePath
	if cmd.Flags().Changed("baseline") || flags.baseline != "" {
		baselinePath = flags.baseline
		if baselinePath != "" && !filepath.IsAbs(baselinePath) {
			baselinePath = filepath.Join(workDir, baselinePath)
		}
	}
	if flags.updateBaseline {
		if baselinePath == "" {
			baselinePath = filepath.Join(workDir, ".phantm-baseline.json")
		}
		failOn = "NONE"
	}

	settings, err := config.Load()
	if err != nil {
		return configError(err)
	}
	store, err := storage.OpenDefault()
	if err != nil {
		return &ExitError{Code: scan.ExitCodeForError(err), Err: err}
	}
	defer store.Close()

	filter := scan.FileFilter{
		Include:           project.Include,
		Exclude:           project.Exclude,
		Languages:         project.Languages,
		DisabledLanguages: project.DisabledLanguages,
	}
	progressOut := out
	if format != scan.FormatText {
		progressOut = errOut
	}
	opts := scan.Options{
		Target:         target,
		WorkDir:        workDir,
		Store:          store,
		Settings:       settings,
		Out:            ui.New(progressOut, errOut),
		FileFilter:     filter,
		Rules:          ruleBook,
		FailOn:         failOn,
		MinConfidence:  minConfidence,
		OnlyFiles:      onlyFiles,
		CacheResponses: project.LLMCache,
		CacheTTL:       project.LLMCacheTTL,
	}
	if !flags.updateBaseline {
		opts.BaselinePath = baselinePath
	}

	result, err := scan.Run(cmd.Context(), opts)
	if err != nil {
		return &ExitError{Code: scan.ExitCodeForError(err), Err: err}
	}
	if flags.updateBaseline {
		if err := scan.WriteBaseline(baselinePath, result.Findings); err != nil {
			return configError(err)
		}
		fmt.Fprintf(out, "Wrote baseline with %d finding(s) to %s\n", len(result.Findings), displayPath(workDir, baselinePath))
		return nil
	}
	switch format {
	case scan.FormatJSON:
		if err := scan.WriteJSON(out, result); err != nil {
			return &ExitError{Code: scan.ExitSecurity, Err: err}
		}
	case scan.FormatSARIF:
		if err := scan.WriteSARIF(out, result, Version); err != nil {
			return &ExitError{Code: scan.ExitSecurity, Err: err}
		}
	}
	if result.ExitCode != scan.ExitClean {
		return &ExitError{Code: result.ExitCode}
	}
	return nil
}

func displayPath(base, path string) string {
	rel, err := filepath.Rel(base, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return path
	}
	return filepath.ToSlash(rel)
}
