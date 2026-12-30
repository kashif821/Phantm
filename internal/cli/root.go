package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/scan"
)

var Version = "2.0.1"

func NewRootCommand(out, errOut io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:           "phantm",
		Short:         "Security scanner for Go and polyglot codebases",
		Long:          "Phantm runs a three-tier audit: language-aware risky-call extraction for Go, JavaScript/TypeScript, Python, Java, Ruby, PHP, and C#, cached threat intelligence, and an OpenAI-compatible LLM review.",
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if err := config.EnsureHome(); err != nil {
				return &ExitError{Code: scan.ExitSecurity, Err: err}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}
	cmd.SetOut(out)
	cmd.SetErr(errOut)

	cmd.AddCommand(config.NewCommand(out))
	cmd.AddCommand(newScanCommand(out, errOut))
	cmd.AddCommand(newDiffCommand(out, errOut))
	cmd.AddCommand(newReportCommand(out))
	setOutputs(cmd, out, errOut)
	return cmd
}

func Run(ctx context.Context, args []string, out, errOut io.Writer) int {
	cmd := NewRootCommand(out, errOut)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(ctx)
	if err == nil {
		return scan.ExitClean
	}

	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		if exitErr.Err != nil {
			fmt.Fprintf(errOut, "Error: %s\n", exitErr.Err)
		}
		return exitErr.Code
	}
	fmt.Fprintf(errOut, "Error: %s\n", err)
	return classifyError(err)
}

func setOutputs(cmd *cobra.Command, out, errOut io.Writer) {
	cmd.SetOut(out)
	cmd.SetErr(errOut)
	for _, child := range cmd.Commands() {
		setOutputs(child, out, errOut)
	}
}
