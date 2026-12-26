package cli

import (
	"io"

	"github.com/spf13/cobra"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/scan"
	"github.com/kashif821/phantm/internal/storage"
	"github.com/kashif821/phantm/internal/ui"
)

func newScanCommand(out, errOut io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "scan [path]",
		Short: "Scan a source file or directory",
		Long:  "Scan a file or directory inside the current workspace for Go, JavaScript/TypeScript, Python, Java, Ruby, PHP, or C# risks. Progress and findings are printed as plain text so the command is safe in CI.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "."
			if len(args) == 1 {
				target = args[0]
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

			result, err := scan.Run(cmd.Context(), scan.Options{
				Target:   target,
				Store:    store,
				Settings: settings,
				Out:      ui.New(out, errOut),
			})
			if err != nil {
				return &ExitError{Code: scan.ExitCodeForError(err), Err: err}
			}
			if result.ExitCode != scan.ExitClean {
				return &ExitError{Code: result.ExitCode}
			}
			return nil
		},
	}
}
