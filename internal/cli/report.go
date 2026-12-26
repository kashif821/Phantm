package cli

import (
	"errors"
	"io"
	"os"

	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/report"
	"github.com/kashif821/phantm/internal/scan"
	"github.com/kashif821/phantm/internal/storage"
)

func newReportCommand(out io.Writer) *cobra.Command {
	var plain bool
	cmd := &cobra.Command{
		Use:   "report [scan-id]",
		Short: "Show the latest or a specific scan report",
		Long:  "Show a stored scan report. When stdout is a terminal and --plain is not set, an interactive viewer opens; otherwise plain text is printed.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var (
				data *report.Data
				err  error
			)
			if len(args) == 1 {
				data, err = report.Load(args[0])
			} else {
				data, err = report.LoadLatest()
			}
			if err != nil {
				code := scan.ExitSecurity
				if errors.Is(err, storage.ErrScanNotFound) {
					code = scan.ExitInvalid
				}
				if errors.Is(err, config.ErrSymlink) ||
					errors.Is(err, storage.ErrInsecurePermissions) ||
					errors.Is(err, storage.ErrUnauthorizedOwner) {
					code = scan.ExitSecurity
				}
				return &ExitError{Code: code, Err: err}
			}

			interactive := !plain && isTerminal(out)
			if err := report.Render(out, data, interactive); err != nil {
				return &ExitError{Code: scan.ExitSecurity, Err: err}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&plain, "plain", false, "Print plain text even when stdout is a terminal")
	return cmd
}

func isTerminal(w io.Writer) bool {
	file, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(file.Fd())
}
