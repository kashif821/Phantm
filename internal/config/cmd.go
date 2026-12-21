package config

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

var secretKeys = map[string]struct{}{
	"github_token":       {},
	"virustotal_api_key": {},
	"abuseipdb_api_key":  {},
	"nvd_api_key":        {},
}

func NewCommand(out io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect and update local configuration",
	}

	cmd.AddCommand(newShowCommand(out), newSetCommand(out))
	return cmd
}

func newShowCommand(out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show current configuration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			settings, err := Load()
			if err != nil {
				return err
			}
			return writeSettings(out, settings)
		},
	}
}

func newSetCommand(out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Set an allowlisted configuration value",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			key, value := args[0], args[1]
			if err := SetConfigValue(key, value); err != nil {
				return err
			}
			display := value
			if _, secret := secretKeys[key]; secret {
				display = "********"
			}
			_, err := fmt.Fprintf(out, "Set %s = %s\n", key, display)
			return err
		},
	}
}

func writeSettings(out io.Writer, settings Settings) error {
	if _, err := fmt.Fprintln(out, "Phantm Configuration"); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	rows := [][2]string{
		{"Key", "Value"},
		{"github_token", settings.GithubToken.String()},
		{"virustotal_api_key", settings.VirusTotalAPIKey.String()},
		{"abuseipdb_api_key", settings.AbuseIPDBAPIKey.String()},
		{"nvd_api_key", settings.NVDAPIKey.String()},
		{"default_model", settings.DefaultModel},
		{"cache_virustotal_ttl_hours", fmt.Sprint(settings.CacheVirusTotalTTLHours)},
		{"cache_abuseipdb_ttl_hours", fmt.Sprint(settings.CacheAbuseIPDBTTLHours)},
		{"cache_nvd_ttl_days", fmt.Sprint(settings.CacheNVDTTLDays)},
	}
	for _, row := range rows {
		if _, err := fmt.Fprintf(tw, "%s\t%s\n", row[0], row[1]); err != nil {
			return err
		}
	}
	return tw.Flush()
}
