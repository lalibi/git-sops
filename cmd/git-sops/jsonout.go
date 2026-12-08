package main

import (
	"encoding/json"
	"os"

	"github.com/lalibi/git-sops/internal/ui"
	"github.com/spf13/cobra"
)

// addJSONFlag adds --json. A command that sees it set calls startJSON before printing anything.
func addJSONFlag(cmd *cobra.Command, on *bool) {
	cmd.Flags().BoolVar(on, "json", false, "print one JSON document on standard output; the usual report goes to standard error")
}

// startJSON moves the human-readable report to standard error, so standard output carries only
// the JSON document.
func startJSON(on bool) {
	if on {
		ui.ReportToStderr()
	}
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
