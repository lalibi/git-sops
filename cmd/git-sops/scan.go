package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/lalibi/git-sops/internal/gitx"
	"github.com/lalibi/git-sops/internal/scan"
	"github.com/lalibi/git-sops/internal/setup"
	"github.com/lalibi/git-sops/internal/ui"
	"github.com/spf13/cobra"
)

func newScanCommand(o *setup.Options) *cobra.Command {
	var asJSON, noCache bool
	var minConfidence string
	cmd := &cobra.Command{
		Use:   "scan [files or directories]...",
		Short: "Look for likely secrets in files git-sops does not protect",
		Long: `Reads the tracked files and the untracked files Git does not ignore, skipping the ones
git-sops protects, and reports values that look like secrets:

  high    credentials in a known format: age, GitHub, GitLab, AWS, Slack, Stripe, Google,
          Anthropic, OpenAI and npm keys and tokens, and private keys
  medium  values assigned to names such as password, secret, token or api_key, JSON Web
          Tokens, and passwords in URLs
  low     long strings that look randomly generated

Values are never printed in full. To skip a line, put git-sops:allow on it, or
git-sops:allow-next-line on the line above. To skip a file, add "<path> -git-sops-scan" to
.gitattributes. Binary files, files over 1 MiB, lockfiles and minified files are skipped.

Results are cached per file in the Git directory, so later scans read only changed files.
Exits with 1 when it finds something at or above --min-confidence.`,
		Example: `  git-sops scan
  git-sops scan config/ appsettings.Development.json
  git-sops scan --min-confidence low --json`,
		RunE: func(_ *cobra.Command, paths []string) error {
			startJSON(asJSON)
			minimum, err := scan.ParseConfidence(minConfidence)
			if err != nil {
				return err
			}
			g, err := gitx.Open(o.RepoPath)
			if err != nil {
				return err
			}
			report, err := scan.Run(g, scan.Options{Paths: paths, MinConfidence: minimum, NoCache: noCache})
			if err != nil {
				return err
			}
			renderScan(report)
			if asJSON {
				if err := printJSON(report); err != nil {
					return err
				}
			}
			if n := len(report.Findings); n > 0 {
				return &setup.ExitCodeError{Code: 1, Message: fmt.Sprintf("Found %d likely secret(s) in files git-sops does not protect. Protect the file (git-sops protect <path>), move the value out of the repository, or mark the line with git-sops:allow.", n)}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&minConfidence, "min-confidence", "medium", "report findings at or above this confidence: low, medium or high")
	cmd.RegisterFlagCompletionFunc("min-confidence", cobra.FixedCompletions([]string{"low", "medium", "high"}, cobra.ShellCompDirectiveNoFileComp))
	cmd.Flags().BoolVar(&noCache, "no-cache", false, "read every file again and leave the cache alone")
	addJSONFlag(cmd, &asJSON)
	return cmd
}

func renderScan(r *scan.Report) {
	ui.Header("scan", r.Root)
	for _, f := range r.Findings {
		path := f.Path
		if strings.ContainsAny(path, "\t\r\n") {
			path = strconv.Quote(path)
		}
		ui.Printf("  %s:%d:%d  %s  %s  %s", path, f.Line, f.Column, f.Confidence, f.Description, ui.Dim(f.Redacted))
	}
	summary := fmt.Sprintf("%d file(s) scanned, %d protected by git-sops, %d skipped.", r.Scanned, r.Protected, r.Skipped)
	if len(r.Findings) == 0 {
		ui.Okf("No likely secrets. %s", summary)
		return
	}
	ui.Printf("")
	ui.Infof("%s", summary)
}
