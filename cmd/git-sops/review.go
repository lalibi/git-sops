package main

import (
	"github.com/lalibi/git-sops/internal/setup"
	"github.com/spf13/cobra"
)

func newReviewCommand(o *setup.Options) *cobra.Command {
	var ro setup.ReviewOptions
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "review <base> [<head>]",
		Short: "Summarize what a range of commits changes about access and protection (for pull requests and CI)",
		Long: `Compares <base> with <head> (default HEAD) without a private key:

  - recipients and groups added to or removed from the managed .sops.yaml
  - protection rules added, removed or assigned to another group
  - tracked files that lost or gained filter=sops
  - every version written to a protected path in base..head, which must be SOPS ciphertext

Exits with 1 when plaintext reached a protected path, also when a later commit encrypted it
again: it stays readable in history. With --strict it also fails on any access change, so a
required check makes those changes visible to reviewers.`,
		Example: `  git-sops review origin/main
  git-sops review --strict "$BASE_SHA" "$HEAD_SHA"`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(_ *cobra.Command, args []string) error {
			ro.Base, ro.Head = args[0], "HEAD"
			if len(args) == 2 {
				ro.Head = args[1]
			}
			startJSON(asJSON)
			report, err := setup.Review(*o, ro)
			if asJSON && report != nil {
				if jsonErr := printJSON(report); jsonErr != nil {
					return jsonErr
				}
			}
			return err
		},
	}
	cmd.Flags().BoolVar(&ro.Strict, "strict", false, "also fail when recipients, groups or protection change")
	addJSONFlag(cmd, &asJSON)
	return cmd
}
