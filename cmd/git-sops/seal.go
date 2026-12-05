package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/lalibi/git-sops/internal/gitx"
	"github.com/lalibi/git-sops/internal/setup"
	"github.com/lalibi/git-sops/internal/ui"
	"github.com/spf13/cobra"
)

const sealHelp = `A sealed worktree keeps protected files as SOPS ciphertext on disk: programs, indexers and
agents that read the files see only encrypted values. An unsealed worktree holds plaintext,
like the classic transparent mode. Git works the same in both states: diffs show plaintext,
commits store ciphertext, and git status stays clean.

The state belongs to this worktree; linked worktrees choose independently. Fresh clones and new
worktrees start sealed (git config git-sops.worktreeDefault).`

func newSealCommand(o *setup.Options) *cobra.Command {
	var so setup.SealOptions
	var autoAt string
	cmd := &cobra.Command{
		Use:   "seal [paths...]",
		Short: "Replace plaintext protected files with ciphertext in this worktree",
		Long: sealHelp + `

Unchanged files get back their committed ciphertext. Files with uncommitted changes are
encrypted with those changes, which stay visible in git diff and are staged as usual.
Without paths, later checkouts and pulls keep this worktree sealed too.`,
		Example: "  git-sops seal\n  git-sops seal secrets/certs/",
		RunE: func(_ *cobra.Command, args []string) error {
			so.Paths = args
			if autoAt != "" {
				at, err := time.Parse(time.RFC3339, autoAt)
				if err != nil {
					return err
				}
				// The timer process: wait for the deadline, then seal unchanged files only.
				for remaining := time.Until(at); remaining > 0; remaining = time.Until(at) {
					time.Sleep(min(remaining, time.Minute)) // wall clock, so sleep or hibernation does not delay it
				}
				so.Auto, so.AutoAt, so.Quiet = true, at, true
				// Nobody sees a detached timer's output: keep failures where status and check can point to them.
				if err := setup.Seal(*o, so); err != nil {
					setup.LogTimerFailure(*o, err)
					return err
				}
				return nil
			}
			return setup.Seal(*o, so)
		},
	}
	cmd.Flags().BoolVarP(&so.Quiet, "quiet", "q", false, "print only warnings")
	cmd.Flags().StringVar(&autoAt, "auto-at", "", "seal at this RFC 3339 time if the timed unseal is still active (used by unseal --for)")
	cmd.Flags().MarkHidden("auto-at")
	return cmd
}

func newUnsealCommand(o *setup.Options) *cobra.Command {
	var so setup.SealOptions
	cmd := &cobra.Command{
		Use:   "unseal [paths...]",
		Short: "Decrypt protected files in this worktree to plaintext",
		Long: sealHelp + `

Edits made to sealed files are kept. With --for, the worktree seals itself again when the time
is up; files with uncommitted changes then stay unsealed and git-sops reminds you about them.`,
		Example: "  git-sops unseal\n  git-sops unseal --for 4h\n  git-sops unseal appsettings.Development.json",
		RunE: func(_ *cobra.Command, args []string) error {
			if so.For < 0 {
				return errors.New("--for must be positive")
			}
			if so.For > 0 && len(args) > 0 {
				return errors.New("--for applies to the whole worktree; omit the paths")
			}
			so.Paths = args
			return setup.Unseal(*o, so)
		},
	}
	cmd.Flags().DurationVar(&so.For, "for", 0, "seal the worktree again after this long (for example 4h)")
	cmd.Flags().BoolVar(&so.IfSealed, "if-sealed", false, "do nothing when the worktree is already unsealed (used by the build hook)")
	cmd.Flags().BoolVarP(&so.Quiet, "quiet", "q", false, "print only warnings")
	return cmd
}

func newShowCommand(o *setup.Options) *cobra.Command {
	return &cobra.Command{
		Use:   "show <file>",
		Short: "Print the plaintext of a protected file without unsealing it",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			plain, err := setup.Show(*o, args[0])
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(plain)
			return err
		},
	}
}

func newEditCommand(o *setup.Options) *cobra.Command {
	return &cobra.Command{
		Use:   "edit <file>",
		Short: "Unseal one file, open it in your editor and seal it again when the editor closes",
		Long: `Opens the file in GIT_SOPS_EDITOR, else Git's editor (core.editor, GIT_EDITOR, VISUAL, EDITOR).
The editor must wait until the file is closed, for example "code --wait". Editors that return
at once, such as Visual Studio, leave the file unsealed: run git-sops seal <file> afterwards.`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			editor, err := editorCommand()
			if err != nil {
				return err
			}
			return setup.Edit(*o, args[0], editor)
		},
	}
}

func editorCommand() ([]string, error) {
	value := os.Getenv("GIT_SOPS_EDITOR")
	if value == "" {
		g, err := gitx.New("")
		if err != nil {
			return nil, err
		}
		if value, err = g.Output("var", "GIT_EDITOR"); err != nil {
			return nil, fmt.Errorf("no editor is configured; set GIT_SOPS_EDITOR (for example \"code --wait\")")
		}
	}
	args, err := splitCommand(value)
	if err != nil || len(args) == 0 {
		return nil, fmt.Errorf("cannot parse the editor command %q", value)
	}
	return args, nil
}

// splitCommand splits an editor command on spaces, honouring single and double quotes.
// Backslashes are kept, so a Windows path such as C:\Tools\ed.exe works unquoted.
func splitCommand(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inArg, quote := false, rune(0)
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inArg = r, true
		case r == ' ' || r == '\t':
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		default:
			cur.WriteRune(r)
			inArg = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote")
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args, nil
}

func newBuildHookCommand(o *setup.Options) *cobra.Command {
	return &cobra.Command{
		Use:   "build-hook",
		Short: "Write " + setup.BuildHookFile + " so .NET builds unseal protected files first (F5 without code changes)",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			g, err := gitx.New("")
			if err != nil {
				return err
			}
			root, err := gitx.ToplevelOf(g.Exe, o.RepoPath)
			if err != nil {
				return err
			}
			created, err := setup.InstallBuildHook(root)
			if err != nil {
				return err
			}
			if created {
				ui.Okf("Wrote %s; review and commit it.", setup.BuildHookFile)
				return nil
			}
			ui.Warnf("%s already exists and was left alone. Add this target to it:", setup.BuildHookFile)
			fmt.Print(setup.BuildHook)
			return nil
		},
	}
}
