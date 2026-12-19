package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/lalibi/git-sops/internal/agekey"
	"github.com/lalibi/git-sops/internal/filter"
	"github.com/lalibi/git-sops/internal/gitx"
	"github.com/lalibi/git-sops/internal/sealstate"
	"github.com/lalibi/git-sops/internal/setup"
	"github.com/lalibi/git-sops/internal/sopsx"
	"github.com/spf13/cobra"
)

func newFilterCommand(mode string) *cobra.Command {
	return &cobra.Command{
		DisableFlagParsing: true, // Git supplies a literal filename, including leading dashes.
		Use:                mode + " <path>",
		Short:              "Git " + mode + " filter (invoked by Git)",
		Args:               cobra.ExactArgs(1),
		Hidden:             true,
		RunE: func(_ *cobra.Command, args []string) error {
			return runFilter(mode, args[0])
		},
	}
}

func runFilter(mode, path string) error {
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	s := new(filterSession)
	defer s.close()
	out, err := s.filter(mode, path, input)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(out)
	return err
}

// newFilterProcessCommand serves Git's long-running filter protocol: one process per Git
// command filters every file, so SOPS, Git and the age identity are located only once.
func newFilterProcessCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "filter-process",
		Short:  "Git long-running clean/smudge filter (invoked by Git)",
		Args:   cobra.NoArgs,
		Hidden: true,
		RunE: func(*cobra.Command, []string) error {
			s := new(filterSession)
			defer s.close()
			return filter.Serve(os.Stdin, os.Stdout, s.filter, func(path string, err error) {
				fmt.Fprintf(os.Stderr, "git-sops: %s: %v\n", path, err)
			})
		},
	}
}

// filterSession resolves what the filters need on first use and keeps it for later files.
// Git runs filters in the worktree's top level.
type filterSession struct {
	client *sopsx.Client
	staged *gitx.IndexBlobs
	sealed *bool
	known  *filter.Known
}

func (s *filterSession) close() {
	if s.staged != nil {
		s.staged.Close()
	}
}

func (s *filterSession) filter(mode, path string, input []byte) ([]byte, error) {
	if mode == "smudge" {
		if s.sealed == nil {
			state, err := sealstate.Load(".")
			if err != nil {
				return nil, err
			}
			sealed := state.Sealed()
			s.sealed = &sealed
		}
		if *s.sealed {
			return input, nil // a sealed worktree keeps ciphertext on disk
		}
	}
	if mode == "clean" {
		if s.known == nil {
			s.known = filter.LoadKnown()
		}
		// The git-sops command that runs this Git command has just decrypted input from this blob.
		if blob, ok := s.known.Lookup(path, input); ok {
			return blob, nil
		}
	}
	if s.client == nil {
		client, err := sopsClient()
		if err != nil {
			return nil, err
		}
		s.client = client
	}
	if mode == "smudge" {
		return filter.Smudge(s.client, path, input)
	}
	if s.staged == nil {
		g, err := gitx.New("")
		if err != nil {
			return nil, err
		}
		// One git cat-file serves every file of the session, instead of one per file.
		s.staged = g.IndexBlobs()
	}
	return filter.Clean(s.staged.Read, s.client, path, input)
}

func sopsClient() (*sopsx.Client, error) {
	sopsExe, err := sopsx.Find()
	if err != nil {
		return nil, err
	}
	return &sopsx.Client{Exe: sopsExe, Keys: agekey.NewSource()}, nil
}

func newTextconvCommand() *cobra.Command {
	return &cobra.Command{
		DisableFlagParsing: true,
		Use:                "textconv <file>",
		Short:              "Git diff textconv driver: print the decrypted content of a blob (invoked by Git)",
		Args:               cobra.ExactArgs(1),
		Hidden:             true,
		RunE: func(_ *cobra.Command, args []string) error {
			client, err := sopsClient()
			if err != nil {
				return err
			}

			// Git passes a temporary file named <random>_<original name>, so the extension is kept.
			// No sops-format attribute applies to that file outside the repository, so skip the lookup,
			// which would start Git only to learn that. A worktree file comes as a relative path.
			if filepath.IsAbs(args[0]) {
				sopsx.FormatOf = nil
			}
			input, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(filter.TextConv(client, args[0], input))
			return err
		},
	}
}

func newMergeCommand() *cobra.Command {
	return &cobra.Command{
		DisableFlagParsing: true,
		Use:                "merge <base> <ours> <theirs> <path> [marker-size]",
		Short:              "Git merge driver: three-way merge of encrypted files (invoked by Git)",
		Args:               cobra.RangeArgs(4, 5),
		Hidden:             true,
		RunE: func(_ *cobra.Command, args []string) error {
			client, err := sopsClient()
			if err != nil {
				return err
			}
			g, err := gitx.New("")
			if err != nil {
				return err
			}

			basePath, oursPath, theirsPath, path := args[0], args[1], args[2], args[3]
			markerSize := ""
			if len(args) == 5 {
				markerSize = args[4]
			}

			var blobs [3][]byte
			for i, p := range []string{basePath, oursPath, theirsPath} {
				if blobs[i], err = os.ReadFile(p); err != nil {
					return err
				}
			}

			out, conflicted, err := filter.Merge(g, client, path, blobs[0], blobs[1], blobs[2], markerSize)
			if err != nil {
				return err
			}

			// Git takes the result from the 'ours' file; a non-zero exit marks it as conflicted.
			if err := os.WriteFile(oursPath, out, 0o600); err != nil {
				return err
			}
			if conflicted {
				return &setup.ExitCodeError{Code: 1, Message: "git-sops: merge conflict in " + path + "; resolve the markers in the working tree, then git add it"}
			}
			return nil
		},
	}
}

func newVerifyCommand(o *setup.Options) *cobra.Command {
	return &cobra.Command{
		Use:   "verify",
		Short: "Check staged filter coverage and SOPS metadata for protected files (pre-commit)",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			sopsExe, err := sopsx.Find()
			if err != nil {
				return err
			}
			g, err := gitx.Open(o.RepoPath)
			if err != nil {
				return err
			}
			_, failures, err := filter.VerifyIndex(g, &sopsx.Client{Exe: sopsExe})
			if err != nil {
				return err
			}

			if len(failures) > 0 {
				var msg strings.Builder
				msg.WriteString("\nERROR: plaintext or invalid SOPS data found in the Git index:\n")
				for _, f := range failures {
					fmt.Fprintf(&msg, "  - %s\n", f)
				}
				msg.WriteString("\nCommit aborted to prevent plaintext secrets from being committed.")
				return &setup.ExitCodeError{Code: 1, Message: msg.String()}
			}

			fmt.Println("SOPS index validation passed.")
			if reminder := setup.UnsealReminder(g.Dir); reminder != "" {
				fmt.Fprintln(os.Stderr, "git-sops: "+reminder)
			}
			return nil
		},
	}
}
