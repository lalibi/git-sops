package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/lalibi/git-sops/internal/agekey"
	"github.com/lalibi/git-sops/internal/config"
	"github.com/lalibi/git-sops/internal/gitx"
	"github.com/lalibi/git-sops/internal/setup"
	"github.com/lalibi/git-sops/internal/ui"
	"github.com/spf13/cobra"
)

func newKeyRotateCommand(o *setup.Options) *cobra.Command {
	var finish bool
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Replace your age identity with a new one, in the key file and in this repository",
		Long: `Rotates your age identity in three steps, so no repository is ever left unreadable:

  1. git-sops key rotate             The key file gets a new identity. The old one stays below
                                     it as retired, stored the same way (plaintext, DPAPI or the
                                     same passphrase), so every file still decrypts. In this
                                     repository the old recipient is replaced by the new one in
                                     every recipient list and the files are re-encrypted.
  2. git-sops key rotate             Run again in each other repository that lists the old key.
  3. git-sops key rotate --finish    Removes the retired identity from the key file.

Collaborators need to do nothing after they pull. Old commits stay encrypted for the old key:
if it may have been copied, change the values it could read at their source.`,
		Example: `  git-sops key rotate --commit
  git-sops -C ../other-repo key rotate --commit
  git-sops key rotate --finish`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if finish {
				return finishRotation(o)
			}
			ui.Header("key rotate", "")
			state, err := agekey.RotationState()
			if err != nil {
				return err
			}
			if len(state.Retired) == 0 {
				if state, err = agekey.Rotate(); err != nil {
					return err
				}
				ui.Okf("New identity %s", state.Current)
				ui.Okf("Kept the previous identity as retired, so files encrypted for it still decrypt")
			} else {
				ui.Infof("Continuing the rotation to %s", state.Current)
			}

			root, managed, err := rotationRepo(o)
			if err != nil {
				return err
			}
			switch {
			case managed == nil:
				ui.Infof("Not in a repository with a git-sops policy; only the key file was changed.")
			case !listsAny(managed, state.Retired):
				ui.Okf("%s does not list the retired key.", root)
			default:
				if err := setup.ReplaceRecipients(*o, state.Retired, state.Current); err != nil {
					return fmt.Errorf("the key file is rotated, but this repository was not updated: %w; fix the cause and run 'git-sops key rotate' again", err)
				}
			}
			ui.Box("Rotation in progress",
				"Back up the new identity offline: earlier backups do not decrypt new commits.",
				"Run "+ui.Code("git-sops key rotate")+" in every other repository that lists",
				"  "+state.Retired[0]+",",
				"and push. Collaborators need to do nothing after they pull.",
				"Then "+ui.Code("git-sops key rotate --finish")+" removes the retired identity.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&finish, "finish", false, "remove the retired identity from the key file")
	cmd.Flags().BoolVarP(&o.Yes, "yes", "y", false, "with --finish, do not ask for confirmation")
	addCommitFlags(cmd, o)
	return cmd
}

func finishRotation(o *setup.Options) error {
	ui.Header("key rotate --finish", "")
	state, err := agekey.RotationState()
	if err != nil {
		return err
	}
	if len(state.Retired) == 0 {
		return errors.New("no key rotation is in progress")
	}
	root, managed, err := rotationRepo(o)
	if err != nil {
		return err
	}
	if managed != nil && listsAny(managed, state.Retired) {
		return fmt.Errorf("%s still lists the retired key; run 'git-sops key rotate' there first", root)
	}
	if !o.Yes {
		if !ui.Interactive() {
			return errors.New("removing the retired identity needs confirmation; pass --yes")
		}
		ok, err := ui.Confirm("Remove the retired identity "+state.Retired[0]+"?",
			"Files in repositories you have not rotated, and their old commits, stay encrypted for it and will no longer decrypt here. Keep an offline backup if you may need them.",
			false)
		if err != nil || !ok {
			return err
		}
	}
	if err := agekey.FinishRotation(); err != nil {
		return err
	}
	ui.Okf("Removed the retired identity; %s is the only one left", state.Current)
	return nil
}

// rotationRepo returns the repository around o.RepoPath and its managed policy, or a nil policy
// outside a repository or when git-sops does not manage its .sops.yaml.
func rotationRepo(o *setup.Options) (string, *config.Managed, error) {
	g, err := gitx.New("")
	if err != nil {
		return "", nil, nil
	}
	root, err := gitx.ToplevelOf(g.Exe, o.RepoPath)
	if err != nil {
		return "", nil, nil
	}
	managed, err := config.ReadManaged(filepath.Join(root, ".sops.yaml"))
	return root, managed, err
}

func listsAny(m *config.Managed, keys []string) bool {
	lists := [][]string{m.Recipients}
	for _, g := range m.GroupNames() {
		lists = append(lists, m.Groups[g])
	}
	for _, l := range lists {
		if slices.ContainsFunc(l, func(k string) bool { return slices.Contains(keys, k) }) {
			return true
		}
	}
	return false
}
