package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/lalibi/git-sops/internal/agekey"
	"github.com/lalibi/git-sops/internal/keyagent"
	"github.com/lalibi/git-sops/internal/setup"
	"github.com/lalibi/git-sops/internal/tty"
	"github.com/lalibi/git-sops/internal/ui"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func newKeyCommand(o *setup.Options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "key",
		Short: "Seal, unlock and inspect your local age identity",
		Long: `Your age identity decrypts every protected file. These commands keep it encrypted at rest:

  dpapi       Windows only. Wrapped for your Windows account; no prompts. Protects against a
              copied file, backups and disk images, not against programs running as you.
  passphrase  Encrypted with a passphrase. Unlock once per session (in a terminal, or with
              'git-sops key unlock' for IDEs); the key agent keeps it in memory until the TTL ends.

Back up the plaintext key offline (for example in a password manager) before deleting it.`,
	}
	cmd.AddCommand(newKeyStatusCommand(), newKeySealCommand(), newKeyUnsealCommand(),
		newKeyUnlockCommand(), newKeyLockCommand(), newKeyRotateCommand(o), newKeyEmitCommand(), newKeyAgentCommand(),
		hiddenAlias("protect", newKeySealCommand()), hiddenAlias("unprotect", newKeyUnsealCommand()))
	return cmd
}

// hiddenAlias keeps a former command name working without listing it in help or completion.
// Cobra lists a command's Aliases in its help, so the old name is a separate hidden command.
func hiddenAlias(name string, cmd *cobra.Command) *cobra.Command {
	cmd.Use, cmd.Hidden = name, true
	return cmd
}

func newKeyStatusCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show where your age identity is stored, how it is protected and whether it is unlocked",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ui.Header("key status", "")
			s, err := agekey.Locate()
			if err != nil {
				return err
			}
			if s.Kind == agekey.KindNone {
				ui.Row(ui.StatusInfo, "Identity", "none", "`git-sops init` or `git-sops join` creates one.")
				return nil
			}
			ui.Row(ui.StatusOK, "Identity", s.Kind.String(), s.Path)
			if r, err := agekey.RotationState(); err == nil && len(r.Retired) > 0 {
				ui.Row(ui.StatusOK, "Recipient", r.Current)
				for _, k := range r.Retired {
					ui.Row(ui.StatusWarn, "Retired", k, "Run `git-sops key rotate` in each repository that lists it, then `git-sops key rotate --finish`.")
				}
			} else if keys, err := s.Recipients(); err != nil {
				ui.Row(ui.StatusWarn, "Recipient", "unknown", err.Error())
			} else {
				for _, k := range keys {
					ui.Row(ui.StatusOK, "Recipient", k)
				}
			}
			if expires, err := keyagent.Status(); err == nil {
				ui.Row(ui.StatusOK, "Agent", "unlocked until "+expires.Local().Format("2006-01-02 15:04"))
			} else if s.Kind == agekey.KindPassphrase {
				ui.Row(ui.StatusInfo, "Agent", "locked")
			}
			if s.Kind == agekey.KindPlaintext {
				if p, err := agekey.ProtectedCopy(); err == nil && p != nil {
					ui.Row(ui.StatusWarn, "Plaintext", "still in use beside a protected copy", p.Path,
						"Back it up, then run `git-sops key seal --delete-plaintext`.")
				}
			}
			return nil
		},
	}
}

func defaultMethod() string {
	if runtime.GOOS == "windows" {
		return "dpapi"
	}
	return "passphrase"
}

func parseMethod(method string) (agekey.Kind, error) {
	switch method {
	case "dpapi":
		if !agekey.DPAPISupported {
			return 0, errors.New("dpapi is only available on Windows; use --method passphrase")
		}
		return agekey.KindDPAPI, nil
	case "passphrase":
		return agekey.KindPassphrase, nil
	}
	return 0, fmt.Errorf("unknown method %q (expected dpapi or passphrase)", method)
}

func readNewPassphrase() ([]byte, error) {
	pass, err := tty.ReadPassword("New passphrase: ")
	if err != nil {
		return nil, err
	}
	again, err := tty.ReadPassword("Repeat passphrase: ")
	if err != nil {
		clear(pass)
		return nil, err
	}
	defer clear(again)
	if !bytes.Equal(pass, again) {
		clear(pass)
		return nil, errors.New("the passphrases do not match")
	}
	if len(pass) < 12 {
		clear(pass)
		return nil, errors.New("use a passphrase of at least 12 characters")
	}
	return pass, nil
}

func newKeySealCommand() *cobra.Command {
	var method string
	var deletePlaintext bool
	cmd := &cobra.Command{
		Use:   "seal",
		Short: "Encrypt your plaintext age identity at rest (DPAPI or passphrase)",
		Example: `  git-sops key seal                             # DPAPI on Windows, passphrase elsewhere
  git-sops key seal --method passphrase
  git-sops key seal --delete-plaintext          # after backing up the plaintext key`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ui.Header("key seal", "")
			kind, err := parseMethod(method)
			if err != nil {
				return err
			}
			s, err := agekey.Locate()
			if err != nil {
				return err
			}
			existing, err := agekey.ProtectedCopy()
			if err != nil {
				return err
			}

			// An explicit --method must never be ignored because an earlier run chose another one.
			current := existing
			if s.Kind.Protected() {
				current = s
			}
			if current != nil && cmd.Flags().Changed("method") && current.Kind != kind {
				return fmt.Errorf("the identity is already protected with %s (%s); run 'git-sops key unseal' first to switch to %s",
					current.Kind, current.Path, method)
			}

			if s.Kind == agekey.KindPlaintext && existing == nil {
				var pass []byte
				if kind == agekey.KindPassphrase {
					if pass, err = readNewPassphrase(); err != nil {
						return err
					}
					defer clear(pass)
				}
				created, err := agekey.Protect(kind, pass)
				if err != nil {
					return err
				}
				pub, _ := agekey.PublicFile()
				ui.Okf("Wrote %s and verified that it unlocks to the same identity", created.Path)
				ui.Okf("Recorded the public recipient in %s", pub)
				existing = created
			} else if s.Kind != agekey.KindPlaintext {
				ui.Okf("The identity is already protected (%s): %s", s.Kind, s.Path)
				return nil
			}

			if !deletePlaintext && ui.Interactive() {
				deletePlaintext, err = ui.Confirm(
					"Delete the plaintext key file "+s.Path+"?",
					"Back it up offline first (for example in a password manager). Without a backup, a forgotten passphrase or a Windows password reset by an administrator (DPAPI) means losing access.",
					false)
				if err != nil {
					return err
				}
			}
			if !deletePlaintext {
				ui.Warnf("The plaintext key file is still in place and still used: %s", s.Path)
				ui.Printf("  After backing it up, run %s.", ui.Code("git-sops key seal --delete-plaintext"))
				return nil
			}
			if err := agekey.RemovePlaintext(true); err != nil {
				return err
			}
			ui.Okf("Deleted the plaintext key file; %s is used from now on", existing.Path)
			printEmitHint()
			return nil
		},
	}
	cmd.Flags().StringVar(&method, "method", defaultMethod(), "protection: dpapi (Windows) or passphrase")
	cmd.RegisterFlagCompletionFunc("method", cobra.FixedCompletions([]string{"dpapi", "passphrase"}, cobra.ShellCompDirectiveNoFileComp))
	cmd.Flags().BoolVar(&deletePlaintext, "delete-plaintext", false, "delete the plaintext key file after verifying the protected copy")
	return cmd
}

func printEmitHint() {
	exe, err := os.Executable()
	if err != nil {
		exe = "git-sops"
	}
	ui.Printf("")
	ui.Printf("git-sops passes the key to SOPS itself. To use plain %s with the protected key too, set:", ui.Code("sops"))
	// SOPS splits the command like a POSIX shell: backslashes are escapes, so use forward slashes.
	ui.Printf("  SOPS_AGE_KEY_CMD='\"%s\" key emit'", filepath.ToSlash(exe))
}

func newKeyUnsealCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "unseal",
		Short: "Restore the plaintext key file from the protected identity",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ui.Header("key unseal", "")
			if err := agekey.Unprotect(true); err != nil {
				return err
			}
			path, _ := agekey.KeyFile()
			ui.Okf("Restored the plaintext key file %s and removed the protected copy", path)
			if keyagent.Lock() == nil {
				ui.Okf("Stopped the key agent")
			}
			return nil
		},
	}
}

func newKeyUnlockCommand() *cobra.Command {
	var ttl time.Duration
	cmd := &cobra.Command{
		Use:   "unlock",
		Short: "Ask for the passphrase once and keep the identity in memory (for IDEs and long sessions)",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			s, err := agekey.Locate()
			if err != nil {
				return err
			}
			switch s.Kind {
			case agekey.KindNone:
				return errors.New("no age identity was found")
			case agekey.KindPlaintext:
				ui.Infof("The identity is not protected; there is nothing to unlock (see 'git-sops key seal').")
				return nil
			case agekey.KindPlugin, agekey.KindDPAPI:
				ui.Infof("This identity (%s) unlocks without the agent.", s.Kind)
				return nil
			}
			if expires, err := keyagent.Status(); err == nil {
				ui.Okf("Already unlocked until %s (run 'git-sops key lock' first to restart)", expires.Local().Format("15:04"))
				return nil
			}
			if ttl <= 0 {
				return errors.New("--ttl must be positive")
			}
			content, _, err := s.Secret(true)
			if err != nil {
				return err
			}
			defer clear(content)
			if _, err := s.Recipients(); errors.Is(err, agekey.ErrNoPublicRecipient) {
				if err := agekey.WritePublic(content); err != nil {
					return err
				}
			}
			if err := keyagent.Start(content, ttl); err != nil {
				return err
			}
			ui.Okf("Unlocked for %s. Run 'git-sops key lock' to forget the key sooner.", ttl)
			return nil
		},
	}
	cmd.Flags().DurationVar(&ttl, "ttl", keyagent.DefaultTTL, "how long the identity stays unlocked")
	return cmd
}

func newKeyLockCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Stop the key agent and forget the unlocked identity",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := keyagent.Lock(); errors.Is(err, keyagent.ErrNotRunning) {
				ui.Infof("No key agent was running.")
				return nil
			} else if err != nil {
				return err
			}
			ui.Okf("Locked: the key agent stopped.")
			return nil
		},
	}
}

func newKeyEmitCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "emit",
		Short: "Print the unlocked identity for SOPS_AGE_KEY_CMD (never run it by hand)",
		Long: `Prints the private identity on stdout, for SOPS to read through SOPS_AGE_KEY_CMD.
A passphrase-protected identity comes from the key agent, or from a prompt in an attached terminal.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if term.IsTerminal(int(os.Stdout.Fd())) {
				// A person ran this directly; do not splash the key on screen.
				return errors.New("refusing to print the private key to a terminal; this command is meant for SOPS_AGE_KEY_CMD")
			}
			s, err := agekey.Locate()
			if err != nil {
				return err
			}
			content, prompted, err := s.Secret(tty.Attached())
			if err != nil {
				return err
			}
			defer clear(content)
			if prompted {
				if err := keyagent.Start(content, keyagent.DefaultTTL); err != nil {
					fmt.Fprintf(os.Stderr, "git-sops: could not keep the identity unlocked: %v\n", err)
				}
			}
			_, err = os.Stdout.Write(content)
			return err
		},
	}
}

func newKeyAgentCommand() *cobra.Command {
	var ttl time.Duration
	cmd := &cobra.Command{
		Use:    "agent",
		Short:  "Run the key agent (started by unlock; reads the identity on stdin)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			content, err := io.ReadAll(os.Stdin)
			if err != nil {
				fmt.Println(err)
				return err
			}
			err = keyagent.Serve(content, ttl, func() {
				fmt.Println("ok")
				os.Stdout.Close()
			})
			if err != nil {
				fmt.Println(err) // reaches Start while it still reads stdout
			}
			return err
		},
	}
	cmd.Flags().DurationVar(&ttl, "ttl", keyagent.DefaultTTL, "lifetime of the unlocked identity")
	return cmd
}
