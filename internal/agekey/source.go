package agekey

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lalibi/git-sops/internal/keyagent"
	"github.com/lalibi/git-sops/internal/tty"
)

// Source supplies the environment a SOPS child process needs to decrypt with the local identity.
// A protected identity is handed over in SOPS_AGE_KEY, so SOPS never meets the encrypted file
// itself: SOPS would otherwise wait for a passphrase on the console once per call, or forever
// under an IDE.
type Source struct {
	// Prompt allows asking for a passphrase on the terminal when the agent is locked.
	Prompt bool

	once sync.Once
	env  []string
	err  error
}

// NewSource prompts only when a person is watching the terminal.
func NewSource() *Source { return &Source{Prompt: tty.Attached()} }

// Environ returns the complete environment for a decrypting SOPS process. It resolves once.
func (s *Source) Environ() ([]string, error) {
	s.once.Do(func() { s.env, s.err = s.resolve() })
	return s.env, s.err
}

func (s *Source) resolve() ([]string, error) {
	env := os.Environ()
	if os.Getenv("SOPS_AGE_KEY") != "" {
		return env, nil // the caller chose the key explicitly
	}
	st, err := Locate()
	if err != nil {
		return nil, err
	}
	if !st.Kind.Protected() {
		if st.Kind != KindNone && os.Getenv("SOPS_AGE_KEY_FILE") == "" {
			env = append(env, "SOPS_AGE_KEY_FILE="+st.Path)
		}
		return env, nil
	}

	content, prompted, err := st.Secret(s.Prompt)
	if err != nil {
		return nil, err
	}
	if prompted {
		// One prompt per Git command: later filter processes ask the agent instead.
		if err := keyagent.Start(content, keyagent.DefaultTTL); err != nil {
			fmt.Fprintf(os.Stderr, "git-sops: could not keep the identity unlocked: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "git-sops: identity unlocked for %s; run 'git-sops key lock' to forget it sooner\n", keyagent.DefaultTTL.Round(time.Minute))
		}
	}
	env = withoutVars(env, "SOPS_AGE_KEY_FILE", "SOPS_AGE_KEY_CMD")
	return append(env, "SOPS_AGE_KEY="+string(content)), nil
}

// AsksPerDecryption reports whether SOPS may need a person or a device for every decryption: an
// age plugin identity, such as a YubiKey that wants a touch or PIN, or a key that
// SOPS_AGE_KEY_CMD supplies. Decryptions must then run one at a time, so prompts never overlap.
// SOPS reads every source it finds, so all of them count.
func AsksPerDecryption() bool {
	if os.Getenv("SOPS_AGE_KEY_CMD") != "" || strings.Contains(os.Getenv("SOPS_AGE_KEY"), pluginPrefix) {
		return true
	}
	st, err := Locate()
	if err != nil {
		return true // unknown: stay on the safe side
	}
	switch st.Kind {
	case KindPlugin:
		return true
	case KindPlaintext:
		// A plaintext file can hold plugin stubs next to secret keys.
		data, err := os.ReadFile(st.Path)
		return err != nil || strings.Contains(string(data), pluginPrefix)
	}
	return false
}

// withoutVars returns env without the named variables, matched case-insensitively as Windows does.
func withoutVars(env []string, names ...string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(name, n) })
	})
}
