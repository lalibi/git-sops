package agekey

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"filippo.io/age"

	"github.com/lalibi/git-sops/internal/keyagent"
	"github.com/lalibi/git-sops/internal/tty"
)

// retiredMarker separates the current identity from the ones a rotation keeps, in the key file
// and in the public sidecar. The retired identities still decrypt files that no repository has
// re-encrypted yet; FinishRotation removes them.
const retiredMarker = "# git-sops: retired identities below, kept to decrypt files not yet re-encrypted; 'git-sops key rotate --finish' removes them"

// startAgent is replaced in tests, which must not leave an agent process behind.
var startAgent = keyagent.Start

// ErrRotationPending means the key file already holds a retired identity.
var ErrRotationPending = errors.New("a key rotation is already in progress")

// Rotation is the state of the key file: its current recipient and those a rotation retired.
type Rotation struct {
	Current string
	Retired []string
}

// RotationState reads the current and retired recipients without unlocking the identity.
func RotationState() (*Rotation, error) {
	s, err := Locate()
	if err != nil {
		return nil, err
	}
	var current, retired []string
	switch s.Kind {
	case KindNone:
		return nil, errNoIdentity
	case KindPlugin:
		return nil, errors.New("a plugin identity (such as a YubiKey) cannot be rotated by git-sops; create a new one with its plugin, then use add-recipient and remove-recipient")
	case KindPlaintext:
		data, err := os.ReadFile(s.Path)
		if err != nil {
			return nil, err
		}
		active, old := splitRetired(data)
		if current, err = recipientsOf(active); err != nil {
			return nil, fmt.Errorf("invalid age identity in %q", s.Path)
		}
		if retired, err = recipientsOf(old); err != nil {
			return nil, fmt.Errorf("invalid retired age identity in %q", s.Path)
		}
	default:
		pub, err := PublicFile()
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(pub)
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoPublicRecipient
		} else if err != nil {
			return nil, err
		}
		active, old := splitRetired(data)
		current, retired = commentRecipients(active), commentRecipients(old)
	}
	if len(current) != 1 {
		return nil, fmt.Errorf("the key file holds %d current identities; key rotate handles exactly one", len(current))
	}
	return &Rotation{Current: current[0], Retired: retired}, nil
}

func splitRetired(data []byte) (active, retired []byte) {
	active, retired, _ = bytes.Cut(data, []byte(retiredMarker))
	return active, retired
}

// Rotate generates a new identity, puts it first in the key file and keeps the old one after
// retiredMarker, stored the same way: plaintext, DPAPI or under the same passphrase. Every file
// encrypted for either key stays readable. It returns the new state.
func Rotate() (*Rotation, error) {
	s, content, pass, err := unlockForRewrite()
	if err != nil {
		return nil, err
	}
	defer clear(content)
	defer clear(pass)
	if _, old := splitRetired(content); old != nil {
		return nil, ErrRotationPending
	}
	old, err := recipientsOf(content)
	if err != nil || len(old) != 1 {
		return nil, fmt.Errorf("%s must hold exactly one age identity to rotate it", s.Path)
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, err
	}
	next := append(identityFile(id), "\n"+retiredMarker+"\n"...)
	next = append(next, content...)
	defer clear(next)
	if err := s.rewrite(next, pass); err != nil {
		return nil, err
	}
	return &Rotation{Current: id.Recipient().String(), Retired: old}, nil
}

// FinishRotation removes the retired identities from the key file.
func FinishRotation() error {
	s, content, pass, err := unlockForRewrite()
	if err != nil {
		return err
	}
	defer clear(content)
	defer clear(pass)
	active, old := splitRetired(content)
	if old == nil {
		return errors.New("no key rotation is in progress")
	}
	return s.rewrite(append(bytes.TrimRight(active, "\r\n"), '\n'), pass)
}

// unlockForRewrite returns the identity's content and, for a passphrase-protected identity, the
// passphrase it was unlocked with, so the rewritten file keeps the same protection.
func unlockForRewrite() (s *Store, content, pass []byte, err error) {
	if s, err = Locate(); err != nil {
		return nil, nil, nil, err
	}
	if _, err := RotationState(); err != nil && !errors.Is(err, ErrNoPublicRecipient) {
		return nil, nil, nil, err
	}
	base, err := KeyFile()
	if err != nil {
		return nil, nil, nil, err
	}
	if s.Kind.Protected() && s.Path == base {
		return nil, nil, nil, fmt.Errorf("%s is encrypted in place (age -p), which git-sops does not rewrite", base)
	}
	if s.Kind != KindPassphrase {
		content, _, err = s.Secret(false)
		return s, content, nil, err
	}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, nil, nil, err
	}
	pass, err = readPassphrase(s.Path)
	if errors.Is(err, tty.ErrNoTerminal) {
		return nil, nil, nil, errors.New("rewriting a passphrase-protected identity needs its passphrase; run this in a terminal")
	} else if err != nil {
		return nil, nil, nil, err
	}
	if content, err = decryptPassphrase(data, pass); err != nil {
		clear(pass)
		return nil, nil, nil, err
	}
	return s, content, pass, nil
}

// rewrite replaces the stored identity with content, protected as before, through a temporary
// file that is checked to unlock to content before it takes the original's place.
func (s *Store) rewrite(content, pass []byte) error {
	if !hasIdentity(content) {
		return errors.New("refusing to write a key file without an age identity")
	}
	blob, err := wrap(s.Kind, content, pass)
	if err != nil {
		return err
	}
	tmp := s.Path + ".rotate"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeNew(tmp, blob); err != nil {
		return err
	}
	if err := verifyStored(tmp, s.Kind, content, pass); err != nil {
		return errors.Join(fmt.Errorf("verification failed, the key file is unchanged: %w", err), os.Remove(tmp))
	}

	// Record the recipients before the swap: a sidecar ahead of the key file only names a
	// recipient that is not usable yet, while the reverse would hide the new one.
	if s.Kind.Protected() {
		if err := WritePublic(content); err != nil {
			return errors.Join(err, os.Remove(tmp))
		}
	}
	if err := os.Rename(tmp, s.Path); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	if s.Kind == KindPassphrase {
		// The agent holds the previous content, which no longer matches the sidecar.
		_ = keyagent.Lock()
		if err := startAgent(content, keyagent.DefaultTTL); err != nil {
			fmt.Fprintf(os.Stderr, "git-sops: could not keep the identity unlocked: %v\n", err)
		}
	}
	return nil
}
