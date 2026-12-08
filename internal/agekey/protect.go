package agekey

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/lalibi/git-sops/internal/keyagent"
	"github.com/lalibi/git-sops/internal/tty"
)

// ErrLocked means the identity is passphrase-protected and neither the agent nor a terminal can supply it.
var ErrLocked = errors.New("the age identity is passphrase-protected and locked; run 'git-sops key unlock'")

// Secret returns the plaintext identity file content. A passphrase-protected identity comes from
// the running key agent or, when prompt is true, from a passphrase typed on the terminal.
// prompted reports that a passphrase was asked, so the caller can offer to keep it unlocked.
func (s *Store) Secret(prompt bool) (content []byte, prompted bool, err error) {
	switch s.Kind {
	case KindNone:
		return nil, false, errors.New("no age identity was found; run 'git-sops init' or 'git-sops join'")
	case KindPlaintext, KindPlugin:
		content, err = os.ReadFile(s.Path)
		return content, false, err
	case KindDPAPI:
		blob, err := os.ReadFile(s.Path)
		if err != nil {
			return nil, false, err
		}
		content, err = dpapiUnprotect(blob)
		if err != nil {
			return nil, false, fmt.Errorf("DPAPI could not unwrap %s (was it created by another Windows user, or was your password reset?): %w", s.Path, err)
		}
		return content, false, nil
	}

	if content, err := keyagent.Identity(); err == nil && s.matches(content) {
		return content, false, nil
	}
	if !prompt {
		return nil, false, ErrLocked
	}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, false, err
	}
	pass, err := tty.ReadPassword(fmt.Sprintf("Passphrase for age identity %s: ", s.Path))
	if errors.Is(err, tty.ErrNoTerminal) {
		return nil, false, ErrLocked
	}
	if err != nil {
		return nil, false, err
	}
	defer clear(pass)
	content, err = decryptPassphrase(data, pass)
	return content, err == nil, err
}

// matches rejects an agent that holds a different identity than the recorded public recipients.
func (s *Store) matches(content []byte) bool {
	want, err := s.Recipients()
	if err != nil {
		return true // nothing recorded yet; the agent was unlocked from this store
	}
	have, err := recipientsOf(content)
	if err != nil {
		return false
	}
	// The first recorded recipient is the current one; a retired key alone would not decrypt
	// files re-encrypted after a rotation.
	return len(want) > 0 && slices.Contains(have, want[0])
}

func decryptPassphrase(data, pass []byte) ([]byte, error) {
	id, err := age.NewScryptIdentity(string(pass))
	if err != nil {
		return nil, err
	}
	var r io.Reader = bytes.NewReader(data)
	if bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte(armor.Header)) {
		r = armor.NewReader(r)
	}
	out, err := age.Decrypt(r, id)
	if err != nil {
		return nil, errors.New("incorrect passphrase, or the key file is not a passphrase-protected age identity")
	}
	content, err := io.ReadAll(out)
	if err != nil {
		return nil, err
	}
	if !hasIdentity(content) {
		clear(content)
		return nil, errors.New("the decrypted file contains no age identity")
	}
	return content, nil
}

func encryptPassphrase(content, pass []byte) ([]byte, error) {
	r, err := age.NewScryptRecipient(string(pass))
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	a := armor.NewWriter(&buf)
	w, err := age.Encrypt(a, r)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(content); err != nil {
		return nil, err
	}
	if err := errors.Join(w.Close(), a.Close()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func hasIdentity(content []byte) bool {
	keys, err := recipientsOf(content)
	return err == nil && len(keys) > 0
}

// WritePublic records the public recipients of a protected identity in the sidecar file.
func WritePublic(content []byte) error {
	keys, err := recipientsOf(content)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("the identity contains no native age key")
	}
	pub, err := PublicFile()
	if err != nil {
		return err
	}
	text := "# git-sops: public recipients of the protected age identity (not secret)\n" + strings.Join(keys, "\n") + "\n"
	return os.WriteFile(pub, []byte(text), 0o644)
}

// Protect writes a protected copy of the plaintext identity, verifies that it unlocks to the same
// content and records the public recipients. The plaintext key file is left in place: it still takes
// precedence until the caller removes it with RemovePlaintext.
func Protect(kind Kind, passphrase []byte) (*Store, error) {
	s, err := Locate()
	if err != nil {
		return nil, err
	}
	switch s.Kind {
	case KindNone:
		return nil, errors.New("no age identity was found to protect")
	case KindPlugin:
		return nil, errors.New("plugin identities (such as a YubiKey) keep the private key in hardware; there is nothing to protect")
	case KindPassphrase, KindDPAPI:
		return nil, fmt.Errorf("the age identity at %s is already protected (%s)", s.Path, s.Kind)
	}
	content, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, err
	}
	defer clear(content)
	if !hasIdentity(content) {
		return nil, fmt.Errorf("no valid %s identity was found in %s", secretPrefix, s.Path)
	}

	var blob []byte
	var ext string
	switch kind {
	case KindPassphrase:
		ext = PassphraseExt
		blob, err = encryptPassphrase(content, passphrase)
	case KindDPAPI:
		ext = DPAPIExt
		blob, err = dpapiProtect(content)
	default:
		return nil, fmt.Errorf("unsupported protection %q", kind)
	}
	if err != nil {
		return nil, err
	}

	target := s.Path + ext
	f, err := openPrivate(target, true)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("%s already exists; remove it or run 'git-sops key unseal' first", target)
		}
		return nil, err
	}
	_, writeErr := f.Write(blob)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return nil, errors.Join(err, os.Remove(target))
	}

	// Never let the caller delete the plaintext unless the protected copy really unlocks.
	written, err := os.ReadFile(target)
	if err == nil {
		var back []byte
		if kind == KindPassphrase {
			back, err = decryptPassphrase(written, passphrase)
		} else {
			back, err = dpapiUnprotect(written)
		}
		if err == nil && !bytes.Equal(back, content) {
			err = errors.New("the protected copy did not unlock to the original identity")
		}
		clear(back)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("verification failed: %w", err), os.Remove(target))
	}
	if err := WritePublic(content); err != nil {
		return nil, errors.Join(err, os.Remove(target))
	}
	return &Store{Path: target, Kind: kind}, nil
}

// ProtectedCopy returns the protected form of the identity even while a plaintext key file shadows it.
func ProtectedCopy() (*Store, error) {
	base, err := KeyFile()
	if err != nil {
		return nil, err
	}
	for _, s := range []*Store{{base + PassphraseExt, KindPassphrase}, {base + DPAPIExt, KindDPAPI}} {
		if _, err := os.Stat(s.Path); err == nil {
			return s, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return nil, nil
}

// RemovePlaintext deletes the plaintext key file after checking that the protected copy
// unlocks to exactly the same content. A passphrase is asked when prompt allows it.
func RemovePlaintext(prompt bool) error {
	base, err := KeyFile()
	if err != nil {
		return err
	}
	if s, err := Locate(); err != nil {
		return err
	} else if s.Path != base || s.Kind != KindPlaintext {
		return fmt.Errorf("%s is not a plaintext identity", base)
	}
	protected, err := ProtectedCopy()
	if err != nil {
		return err
	}
	if protected == nil {
		return errors.New("refusing to remove the only copy of the identity; run 'git-sops key seal' first")
	}
	plain, err := os.ReadFile(base)
	if err != nil {
		return err
	}
	defer clear(plain)
	copied, _, err := protected.Secret(prompt)
	if err != nil {
		return fmt.Errorf("could not unlock %s to compare it with the plaintext key: %w", protected.Path, err)
	}
	defer clear(copied)
	if !bytes.Equal(plain, copied) {
		return fmt.Errorf("%s does not contain the same identity as %s; nothing was removed", protected.Path, base)
	}
	return os.Remove(base)
}

// Unprotect restores the plaintext key file from the protected identity and removes the protected copy.
func Unprotect(prompt bool) error {
	s, err := Locate()
	if err != nil {
		return err
	}
	if s.Kind == KindPlaintext {
		// The plaintext key was kept beside a protected copy: drop the copy if it is the same key.
		protected, err := ProtectedCopy()
		if err != nil {
			return err
		}
		if protected == nil {
			return fmt.Errorf("the age identity at %s is not protected", s.Path)
		}
		plain, err := os.ReadFile(s.Path)
		if err != nil {
			return err
		}
		defer clear(plain)
		copied, _, err := protected.Secret(prompt)
		if err != nil {
			return fmt.Errorf("could not unlock %s to compare it with the plaintext key: %w", protected.Path, err)
		}
		defer clear(copied)
		if !bytes.Equal(plain, copied) {
			return fmt.Errorf("%s holds a different identity than %s; nothing was removed", protected.Path, s.Path)
		}
		return os.Remove(protected.Path)
	}
	if !s.Kind.Protected() {
		return fmt.Errorf("the age identity at %s is not protected", s.Path)
	}
	base, err := KeyFile()
	if err != nil {
		return err
	}
	if s.Path == base {
		return fmt.Errorf("%s is encrypted in place (age -p); decrypt it with 'age -d -o <file> %s'", base, base)
	}
	content, _, err := s.Secret(prompt)
	if err != nil {
		return err
	}
	defer clear(content)
	f, err := openPrivate(base, true)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(content)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return errors.Join(err, os.Remove(base))
	}
	return os.Remove(s.Path)
}
