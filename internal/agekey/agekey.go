// Package agekey manages the local age identity used by SOPS.
//
// The identity lives next to the key file SOPS reads by default, in one of these forms:
//
//	keys.txt        plaintext AGE-SECRET-KEY lines, or AGE-PLUGIN identity stubs
//	                (an age -p passphrase-encrypted keys.txt is also recognized)
//	keys.txt.age    passphrase-protected (age scrypt, armored); see Protect
//	keys.txt.dpapi  wrapped with Windows DPAPI for the current user; see Protect
//
// Protected forms keep their public recipients in keys.txt.pub, so commands that only
// need to know who this machine is never have to unlock the private key.
package agekey

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const (
	secretPrefix = "AGE-SECRET-KEY-"
	pluginPrefix = "AGE-PLUGIN-"

	// PassphraseExt and DPAPIExt are appended to the key file path for protected forms.
	PassphraseExt = ".age"
	DPAPIExt      = ".dpapi"
	// PublicExt is appended to the key file path for the recipients sidecar.
	PublicExt = ".pub"
)

// Kind describes how the private identity is stored.
type Kind int

const (
	KindNone Kind = iota
	KindPlaintext
	KindPlugin
	KindPassphrase
	KindDPAPI
)

func (k Kind) String() string {
	switch k {
	case KindPlaintext:
		return "plaintext"
	case KindPlugin:
		return "plugin"
	case KindPassphrase:
		return "passphrase"
	case KindDPAPI:
		return "dpapi"
	}
	return "none"
}

// Protected reports whether the identity must be unlocked before SOPS can use it.
func (k Kind) Protected() bool { return k == KindPassphrase || k == KindDPAPI }

type Identity struct {
	KeyFile   string
	Recipient string
	Kind      Kind
}

// Store is the located identity file.
type Store struct {
	Path string
	Kind Kind
}

var recipientInComment = regexp.MustCompile(`(?i)^#\s*(?:public key|recipient)\s*:\s*(age1[0-9a-z]+)\s*$`)

// KeyFile returns the key location SOPS uses: SOPS_AGE_KEY_FILE, else <UserConfigDir>/sops/age/keys.txt.
func KeyFile() (string, error) {
	if p := os.Getenv("SOPS_AGE_KEY_FILE"); p != "" {
		return p, nil
	}

	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "sops", "age", "keys.txt"), nil
}

// PublicFile returns the recipients sidecar for protected identities.
func PublicFile() (string, error) {
	base, err := KeyFile()
	if err != nil {
		return "", err
	}
	return base + PublicExt, nil
}

// Locate finds the identity: the key file itself, else its protected forms.
func Locate() (*Store, error) {
	base, err := KeyFile()
	if err != nil {
		return nil, err
	}
	for _, p := range []string{base, base + PassphraseExt, base + DPAPIExt} {
		data, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return &Store{Path: p, Kind: detect(p, data)}, nil
	}
	return &Store{Path: base, Kind: KindNone}, nil
}

func detect(path string, data []byte) Kind {
	if strings.HasSuffix(path, DPAPIExt) {
		return KindDPAPI
	}
	if bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte(armor.Header)) || bytes.HasPrefix(data, []byte("age-encryption.org/")) {
		return KindPassphrase
	}
	plugin := false
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, secretPrefix) {
			return KindPlaintext
		}
		plugin = plugin || strings.HasPrefix(line, pluginPrefix)
	}
	if plugin {
		return KindPlugin
	}
	return KindPlaintext
}

func readSecretLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return secretLines(data), nil
}

func secretLines(data []byte) []string {
	var secrets []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); strings.HasPrefix(line, secretPrefix) {
			secrets = append(secrets, line)
		}
	}
	return secrets
}

// recipientsOf derives the public recipients of the native identities in content.
func recipientsOf(content []byte) ([]string, error) {
	var keys []string
	for _, line := range secretLines(content) {
		id, err := age.ParseX25519Identity(line)
		if err != nil {
			return nil, errors.New("invalid age identity")
		}
		keys = append(keys, id.Recipient().String())
	}
	return keys, nil
}

// commentRecipients reads "# public key: age1..." (age-keygen) and "# Recipient: age1..."
// (age plugins) comments, and bare age1 lines in a recipients file.
func commentRecipients(data []byte) []string {
	var keys []string
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if m := recipientInComment.FindStringSubmatch(line); m != nil {
			keys = append(keys, m[1])
		} else if strings.HasPrefix(line, "age1") && !strings.ContainsAny(line, " \t#") {
			keys = append(keys, line)
		}
	}
	return keys
}

// ErrNoPublicRecipient means a protected identity has no recipients sidecar yet.
var ErrNoPublicRecipient = errors.New("the public recipient of the protected age identity is unknown; run 'git-sops key unlock' once to record it")

// Recipients returns the public recipients of the stored identity without unlocking it.
func (s *Store) Recipients() ([]string, error) {
	switch s.Kind {
	case KindNone:
		return nil, nil
	case KindPlaintext:
		lines, err := readSecretLines(s.Path)
		if err != nil {
			return nil, err
		}
		keys, err := recipientsOf([]byte(strings.Join(lines, "\n")))
		if err != nil {
			return nil, fmt.Errorf("invalid age identity in %q", s.Path)
		}
		return keys, nil
	}
	if s.Kind == KindPlugin {
		data, err := os.ReadFile(s.Path)
		if err != nil {
			return nil, err
		}
		if keys := commentRecipients(data); len(keys) > 0 {
			return keys, nil
		}
	}
	pub, err := PublicFile()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(pub)
	if err == nil {
		if keys := commentRecipients(data); len(keys) > 0 {
			return keys, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return nil, ErrNoPublicRecipient
}

// Load returns the identity, or nil when none exists.
func Load() (*Identity, error) {
	s, err := Locate()
	if err != nil || s.Kind == KindNone {
		return nil, err
	}
	keys, err := s.Recipients()
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, nil
	}
	return &Identity{KeyFile: s.Path, Recipient: keys[0], Kind: s.Kind}, nil
}

// LocalRecipients includes the recipients of every identity SOPS can load from the key file or environment.
func LocalRecipients() ([]string, error) {
	s, err := Locate()
	if err != nil {
		return nil, err
	}
	keys, err := s.Recipients()
	if err != nil && !errors.Is(err, ErrNoPublicRecipient) {
		return nil, err
	}
	env, err := recipientsOf([]byte(os.Getenv("SOPS_AGE_KEY")))
	if err != nil {
		return nil, errors.New("invalid local age identity")
	}
	return append(keys, env...), nil
}

// errNoIdentity means there is no identity to use or change.
var errNoIdentity = errors.New("no age identity was found; run 'git-sops init' or 'git-sops join'")

// errIfProtected refuses to create a second identity next to a protected one.
func errIfProtected() error {
	s, err := Locate()
	if err != nil {
		return err
	}
	if s.Kind.Protected() {
		return fmt.Errorf("a protected age identity already exists at %s; run 'git-sops key unseal' first", s.Path)
	}
	return nil
}

// Generate creates a new identity file. It refuses to touch an existing identity.
func Generate() (*Identity, error) {
	if err := errIfProtected(); err != nil {
		return nil, err
	}
	path, err := KeyFile()
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}

	id, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, err
	}
	if err := writeNew(path, identityFile(id)); err != nil {
		return nil, err
	}
	return &Identity{KeyFile: path, Recipient: id.Recipient().String(), Kind: KindPlaintext}, nil
}

// identityFile is a key file holding id, in the format age-keygen writes.
func identityFile(id *age.X25519Identity) []byte {
	return fmt.Appendf(nil, "# created: %s\n# public key: %s\n%s\n", time.Now().Format(time.RFC3339), id.Recipient(), id)
}

// writeNew creates path, readable by the current user only, and writes data to it. A failed
// write leaves no file behind.
func writeNew(path string, data []byte) error {
	f, err := openPrivate(path, true)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err := errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

// Import appends the secret keys from source to the key file, skipping ones already present.
func Import(source string) error {
	if err := errIfProtected(); err != nil {
		return err
	}
	secrets, err := readSecretLines(source)
	if err != nil {
		return err
	}
	if len(secrets) == 0 {
		return fmt.Errorf("no %s identity was found in '%s'", secretPrefix, source)
	}

	dest, err := KeyFile()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}

	existing, err := readSecretLines(dest)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	have := map[string]bool{}
	for _, s := range existing {
		have[s] = true
	}

	var additions strings.Builder
	for _, s := range secrets {
		if _, err := age.ParseX25519Identity(s); err != nil {
			return fmt.Errorf("invalid age identity in %q", source)
		}
		if !have[s] {
			fmt.Fprintf(&additions, "\n%s\n", s)
			have[s] = true
		}
	}
	f, err := openPrivate(dest, false)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(additions.String())
	return errors.Join(writeErr, f.Close())
}
