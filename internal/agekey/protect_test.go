package agekey

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/lalibi/git-sops/internal/keyagent"
)

func isolated(t *testing.T) (keyFile string, id *Identity) {
	t.Helper()
	dir := t.TempDir()
	keyFile = filepath.Join(dir, "keys.txt")
	t.Setenv("SOPS_AGE_KEY_FILE", keyFile)
	t.Setenv("SOPS_AGE_KEY", "")
	sock, err := os.MkdirTemp("", "gsa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sock) })
	t.Setenv(keyagent.SocketEnv, filepath.Join(sock, "agent.sock"))
	id, err = Generate()
	if err != nil {
		t.Fatal(err)
	}
	return keyFile, id
}

func protectAndDelete(t *testing.T, kind Kind, pass string) *Store {
	t.Helper()
	keyFile, _ := KeyFile()
	s, err := Protect(kind, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	if loc, _ := Locate(); loc.Kind != KindPlaintext {
		t.Fatal("the plaintext key file must stay in use until it is removed")
	}
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPassphraseProtectionKeepsRecipientAndLocksWithoutPrompt(t *testing.T) {
	keyFile, id := isolated(t)
	original, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	protectAndDelete(t, KindPassphrase, "correct horse battery staple")

	loaded, err := Load()
	if err != nil || loaded == nil || loaded.Recipient != id.Recipient || loaded.Kind != KindPassphrase {
		t.Fatalf("Load = %+v, %v; want recipient %s from the sidecar", loaded, err, id.Recipient)
	}
	if keys, err := LocalRecipients(); err != nil || !slices.Contains(keys, id.Recipient) {
		t.Fatalf("LocalRecipients = %v, %v", keys, err)
	}

	s, _ := Locate()
	if _, _, err := s.Secret(false); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked, got %v", err)
	}
	if _, err := (&Source{}).Environ(); !errors.Is(err, ErrLocked) {
		t.Fatalf("Source must fail fast when locked, got %v", err)
	}

	data, _ := os.ReadFile(s.Path)
	if _, err := decryptPassphrase(data, []byte("wrong")); err == nil {
		t.Fatal("a wrong passphrase must fail")
	}
	plain, err := decryptPassphrase(data, []byte("correct horse battery staple"))
	if err != nil || string(plain) != string(original) {
		t.Fatalf("decrypt = %v", err)
	}

	if _, err := Generate(); err == nil {
		t.Fatal("generate must refuse while a protected identity exists")
	}
	if err := Import(keyFile); err == nil || !strings.Contains(err.Error(), "key unseal") {
		t.Fatalf("import must refuse while a protected identity exists: %v", err)
	}
}

func TestSourceUsesUnlockedAgent(t *testing.T) {
	keyFile, _ := isolated(t)
	original, _ := os.ReadFile(keyFile)
	protectAndDelete(t, KindPassphrase, "correct horse battery staple")

	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- keyagent.Serve(append([]byte{}, original...), 3600e9, func() { close(ready) }) }()
	<-ready
	t.Cleanup(func() { keyagent.Lock(); <-done })

	t.Setenv("SOPS_AGE_KEY_CMD", "should-be-removed")
	env, err := (&Source{}).Environ()
	if err != nil {
		t.Fatal(err)
	}
	var key string
	for _, kv := range env {
		if strings.HasPrefix(kv, "SOPS_AGE_KEY_FILE=") || strings.HasPrefix(kv, "SOPS_AGE_KEY_CMD=") {
			t.Fatalf("protected identities must not leave %q for SOPS", kv)
		}
		if v, ok := strings.CutPrefix(kv, "SOPS_AGE_KEY="); ok && v != "" {
			key = v
		}
	}
	if key != string(original) {
		t.Fatal("SOPS_AGE_KEY must carry the unlocked identity")
	}
}

func TestAgentWithAnotherIdentityIsIgnored(t *testing.T) {
	isolated(t)
	protectAndDelete(t, KindPassphrase, "correct horse battery staple")
	foreign, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}

	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- keyagent.Serve([]byte(foreign.String()+"\n"), 3600e9, func() { close(ready) }) }()
	<-ready
	t.Cleanup(func() { keyagent.Lock(); <-done })

	s, _ := Locate()
	if _, _, err := s.Secret(false); !errors.Is(err, ErrLocked) {
		t.Fatalf("an agent holding a different key must be ignored, got %v", err)
	}
}

func TestRemovePlaintextVerifiesTheCopy(t *testing.T) {
	keyFile, _ := isolated(t)
	if err := RemovePlaintext(false); err == nil {
		t.Fatal("must refuse without a protected copy")
	}
	if _, err := Protect(KindPassphrase, []byte("correct horse battery staple")); err != nil {
		t.Fatal(err)
	}
	// Locked and no terminal: the copy cannot be verified, so nothing is deleted.
	if err := RemovePlaintext(false); err == nil {
		t.Fatal("must refuse when the copy cannot be verified")
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatal("the plaintext key must survive a failed verification")
	}
}

func TestDetectKinds(t *testing.T) {
	cases := map[string]struct {
		path, data string
		want       Kind
	}{
		"plaintext":      {"keys.txt", "# public key: age1x\nAGE-SECRET-KEY-1ABC\n", KindPlaintext},
		"armored age -p": {"keys.txt", "-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n", KindPassphrase},
		"binary age -p":  {"keys.txt", "age-encryption.org/v1\n-> scrypt", KindPassphrase},
		"plugin":         {"keys.txt", "#    Recipient: age1yubikey1abc\nAGE-PLUGIN-YUBIKEY-1ABC\n", KindPlugin},
		"dpapi":          {"keys.txt.dpapi", "\x01\x00binary", KindDPAPI},
	}
	for name, c := range cases {
		if got := detect(c.path, []byte(c.data)); got != c.want {
			t.Errorf("%s: detect = %s, want %s", name, got, c.want)
		}
	}
	if got := commentRecipients([]byte("#    Recipient: age1yubikey1qabc\n# public key: age1xyz\nage1bare\n")); !slices.Equal(got, []string{"age1yubikey1qabc", "age1xyz", "age1bare"}) {
		t.Errorf("commentRecipients = %v", got)
	}
}
