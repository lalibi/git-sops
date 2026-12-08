package agekey

import (
	"os"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/lalibi/git-sops/internal/keyagent"
)

func TestRewriteKeepsThePassphrase(t *testing.T) {
	keyFile, id := isolated(t)
	var agent []byte
	startAgent = func(content []byte, _ time.Duration) error { agent = append([]byte{}, content...); return nil }
	t.Cleanup(func() { startAgent = keyagent.Start })

	pass := []byte("correct horse battery staple")
	s, err := Protect(KindPassphrase, pass)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	content, err := decryptPassphrase(data, pass)
	if err != nil {
		t.Fatal(err)
	}
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	next := append([]byte(other.String()+"\n\n"+retiredMarker+"\n"), content...)

	if err := s.rewrite(next, pass); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := decryptPassphrase(data, pass); err != nil || string(back) != string(next) {
		t.Fatalf("the rewritten file must unlock with the same passphrase to the new content: %v", err)
	}
	state, err := RotationState()
	if err != nil || state.Current != other.Recipient().String() || len(state.Retired) != 1 || state.Retired[0] != id.Recipient {
		t.Fatalf("sidecar state = %+v, %v", state, err)
	}
	if string(agent) != string(next) {
		t.Fatal("the agent must be restarted with the rewritten identity")
	}
	if _, err := os.Stat(s.Path + ".rotate"); !os.IsNotExist(err) {
		t.Fatal("the temporary file must not remain")
	}
	if !strings.Contains(string(data), "age-encryption.org") && !strings.Contains(string(data), "AGE ENCRYPTED FILE") {
		t.Fatal("the key file must stay encrypted")
	}
}
