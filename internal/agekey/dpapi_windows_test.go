package agekey

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestUnprotectDropsVerifiedCopyBesidePlaintext(t *testing.T) {
	keyFile, _ := isolated(t)
	original, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Protect(KindDPAPI, nil); err != nil {
		t.Fatal(err)
	}
	if err := Unprotect(false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyFile + DPAPIExt); !os.IsNotExist(err) {
		t.Fatal("the protected copy must be removed")
	}
	if kept, err := os.ReadFile(keyFile); err != nil || !bytes.Equal(kept, original) {
		t.Fatal("the plaintext key must stay as it was")
	}

	// A copy holding another key is never removed: it may be the only copy of that key.
	if _, err := Protect(KindDPAPI, nil); err != nil {
		t.Fatal(err)
	}
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte(other.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Check the reason, so a copy that merely fails to unlock cannot pass for a detected mismatch.
	if err := Unprotect(false); err == nil || !strings.Contains(err.Error(), "holds a different identity") {
		t.Fatalf("Unprotect beside another key = %v, want a mismatch error", err)
	}
	s, err := ProtectedCopy()
	if err != nil || s == nil {
		t.Fatalf("the mismatched copy must survive: %v", err)
	}
	if content, _, err := s.Secret(false); err != nil || !bytes.Equal(content, original) {
		t.Fatalf("the surviving copy must still unlock to the original key: %v", err)
	}
}

func TestDPAPIProtectionUnlocksWithoutPrompt(t *testing.T) {
	keyFile, id := isolated(t)
	original, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Protect(KindDPAPI, nil); err != nil {
		t.Fatal(err)
	}
	if err := RemovePlaintext(false); err != nil {
		t.Fatalf("a DPAPI copy verifies without a prompt: %v", err)
	}
	loaded, err := Load()
	if err != nil || loaded.Kind != KindDPAPI || loaded.Recipient != id.Recipient {
		t.Fatalf("Load = %+v, %v", loaded, err)
	}
	blob, _ := os.ReadFile(keyFile + DPAPIExt)
	if strings.Contains(string(blob), "AGE-SECRET-KEY") {
		t.Fatal("the DPAPI blob must not contain the plaintext key")
	}
	env, err := (&Source{}).Environ()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, kv := range env {
		found = found || kv == "SOPS_AGE_KEY="+string(original)
	}
	if !found {
		t.Fatal("SOPS_AGE_KEY must carry the unwrapped identity")
	}

	if err := Unprotect(false); err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(keyFile)
	if err != nil || string(restored) != string(original) {
		t.Fatal("unprotect must restore the original key file")
	}
	if _, err := os.Stat(keyFile + DPAPIExt); !os.IsNotExist(err) {
		t.Fatal("unprotect must remove the protected copy")
	}
}

func TestRotateKeepsDPAPIProtectionAndTheRetiredKey(t *testing.T) {
	_, id := isolated(t)
	if _, err := Protect(KindDPAPI, nil); err != nil {
		t.Fatal(err)
	}
	if err := RemovePlaintext(false); err != nil {
		t.Fatal(err)
	}

	r, err := Rotate()
	if err != nil {
		t.Fatal(err)
	}
	if r.Current == id.Recipient || len(r.Retired) != 1 || r.Retired[0] != id.Recipient {
		t.Fatalf("rotation = %+v, previous key %s", r, id.Recipient)
	}
	if _, err := Rotate(); err != ErrRotationPending {
		t.Fatalf("a second rotation must wait for --finish, got %v", err)
	}
	s, err := Locate()
	if err != nil || s.Kind != KindDPAPI {
		t.Fatalf("the identity must stay DPAPI-protected: %+v %v", s, err)
	}
	if state, err := RotationState(); err != nil || state.Current != r.Current || len(state.Retired) != 1 {
		t.Fatalf("the sidecar must record the rotation without unlocking: %+v %v", state, err)
	}
	if loaded, err := Load(); err != nil || loaded.Recipient != r.Current {
		t.Fatalf("Load must return the new identity: %+v %v", loaded, err)
	}
	content, _, err := s.Secret(false)
	if err != nil || strings.Count(string(content), secretPrefix) != 2 {
		t.Fatalf("both identities must unlock: %v", err)
	}

	if err := FinishRotation(); err != nil {
		t.Fatal(err)
	}
	state, err := RotationState()
	if err != nil || state.Current != r.Current || len(state.Retired) != 0 {
		t.Fatalf("after --finish: %+v %v", state, err)
	}
	if content, _, err = s.Secret(false); err != nil || strings.Count(string(content), secretPrefix) != 1 {
		t.Fatalf("only the new identity must remain: %v", err)
	}
}
