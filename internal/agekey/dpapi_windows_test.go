package agekey

import (
	"os"
	"strings"
	"testing"
)

func TestUnprotectDropsVerifiedCopyBesidePlaintext(t *testing.T) {
	keyFile, _ := isolated(t)
	if _, err := Protect(KindDPAPI, nil); err != nil {
		t.Fatal(err)
	}
	if err := Unprotect(false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyFile + DPAPIExt); !os.IsNotExist(err) {
		t.Fatal("the protected copy must be removed")
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatal("the plaintext key must stay")
	}

	// A copy holding another key is never removed.
	if _, err := Protect(KindDPAPI, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte("AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Unprotect(false); err == nil {
		t.Fatal("a mismatched copy must not be removed")
	}
	if _, err := os.Stat(keyFile + DPAPIExt); err != nil {
		t.Fatal("the mismatched copy must survive")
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
