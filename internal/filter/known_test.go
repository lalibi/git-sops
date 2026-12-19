package filter

import (
	"strings"
	"testing"
)

func TestKnownHintsReachTheCleanFilterThroughTheEnvironment(t *testing.T) {
	k := NewKnown()
	k.Add("secrets/a.json", []byte("plain a"), []byte("cipher a"))
	k.Add("secrets/b.json", []byte("plain b"), []byte("cipher b"))
	env, remove, err := k.Write()
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		t.Setenv(name, value)
	}

	loaded := LoadKnown()
	if blob, ok := loaded.Lookup("secrets/a.json", []byte("plain a")); !ok || string(blob) != "cipher a" {
		t.Fatalf("Lookup(a) = %q, %v", blob, ok)
	}
	for _, miss := range []struct{ path, input string }{
		{"secrets/a.json", "plain a, edited"}, // changed since the hint was written
		{"secrets/a.json", "plain b"},         // another file's plaintext
		{"secrets/c.json", "plain a"},         // no hint for this path
	} {
		if _, ok := loaded.Lookup(miss.path, []byte(miss.input)); ok {
			t.Errorf("Lookup(%s, %q) must miss", miss.path, miss.input)
		}
	}

	t.Setenv(KnownKeyEnv, strings.Repeat("00", 32))
	if _, ok := LoadKnown().Lookup("secrets/a.json", []byte("plain a")); ok {
		t.Error("hints must not apply under another key")
	}
}

func TestKnownWithoutHintsMissesEverything(t *testing.T) {
	t.Setenv(KnownEnv, "")
	if _, ok := LoadKnown().Lookup("a", nil); ok {
		t.Error("an empty set must miss")
	}
	t.Setenv(KnownEnv, "does-not-exist")
	t.Setenv(KnownKeyEnv, strings.Repeat("ab", 32))
	if _, ok := LoadKnown().Lookup("a", nil); ok {
		t.Error("an unreadable hint file must miss")
	}
}
