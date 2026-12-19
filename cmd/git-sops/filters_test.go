package main

import (
	"strings"
	"testing"

	"github.com/lalibi/git-sops/internal/filter"
)

func TestCleanAnswersKnownPlaintextWithoutGitOrSops(t *testing.T) {
	k := filter.NewKnown()
	k.Add("secrets/db.json", []byte("plain"), []byte("staged cipher"))
	env, remove, err := k.Write()
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		t.Setenv(name, value)
	}
	// Neither Git nor SOPS can start: the hint alone must answer.
	t.Setenv("PATH", "")
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())

	out, err := new(filterSession).filter("clean", "secrets/db.json", []byte("plain"))
	if err != nil || string(out) != "staged cipher" {
		t.Fatalf("clean = %q, %v; want the staged blob from the hint", out, err)
	}
}
