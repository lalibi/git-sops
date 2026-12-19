package main

import (
	"fmt"
	"path/filepath"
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

// A rebase rewrites the index after every commit it replays while one filter process serves it,
// so the filter must compare against what is staged now, not when it started.
func TestRebaseThroughOneFilterProcessLeavesNoChanges(t *testing.T) {
	s := newSandbox(t)
	repo := protectedRepo(t, s)
	s.git(repo, "commit", "-qm", "protect secrets")
	s.git(repo, "checkout", "-qb", "feature")
	for i := range 4 {
		write(t, filepath.Join(repo, "secrets", "db.json"), fmt.Sprintf("{\n\t\"password\": \"step%d\"\n}\n", i))
		write(t, filepath.Join(repo, "secrets", "token.txt"), fmt.Sprintf("token %d\n", i))
		s.git(repo, "commit", "-qam", fmt.Sprintf("step %d", i))
	}
	s.git(repo, "checkout", "-q", "main")
	write(t, filepath.Join(repo, "README.md"), "moved on\n")
	s.git(repo, "commit", "-qam", "main moves on")

	s.git(repo, "checkout", "-q", "feature")
	s.git(repo, "rebase", "main")
	assertClean(t, s, repo, "after the rebase")
	if got := read(t, filepath.Join(repo, "secrets", "db.json")); !strings.Contains(got, "step3") {
		t.Fatalf("db.json after the rebase:\n%s", got)
	}
	if got := s.git(repo, "log", "--format=%s", "main..feature"); strings.Count(got, "step") != 4 {
		t.Fatalf("the rebase must keep all four commits:\n%s", got)
	}
}
