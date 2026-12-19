package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lalibi/git-sops/internal/sealstate"
)

// sealedClone returns a fresh clone of a protected repository, joined with its default (sealed) state.
func sealedClone(t *testing.T, s *sandbox) (origin, clone string) {
	t.Helper()
	origin = protectedRepo(t, s)
	s.git(origin, "commit", "-m", "protect secrets")
	clone = filepath.Join(t.TempDir(), "clone")
	s.git(filepath.Dir(clone), "clone", origin, clone)
	s.mustGitSops(clone, "join")
	return origin, clone
}

func assertClean(t *testing.T, s *sandbox, dir, when string) {
	t.Helper()
	if st := s.git(dir, "status", "--porcelain"); strings.TrimSpace(st) != "" {
		t.Fatalf("worktree not clean %s:\n%s", when, st)
	}
}

func assertSealed(t *testing.T, dir string, sealed bool) {
	t.Helper()
	got := read(t, filepath.Join(dir, "secrets", "db.json"))
	if sealed == strings.Contains(got, "hunter2") || sealed != strings.Contains(got, "sops") {
		t.Fatalf("db.json sealed=%v expected, content:\n%s", sealed, got)
	}
}

func TestFreshCloneStaysSealedThroughPullsAndUnsealsOnRequest(t *testing.T) {
	s := newSandbox(t)
	origin, clone := sealedClone(t, s)
	assertSealed(t, clone, true)
	assertClean(t, s, clone, "after join")
	if out := s.mustGitSops(clone, "status"); !strings.Contains(out, "worktree is sealed") {
		t.Fatalf("status must report the sealed worktree:\n%s", out)
	}

	write(t, filepath.Join(origin, "secrets", "db.json"), `{"password": "rotated"}`+"\n")
	s.git(origin, "commit", "-qam", "rotate")
	s.git(clone, "pull", "-q", "--ff-only")
	if got := read(t, filepath.Join(clone, "secrets", "db.json")); strings.Contains(got, "rotated") {
		t.Fatal("a pull must keep a sealed worktree sealed")
	}
	assertClean(t, s, clone, "after pull")
	if out := s.mustGitSops(clone, "show", "secrets/db.json"); !strings.Contains(out, "rotated") {
		t.Fatalf("show must print the plaintext:\n%s", out)
	}
	if diff := s.git(clone, "log", "-p", "-1", "--", "secrets/db.json"); !strings.Contains(diff, "+\t\"password\": \"rotated\"") {
		t.Fatalf("diffs must still show plaintext:\n%s", diff)
	}

	s.mustGitSops(clone, "unseal")
	if got := read(t, filepath.Join(clone, "secrets", "token.txt")); got != textSecret {
		t.Fatalf("unsealed text = %q (byte-exact round trip expected)", got)
	}
	assertClean(t, s, clone, "after unseal")

	s.mustGitSops(clone, "seal")
	assertSealed(t, clone, true)
	assertClean(t, s, clone, "after seal")
}

func TestJoinUnsealAndExistingPlaintextCloneStayUnsealed(t *testing.T) {
	s := newSandbox(t)
	origin := protectedRepo(t, s)
	s.git(origin, "commit", "-m", "protect secrets")

	clone := filepath.Join(t.TempDir(), "clone")
	s.git(filepath.Dir(clone), "clone", origin, clone)
	s.mustGitSops(clone, "join", "--unseal")
	assertSealed(t, clone, false)
	assertClean(t, s, clone, "after join --unseal")

	// The repository that ran init holds plaintext and keeps it, but new worktrees default to sealed.
	assertSealed(t, origin, false)
	s.mustGitSops(origin, "join")
	assertSealed(t, origin, false)
	wt := filepath.Join(t.TempDir(), "wt")
	s.git(origin, "worktree", "add", "-q", wt)
	assertSealed(t, wt, true)
	assertClean(t, s, wt, "in a new worktree")
}

func TestSealEncryptsUncommittedChangesWithoutLosingThem(t *testing.T) {
	s := newSandbox(t)
	_, clone := sealedClone(t, s)
	s.mustGitSops(clone, "unseal")
	write(t, filepath.Join(clone, "secrets", "db.json"), `{"password": "local edit"}`+"\n")

	s.mustGitSops(clone, "seal")
	if got := read(t, filepath.Join(clone, "secrets", "db.json")); strings.Contains(got, "local edit") {
		t.Fatal("seal must encrypt the changed file")
	}
	if diff := s.git(clone, "diff"); !strings.Contains(diff, "local edit") {
		t.Fatalf("git diff must still show the uncommitted change:\n%s", diff)
	}
	s.git(clone, "commit", "-qam", "edit while sealed")
	assertClean(t, s, clone, "after committing sealed ciphertext")
	if blob := s.git(clone, "cat-file", "blob", "HEAD:secrets/db.json"); strings.Contains(blob, "local edit") || strings.Count(blob, "\"sops\"") != 1 {
		t.Fatalf("committed blob must be single-layer ciphertext:\n%s", blob)
	}
	if out := s.mustGitSops(clone, "show", "secrets/db.json"); !strings.Contains(out, "local edit") {
		t.Fatalf("show = %s", out)
	}
}

func TestSealTreatsReformattedPlaintextAsUnchanged(t *testing.T) {
	s := newSandbox(t)
	repo := protectedRepo(t, s)
	s.git(repo, "commit", "-qm", "protect secrets")
	// init leaves the plaintext as it was written; SOPS would write this JSON indented.
	staged := s.git(repo, "cat-file", "blob", ":secrets/db.json")
	assertCleanSeal := func(when string) {
		t.Helper()
		if got := read(t, filepath.Join(repo, "secrets", "db.json")); got != staged {
			t.Fatalf("%s: reformatted plaintext must get the staged ciphertext back, got:\n%s", when, got)
		}
		assertClean(t, s, repo, when)
	}

	if out := s.mustGitSops(repo, "seal"); strings.Contains(out, "uncommitted changes") {
		t.Fatalf("seal must not report formatting as a change:\n%s", out)
	}
	assertCleanSeal("after seal")

	// A timed seal must not mistake formatting for an edit and leave the file unsealed.
	s.mustGitSops(repo, "unseal")
	write(t, filepath.Join(repo, "secrets", "db.json"), jsonSecret)
	gitDir, err := sealstate.GitDir(repo)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(gitDir, "git-sops", "worktree.json"),
		`{"state":"unsealed","since":"2026-01-01T00:00:00Z","deadline":"2026-01-01T01:00:00Z"}`)
	if out := s.mustGitSops(repo, "status"); strings.Contains(out, "Left unsealed") {
		t.Fatalf("a timed seal must seal reformatted plaintext:\n%s", out)
	}
	assertCleanSeal("after a timed seal")
}

func TestCleanRejectsCiphertextForOtherRecipients(t *testing.T) {
	s := newSandbox(t)
	_, clone := sealedClone(t, s)

	// Ciphertext from another repository with another key, dropped into this worktree.
	other := s.as("mallory")
	foreign := protectedRepo(t, other)
	blob := other.git(foreign, "cat-file", "blob", ":secrets/db.json")
	write(t, filepath.Join(clone, "secrets", "db.json"), blob)

	r := s.run(clone, "git", "add", "secrets/db.json")
	if r.code == 0 || !strings.Contains(r.out, "other recipients") {
		t.Fatalf("foreign ciphertext must be rejected (code %d):\n%s", r.code, r.out)
	}
}

func TestRecipientChangeKeepsSealedFilesSealed(t *testing.T) {
	s := newSandbox(t)
	_, clone := sealedClone(t, s)
	bob := s.as("bob")
	bobRepo := t.TempDir()
	bob.git(bobRepo, "init", "-q")
	recipient := recipientIn(t, bob.gitSops(bobRepo, "join").out)

	s.mustGitSops(clone, "add-recipient", recipient, "--commit")
	assertSealed(t, clone, true)
	assertClean(t, s, clone, "after add-recipient")

	// Git re-cleans files whose timestamps match the index. A sealed copy still encrypted for
	// the previous recipients is the same content, not a change and not an error.
	old := s.git(clone, "cat-file", "blob", "HEAD~1:secrets/token.txt")
	write(t, filepath.Join(clone, "secrets", "token.txt"), old)
	staged := s.git(clone, "rev-parse", ":secrets/token.txt")
	s.git(clone, "add", "secrets/token.txt")
	if got := s.git(clone, "rev-parse", ":secrets/token.txt"); got != staged {
		t.Fatalf("old ciphertext of the same content must keep the staged blob: %s -> %s", staged, got)
	}
}

func TestTimedUnsealExpiresOnNextCommand(t *testing.T) {
	s := newSandbox(t)
	_, clone := sealedClone(t, s)
	s.mustGitSops(clone, "unseal")
	write(t, filepath.Join(clone, "secrets", "token.txt"), "edited, not committed\n")

	// Simulate a timer that never fired (reboot): the deadline has passed.
	gitDir, err := sealstate.GitDir(clone)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(gitDir, "git-sops", "worktree.json"),
		`{"state":"unsealed","since":"2026-01-01T00:00:00Z","deadline":"2026-01-01T01:00:00Z"}`)

	out := s.mustGitSops(clone, "status")
	if !strings.Contains(out, "timed unseal ended") {
		t.Fatalf("status must seal an expired worktree:\n%s", out)
	}
	assertSealed(t, clone, true)
	if got := read(t, filepath.Join(clone, "secrets", "token.txt")); got != "edited, not committed\n" {
		t.Fatalf("an automatic seal must leave changed files alone, got %q", got)
	}
}

func TestUnsealReminderAfterThreshold(t *testing.T) {
	s := newSandbox(t)
	_, clone := sealedClone(t, s)
	s.mustGitSops(clone, "unseal")
	gitDir, _ := sealstate.GitDir(clone)
	write(t, filepath.Join(gitDir, "git-sops", "worktree.json"), `{"state":"unsealed","since":"2026-01-01T00:00:00Z"}`)

	if out := s.mustGitSops(clone, "check"); !strings.Contains(out, "has been unsealed for") {
		t.Fatalf("check must remind:\n%s", out)
	}
	s.git(clone, "config", sealstate.ReminderKey, "0")
	if out := s.mustGitSops(clone, "check"); strings.Contains(out, "has been unsealed for") {
		t.Fatalf("a reminder of 0 disables it:\n%s", out)
	}
}

func TestEditUnsealsOneFileAndSealsItAgain(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is needed for the test editor")
	}
	s := newSandbox(t)
	_, clone := sealedClone(t, s)
	editor := `'` + filepath.ToSlash(sh) + `' -c 'sleep 2; printf "{\"password\": \"edited\"}\n" > "$0"'`
	s.env = append(s.env, "GIT_SOPS_EDITOR="+editor)

	s.mustGitSops(clone, "edit", filepath.Join("secrets", "db.json"))
	assertSealed(t, clone, true)
	if out := s.mustGitSops(clone, "show", "secrets/db.json"); !strings.Contains(out, "edited") {
		t.Fatalf("the edit must be kept:\n%s", out)
	}
	if got := read(t, filepath.Join(clone, "secrets", "token.txt")); strings.Contains(got, "plain text token") {
		t.Fatal("edit must not unseal other files")
	}
}

func TestBuildHookIsWrittenOnceAndNeverOverwritten(t *testing.T) {
	s := newSandbox(t)
	_, clone := sealedClone(t, s)
	s.mustGitSops(clone, "build-hook")
	path := filepath.Join(clone, "Directory.Build.targets")
	if got := read(t, path); !strings.Contains(got, "git-sops unseal --if-sealed") || !strings.Contains(got, "DesignTimeBuild") {
		t.Fatalf("unexpected build hook:\n%s", got)
	}
	write(t, path, "<Project />\n")
	if out := s.mustGitSops(clone, "build-hook"); !strings.Contains(out, "already exists") {
		t.Fatalf("an existing file must be reported:\n%s", out)
	}
	if got := read(t, path); got != "<Project />\n" {
		t.Fatal("an existing Directory.Build.targets must not be replaced")
	}

	// What the build runs: unseal a sealed worktree, then do nothing while unsealed.
	s.mustGitSops(clone, "unseal", "--if-sealed", "--quiet")
	assertSealed(t, clone, false)
	if out := s.mustGitSops(clone, "unseal", "--if-sealed", "--quiet"); strings.TrimSpace(out) != "" {
		t.Fatalf("the build hook must be silent when unsealed:\n%s", out)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestRunInjectsSecretsWithoutUnsealing(t *testing.T) {
	s := newSandbox(t)
	_, clone := sealedClone(t, s)
	write(t, filepath.Join(clone, "app.env"), "API_TOKEN=from-env-file\n")
	// Git runs alias commands through sh on every platform, so this prints the variables.
	show := []string{"git", "-c", "alias.vars=!echo \"password=$password token=$API_TOKEN\"", "vars"}
	out := s.mustGitSops(clone, append([]string{"run", "-f", "secrets/db.json", "-f", "app.env", "--"}, show...)...)
	if !strings.Contains(out, "password=hunter2 token=from-env-file") {
		t.Fatalf("run must pass decrypted values to the command:\n%s", out)
	}
	os.Remove(filepath.Join(clone, "app.env"))
	assertSealed(t, clone, true)
	assertClean(t, s, clone, "after run")

	r := s.gitSops(clone, "run", "-f", "secrets/db.json", "git", "-c", "alias.fail=!exit 7", "fail")
	if r.code != 7 {
		t.Fatalf("run must exit with the command's exit code, got %d:\n%s", r.code, r.out)
	}
	if r := s.gitSops(clone, "run", "-f", "secrets/token.txt", "git", "--version"); r.code == 0 || !strings.Contains(r.out, "no names") {
		t.Fatalf("a binary file must be refused (code %d):\n%s", r.code, r.out)
	}
}
