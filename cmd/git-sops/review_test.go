package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewReportsAccessChangesAndPlaintextInHistory(t *testing.T) {
	s := newSandbox(t)
	repo := protectedRepo(t, s)
	s.git(repo, "commit", "-m", "protect secrets")
	base := strings.TrimSpace(s.git(repo, "rev-parse", "HEAD"))

	if out := s.mustGitSops(repo, "review", base); !strings.Contains(out, "No change to recipients or protection") {
		t.Fatalf("an empty range must pass quietly:\n%s", out)
	}

	_, key := groupMember(t, s, "member")
	s.mustGitSops(repo, "add-recipient", key, "--name", "Member", "--commit")
	out := s.mustGitSops(repo, "review", base)
	if !strings.Contains(out, "Recipient added") || !strings.Contains(out, key+" (Member)") || !strings.Contains(out, "all encrypted") {
		t.Fatalf("review must list the new recipient and accept the re-encrypted files:\n%s", out)
	}
	if r := s.gitSops(repo, "review", "--strict", base); r.code != 1 || !strings.Contains(r.out, "--strict") {
		t.Fatalf("--strict must fail on an access change (code %d):\n%s", r.code, r.out)
	}

	// Bypass the filter and the hook to commit plaintext, then encrypt it again in a later commit.
	plainBase := strings.TrimSpace(s.git(repo, "rev-parse", "HEAD"))
	write(t, filepath.Join(repo, "leak.txt"), `{"password": "leaked"}`)
	leaked := strings.TrimSpace(s.git(repo, "hash-object", "-w", "--no-filters", "leak.txt"))
	s.git(repo, "update-index", "--cacheinfo", "100644,"+leaked+",secrets/db.json")
	s.git(repo, "commit", "--no-verify", "-m", "oops")
	s.git(repo, "add", "--renormalize", "secrets/db.json")
	s.git(repo, "commit", "-m", "encrypt again")

	r := s.gitSops(repo, "review", plainBase)
	if r.code != 1 || !strings.Contains(r.out, "secrets/db.json (blob "+leaked[:12]+")") {
		t.Fatalf("review must find plaintext that a later commit encrypted again (code %d):\n%s", r.code, r.out)
	}
}
