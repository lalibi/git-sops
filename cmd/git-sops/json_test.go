package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// jsonOf runs git-sops with --json and decodes standard output, which must hold nothing else.
func jsonOf(t *testing.T, s *sandbox, dir string, wantCode int, v any, args ...string) {
	t.Helper()
	cmd := exec.Command(binary, append(args, "--json")...)
	cmd.Dir = dir
	cmd.Env = append(append([]string{}, s.env...), "SOPS_AGE_KEY_FILE="+s.keyFile)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if code != wantCode {
		t.Fatalf("git-sops %v exited %d, want %d:\n%s\n%s", args, code, wantCode, stdout.String(), stderr.String())
	}
	raw := stdout.String()
	dec := json.NewDecoder(strings.NewReader(raw))
	var doc map[string]json.RawMessage
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("git-sops %v --json: %v\nstdout:\n%s", args, err, raw)
	}
	if rest := strings.TrimSpace(raw[dec.InputOffset():]); rest != "" {
		t.Fatalf("git-sops %v --json printed more than one document: %q", args, rest)
	}
	if version := string(doc["schema_version"]); version != "1" {
		t.Fatalf("git-sops %v --json schema_version = %q, want 1", args, version)
	}
	delete(doc, "schema_version")
	fields, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	strict := json.NewDecoder(bytes.NewReader(fields))
	strict.DisallowUnknownFields()
	if err := strict.Decode(v); err != nil {
		t.Fatalf("git-sops %v --json: %v\nstdout:\n%s", args, err, raw)
	}
	if stderr.Len() == 0 && args[0] != "access" {
		t.Errorf("git-sops %v --json must keep the human report on standard error", args)
	}
}

func TestJSONOutput(t *testing.T) {
	s := newSandbox(t)
	repo := protectedRepo(t, s)
	s.git(repo, "commit", "-m", "protect secrets")
	base := strings.TrimSpace(s.git(repo, "rev-parse", "HEAD"))

	var status struct {
		Root                       string
		Tracked, Protected, Issues int
		Worktree                   struct{ Sealed bool }
		Files                      []struct {
			Path      string
			Protected bool
			Index     string
			Problem   bool
		}
	}
	jsonOf(t, s, repo, 0, &status, "status")
	if status.Tracked != 5 || status.Protected != 2 || status.Issues != 0 || len(status.Files) != 5 {
		t.Fatalf("status = %+v", status)
	}
	for _, f := range status.Files {
		if f.Protected != strings.HasPrefix(f.Path, "secrets/") || f.Protected && f.Index != "encrypted" {
			t.Errorf("status file %+v", f)
		}
	}

	var check struct {
		OK, Warnings bool
		Repository   string
		Checks       []struct {
			Section, Status, Label, Value string
			Details                       []string
		}
	}
	jsonOf(t, s, repo, 0, &check, "check")
	if !check.OK || check.Repository == "" || len(check.Checks) < 5 {
		t.Fatalf("check = %+v", check)
	}

	key := recipientIn(t, s.mustGitSops(repo, "check"))
	var access struct {
		Managed    bool
		Files      int
		Recipients []struct {
			Recipient, Name string
			Groups          []string
			Files           int
		}
	}
	jsonOf(t, s, repo, 0, &access, "access")
	if !access.Managed || access.Files != 2 || len(access.Recipients) != 1 || access.Recipients[0].Recipient != key || access.Recipients[0].Files != 2 {
		t.Fatalf("access = %+v", access)
	}
	var one struct {
		Managed   bool
		Files     int
		Recipient struct {
			Recipient string
			Groups    []string
			Files     int
		}
		Rules      []struct{ Rule, Group string }
		Accessible []string `json:"accessible_files"`
	}
	jsonOf(t, s, repo, 0, &one, "access", key)
	if one.Recipient.Recipient != key || len(one.Accessible) != 2 || len(one.Rules) == 0 {
		t.Fatalf("access %s = %+v", key, one)
	}

	_, other := groupMember(t, s, "member")
	s.mustGitSops(repo, "add-recipient", other, "--name", "Member", "--commit")
	var review struct {
		Base, Head        string
		Changed           bool
		HandWritten       bool                                      `json:"hand_written_policy_changed"`
		RecipientsAdded   []struct{ Recipient, Name, Group string } `json:"recipients_added"`
		RecipientsRemoved []struct{ Recipient, Name, Group string } `json:"recipients_removed"`
		RulesAdded        []struct{ Rule, Group, From string }      `json:"rules_added"`
		RulesRemoved      []struct{ Rule, Group, From string }      `json:"rules_removed"`
		RulesReassigned   []struct{ Rule, Group, From string }      `json:"rules_reassigned"`
		Unprotected       []string                                  `json:"no_longer_protected"`
		Protected         []string                                  `json:"newly_protected"`
		Checked           int                                       `json:"versions_checked"`
		Plaintext         []struct{ Path, Blob string }
	}
	jsonOf(t, s, repo, 1, &review, "review", "--strict", base)
	if review.Base != base || !review.Changed || len(review.RecipientsAdded) != 1 || review.RecipientsAdded[0].Name != "Member" || review.Checked != 2 || review.Plaintext == nil || len(review.Plaintext) != 0 {
		t.Fatalf("review = %+v", review)
	}
}
