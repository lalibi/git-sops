package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormatAttributeOverridesTheExtension(t *testing.T) {
	s := newSandbox(t)
	repo := protectedRepo(t, s)
	s.git(repo, "commit", "-m", "protect secrets")

	attrs := filepath.Join(repo, ".gitattributes")
	data, err := os.ReadFile(attrs)
	if err != nil {
		t.Fatal(err)
	}
	write(t, attrs, string(data)+"/.env.local sops-format=dotenv\n/odd.txt sops-format=toml\n")
	s.git(repo, "add", ".gitattributes")
	s.git(repo, "commit", "-m", "format override")

	write(t, filepath.Join(repo, ".env.local"), "API_TOKEN=abc\n")
	s.mustGitSops(repo, "protect", ".env.local", "--commit")
	blob := s.git(repo, "cat-file", "blob", "HEAD:.env.local")
	if !strings.Contains(blob, "API_TOKEN=ENC[") || !strings.Contains(blob, "sops_mac=") {
		t.Fatalf(".env.local must be encrypted as dotenv, not as a binary envelope:\n%s", blob)
	}
	if out := s.mustGitSops(repo, "status", "--protected"); !strings.Contains(out, ".env.local") || !strings.Contains(out, "All protected entries") {
		t.Fatalf("status must recognize the dotenv ciphertext:\n%s", out)
	}
	show := []string{"git", "-c", "alias.vars=!echo \"token=$API_TOKEN\"", "vars"}
	if out := s.mustGitSops(repo, append([]string{"run", "-f", ".env.local", "--"}, show...)...); !strings.Contains(out, "token=abc") {
		t.Fatalf("run must read the file as dotenv:\n%s", out)
	}

	clone := filepath.Join(t.TempDir(), "clone")
	s.git(filepath.Dir(clone), "clone", repo, clone)
	s.mustGitSops(clone, "join", "--unseal")
	if got := read(t, filepath.Join(clone, ".env.local")); got != "API_TOKEN=abc\n" {
		t.Fatalf("a fresh clone must decrypt the dotenv file: %q", got)
	}
}
