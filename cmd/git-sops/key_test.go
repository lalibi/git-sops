package main

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lalibi/git-sops/internal/agekey"
	"github.com/lalibi/git-sops/internal/keyagent"
)

// withAgentSocket gives the sandbox its own short agent socket path.
func withAgentSocket(t *testing.T, s *sandbox) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "gsa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	s.env = append(s.env, keyagent.SocketEnv+"="+sock)
	return sock
}

// startAgent does what 'git-sops key unlock' does after reading the passphrase.
func startAgent(t *testing.T, s *sandbox, identity []byte) {
	t.Helper()
	cmd := exec.Command(binary, "key", "agent", "--ttl", "5m")
	cmd.Env = append(append([]string{}, s.env...), "SOPS_AGE_KEY_FILE="+s.keyFile)
	cmd.Stdin = strings.NewReader(string(identity))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		lock := exec.Command(binary, "key", "lock")
		lock.Env = cmd.Env
		lock.Run()
		cmd.Wait()
	})
	line := make(chan string, 1)
	go func() { l, _ := bufio.NewReader(out).ReadString('\n'); line <- strings.TrimSpace(l) }()
	select {
	case l := <-line:
		if l != "ok" {
			t.Fatalf("agent did not start: %q", l)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("agent did not start")
	}
}

func TestPassphraseProtectedIdentityUnlocksThroughAgent(t *testing.T) {
	s := newSandbox(t)
	sock := withAgentSocket(t, s)
	repo := t.TempDir()
	s.git(repo, "init", "-q")
	secret := filepath.Join(repo, "secrets", "app.env")
	write(t, secret, "PASSWORD=hunter2\n")
	s.mustGitSops(repo, "init", "--protect", "secrets/", "--commit")

	t.Setenv("SOPS_AGE_KEY_FILE", s.keyFile)
	t.Setenv("SOPS_AGE_KEY", "")
	t.Setenv(keyagent.SocketEnv, sock)
	identity, err := os.ReadFile(s.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agekey.Protect(agekey.KindPassphrase, []byte("correct horse battery staple")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.keyFile); err != nil {
		t.Fatal(err)
	}

	// Locked and without a terminal: fail fast with guidance instead of letting SOPS wait for a passphrase.
	if err := os.Remove(secret); err != nil {
		t.Fatal(err)
	}
	r := s.run(repo, "git", "checkout", "--", "secrets/app.env")
	if r.code == 0 || !strings.Contains(r.out, "git-sops key unlock") {
		t.Fatalf("locked checkout must fail with unlock guidance (code %d):\n%s", r.code, r.out)
	}
	if out := s.mustGitSops(repo, "check"); !strings.Contains(out, "passphrase, locked") {
		t.Fatalf("check must report the locked identity:\n%s", out)
	}
	if out := s.mustGitSops(repo, "key", "status"); !strings.Contains(out, "passphrase") {
		t.Fatalf("key status:\n%s", out)
	}

	startAgent(t, s, identity)
	s.git(repo, "checkout", "--", "secrets/app.env")
	if got := read(t, secret); got != "PASSWORD=hunter2\n" {
		t.Fatalf("decrypted = %q", got)
	}
	write(t, secret, "PASSWORD=changed\n")
	s.git(repo, "add", "secrets/app.env")
	s.git(repo, "commit", "-qm", "rotate")
	if blob := s.git(repo, "cat-file", "blob", "HEAD:secrets/app.env"); strings.Contains(blob, "changed") {
		t.Fatal("committed blob must be ciphertext")
	}
	if st := s.git(repo, "status", "--porcelain"); st != "" {
		t.Fatalf("worktree must be clean after commit:\n%s", st)
	}
	if out := s.mustGitSops(repo, "check"); !strings.Contains(out, "unlocked until") {
		t.Fatalf("check must report the unlocked identity:\n%s", out)
	}

	s.mustGitSops(repo, "key", "lock")
	if err := os.Remove(secret); err != nil {
		t.Fatal(err)
	}
	if r := s.run(repo, "git", "checkout", "--", "secrets/app.env"); r.code == 0 {
		t.Fatal("checkout must fail again after lock")
	}
}

func TestPlainSopsUsesUnlockedIdentityThroughKeyCmd(t *testing.T) {
	sops, err := exec.LookPath("sops")
	if err != nil {
		t.Skip("sops must be on PATH to exercise SOPS_AGE_KEY_CMD")
	}
	s := newSandbox(t)
	sock := withAgentSocket(t, s)
	repo := t.TempDir()
	s.git(repo, "init", "-q")
	write(t, filepath.Join(repo, "secrets", "a.yaml"), "pw: hunter2\n")
	s.mustGitSops(repo, "init", "--protect", "secrets/", "--commit")
	blob := filepath.Join(t.TempDir(), "a.yaml")
	write(t, blob, s.git(repo, "cat-file", "blob", "HEAD:secrets/a.yaml"))

	t.Setenv("SOPS_AGE_KEY_FILE", s.keyFile)
	t.Setenv("SOPS_AGE_KEY", "")
	t.Setenv(keyagent.SocketEnv, sock)
	identity, _ := os.ReadFile(s.keyFile)
	if _, err := agekey.Protect(agekey.KindPassphrase, []byte("correct horse battery staple")); err != nil {
		t.Fatal(err)
	}
	os.Remove(s.keyFile)
	startAgent(t, s, identity)

	// SOPS splits the command like a shell: quote the path and use forward slashes.
	cmd := exec.Command(sops, "decrypt", blob)
	cmd.Env = append(append([]string{}, s.env...), "SOPS_AGE_KEY_FILE="+s.keyFile,
		`SOPS_AGE_KEY_CMD="`+filepath.ToSlash(binary)+`" key emit`)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "hunter2") {
		t.Fatalf("sops with SOPS_AGE_KEY_CMD: %v\n%s", err, out)
	}
}
