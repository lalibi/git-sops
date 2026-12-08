package main

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

func TestSealRefusesToSwitchMethodSilently(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("uses DPAPI")
	}
	s := newSandbox(t)
	withAgentSocket(t, s)
	dir := t.TempDir()
	s.mustGitSops(dir, "key", "status") // no identity yet
	if _, err := os.Stat(s.keyFile); err == nil {
		t.Fatal("status must not create a key")
	}
	repo := t.TempDir()
	s.git(repo, "init", "-q")
	write(t, filepath.Join(repo, "secrets", "a.yaml"), "pw: x\n")
	s.mustGitSops(repo, "init", "--protect", "secrets/")

	s.mustGitSops(repo, "key", "seal", "--method", "dpapi") // keeps the plaintext (no terminal)
	r := s.gitSops(repo, "key", "seal", "--method", "passphrase")
	if r.code == 0 || !strings.Contains(r.out, "already protected with dpapi") || !strings.Contains(r.out, "key unseal") {
		t.Fatalf("switching methods must be refused with guidance (code %d):\n%s", r.code, r.out)
	}
	// Without an explicit --method, a rerun just continues with the existing copy (through the former name).
	if r := s.gitSops(repo, "key", "protect"); r.code != 0 {
		t.Fatalf("rerun without --method:\n%s", r.out)
	}
	s.mustGitSops(repo, "key", "unseal")
	if _, err := os.Stat(s.keyFile + agekey.DPAPIExt); !os.IsNotExist(err) {
		t.Fatal("unseal must remove the DPAPI copy kept beside the plaintext key")
	}
	if _, err := os.Stat(s.keyFile); err != nil {
		t.Fatal("the plaintext key must remain")
	}
}

func TestKeyProtectNamesRemainHiddenAliases(t *testing.T) {
	s := newSandbox(t)
	help := s.mustGitSops(t.TempDir(), "key", "--help")
	if !strings.Contains(help, "seal") || !strings.Contains(help, "unseal") || strings.Contains(help, "protect ") {
		t.Fatalf("key help must list seal and unseal, not the former names:\n%s", help)
	}
	for _, name := range []string{"protect", "unprotect"} {
		r := s.gitSops(t.TempDir(), "key", name, "--help")
		if r.code != 0 || !strings.Contains(r.out, "git-sops key "+name) {
			t.Fatalf("key %s must still work (code %d):\n%s", name, r.code, r.out)
		}
	}
}

func TestKeyRotateReplacesTheIdentityAcrossRepositories(t *testing.T) {
	s := newSandbox(t)
	first := protectedRepo(t, s)
	s.git(first, "commit", "-m", "protect secrets")
	second := protectedRepo(t, s)
	s.git(second, "commit", "-m", "protect secrets")
	old := recipientIn(t, s.mustGitSops(first, "check"))

	out := s.mustGitSops(first, "key", "rotate", "--commit")
	if !strings.Contains(out, "New identity") || !strings.Contains(out, "Rotation in progress") {
		t.Fatalf("rotate must report the new identity and the next steps:\n%s", out)
	}
	status := s.mustGitSops(first, "key", "status")
	if !strings.Contains(status, "Retired") || !strings.Contains(status, old) {
		t.Fatalf("key status must show the retired key:\n%s", status)
	}
	policy := read(t, filepath.Join(first, ".sops.yaml"))
	if strings.Contains(policy, old) {
		t.Fatalf("the first repository still lists the old key:\n%s", policy)
	}
	if blob := s.git(first, "cat-file", "blob", "HEAD:secrets/db.json"); strings.Contains(blob, old) {
		t.Fatal("the committed ciphertext is still encrypted for the old key")
	}
	if r := s.gitSops(first, "key", "rotate"); r.code != 0 || !strings.Contains(r.out, "does not list the retired key") {
		t.Fatalf("a second run in the same repository must change nothing (code %d):\n%s", r.code, r.out)
	}

	// The second repository is still encrypted for the old key alone, and still decrypts.
	if got := s.mustGitSops(second, "show", "secrets/db.json"); !strings.Contains(got, "hunter2") {
		t.Fatalf("the retired key must still decrypt repositories not yet rotated:\n%s", got)
	}
	if r := s.gitSops(second, "key", "rotate", "--finish", "--yes"); r.code == 0 || !strings.Contains(r.out, "still lists the retired key") {
		t.Fatalf("--finish must refuse while this repository lists the retired key (code %d):\n%s", r.code, r.out)
	}
	if out := s.mustGitSops(second, "key", "rotate", "--commit"); !strings.Contains(out, "Continuing the rotation") {
		t.Fatalf("rotate in another repository must reuse the new identity:\n%s", out)
	}
	s.mustGitSops(second, "key", "rotate", "--finish", "--yes")

	key, err := os.ReadFile(s.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(key), "AGE-SECRET-KEY-"); n != 1 || strings.Contains(string(key), "retired") {
		t.Fatalf("--finish must leave exactly the new identity (%d found):\n%s", n, key)
	}
	for _, repo := range []string{first, second} {
		if got := s.mustGitSops(repo, "show", "secrets/db.json"); !strings.Contains(got, "hunter2") {
			t.Fatalf("%s must decrypt with the new identity alone:\n%s", repo, got)
		}
	}
}
