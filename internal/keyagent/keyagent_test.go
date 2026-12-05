package keyagent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Unix socket paths are limited to about 100 bytes, so avoid long t.TempDir names.
func shortSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "gsa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "a", "agent.sock")
	t.Setenv(SocketEnv, path)
	return path
}

func serve(t *testing.T, identity string, ttl time.Duration) chan error {
	t.Helper()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- Serve([]byte(identity), ttl, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("agent did not start: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("agent did not start")
	}
	return done
}

func TestAgentServesLocksAndRefusesSecondInstance(t *testing.T) {
	path := shortSocket(t)
	if _, err := Identity(); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("expected ErrNotRunning before start, got %v", err)
	}

	done := serve(t, "AGE-SECRET-KEY-TEST", time.Hour)
	got, err := Identity()
	if err != nil || string(got) != "AGE-SECRET-KEY-TEST" {
		t.Fatalf("identity = %q, %v", got, err)
	}
	if expires, err := Status(); err != nil || time.Until(expires) < 59*time.Minute {
		t.Fatalf("status = %v, %v", expires, err)
	}
	if err := Serve([]byte("other"), time.Hour, nil); err == nil {
		t.Fatal("a second agent must not replace a running one")
	}

	if err := Lock(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := Identity(); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("expected ErrNotRunning after lock, got %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket must be removed on exit: %v", err)
	}
}

func TestAgentExpires(t *testing.T) {
	shortSocket(t)
	done := serve(t, "AGE-SECRET-KEY-TEST", 300*time.Millisecond)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("agent did not stop after its TTL")
	}
	if err := Lock(); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("expected ErrNotRunning after expiry, got %v", err)
	}
}

func TestStaleSocketIsReplaced(t *testing.T) {
	path := shortSocket(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	done := serve(t, "AGE-SECRET-KEY-TEST", time.Hour)
	if err := Lock(); err != nil {
		t.Fatal(err)
	}
	<-done
}
