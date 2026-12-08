// Package sealstate records whether a worktree keeps protected files sealed (SOPS ciphertext on disk)
// or unsealed (plaintext, the classic transparent mode).
//
// The state belongs to one worktree and lives in its own Git directory
// (<git-dir>/git-sops/worktree.json), so linked worktrees choose independently. A worktree
// without a recorded state follows the repository setting git-sops.worktreeDefault; without
// that setting it is unsealed, which keeps clones set up by earlier versions unchanged.
package sealstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lalibi/git-sops/internal/gitx"
)

const (
	// DefaultKey is the repository-wide Git config key for worktrees without a recorded state.
	DefaultKey = "git-sops.worktreeDefault"
	// ReminderKey sets how long a worktree may stay unsealed before reminders start ("0" disables).
	ReminderKey = "git-sops.unsealReminder"

	Sealed   = "sealed"
	Unsealed = "unsealed"

	// DefaultReminder applies when ReminderKey is unset.
	DefaultReminder = 24 * time.Hour
)

// State is the seal state of one worktree.
type State struct {
	Mode     string    `json:"state"`
	Since    time.Time `json:"since,omitzero"`
	Deadline time.Time `json:"deadline,omitzero"`

	// Recorded reports that the state came from the worktree's own file rather than the default.
	Recorded bool `json:"-"`
}

func (s State) Sealed() bool { return s.Mode == Sealed }

// GitDir returns the Git directory of the worktree whose top level is root. It reads .git
// directly, because filters call this once per file; other layouts fall back to Git.
func GitDir(root string) (string, error) {
	if os.Getenv("GIT_DIR") == "" {
		dotgit := filepath.Join(root, ".git")
		if info, err := os.Stat(dotgit); err == nil {
			if info.IsDir() {
				return dotgit, nil
			}
			data, err := os.ReadFile(dotgit)
			if err == nil {
				if dir, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:"); ok {
					dir = filepath.FromSlash(strings.TrimSpace(dir))
					if !filepath.IsAbs(dir) {
						dir = filepath.Join(root, dir)
					}
					return dir, nil
				}
			}
		}
	}
	g, err := gitx.New(root)
	if err != nil {
		return "", err
	}
	return g.Output("rev-parse", "--absolute-git-dir")
}

func stateFile(root string) (string, error) {
	dir, err := GitDir(root)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "git-sops", "worktree.json"), nil
}

// Load returns the worktree's state, falling back to the repository default.
func Load(root string) (State, error) {
	path, err := stateFile(root)
	if err != nil {
		return State{}, err
	}
	data, err := os.ReadFile(path)
	if err == nil {
		var s State
		if err := json.Unmarshal(data, &s); err != nil {
			return State{}, fmt.Errorf("invalid git-sops worktree state in %s: %w", path, err)
		}
		if s.Mode != Sealed && s.Mode != Unsealed {
			return State{}, fmt.Errorf("invalid git-sops worktree state %q in %s", s.Mode, path)
		}
		s.Recorded = true
		return s, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return State{}, err
	}
	mode, _, err := Default(root)
	return State{Mode: mode}, err
}

// Save records the worktree's state.
func Save(root string, s State) error {
	path, err := stateFile(root)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Default returns the state for worktrees without their own record, and whether it is configured.
func Default(root string) (mode string, configured bool, err error) {
	g, err := gitx.New(root)
	if err != nil {
		return "", false, err
	}
	value, err := g.Output("config", "--get", DefaultKey)
	if err != nil {
		return Unsealed, false, nil // exit code 1: not set
	}
	switch value {
	case Sealed, Unsealed:
		return value, true, nil
	}
	return "", false, fmt.Errorf("invalid %s %q (expected sealed or unsealed)", DefaultKey, value)
}

// SetDefaultIfUnset makes new worktrees and fresh joins of this repository start sealed.
// It reports whether it changed anything.
func SetDefaultIfUnset(g *gitx.Git, mode string) (bool, error) {
	if _, err := g.Output("config", "--get", DefaultKey); err == nil {
		return false, nil
	}
	_, err := g.Run(nil, "config", "--local", DefaultKey, mode)
	return err == nil, err
}

// Reminder returns how long a worktree may stay unsealed before git-sops reminds about it; 0 disables.
func Reminder(g *gitx.Git) time.Duration {
	value, err := g.Output("config", "--get", ReminderKey)
	if err != nil {
		return DefaultReminder
	}
	if value == "0" {
		return 0
	}
	if d, err := time.ParseDuration(value); err == nil && d > 0 {
		return d
	}
	return DefaultReminder
}

// Lock serializes seal and unseal in one worktree (a build may start several at once).
func Lock(root string) (unlock func(), err error) {
	dir, err := GitDir(root)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "git-sops", "seal.lock")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			return holdLock(path), nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		// A lock left by a killed process must not block forever. A live holder keeps it fresh.
		if info, err := os.Stat(path); err == nil && time.Since(info.ModTime()) > staleLock {
			os.Remove(path)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("another git-sops seal or unseal is running in this worktree (%s)", path)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// staleLock is how old an untouched lock must be before another process may take it over.
const staleLock = 5 * time.Minute

// holdLock refreshes the lock's modification time while it is held, so a seal that runs longer
// than staleLock is never mistaken for a dead one. The returned function releases the lock.
func holdLock(path string) (unlock func()) {
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(staleLock / 5)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case now := <-ticker.C:
				os.Chtimes(path, now, now)
			}
		}
	}()
	return func() {
		close(done)
		<-stopped
		os.Remove(path)
	}
}
