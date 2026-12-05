// Package keyagent keeps an unlocked age identity in memory for a limited time,
// so a passphrase is asked once per session instead of once per SOPS call.
//
// The agent listens on a Unix-domain socket (also supported on Windows 10+) in a
// directory only the current user can open. Any process running as that user can
// fetch the identity while the agent is unlocked: the agent protects the key at
// rest and limits its exposure in time, not against code running as the same user.
package keyagent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lalibi/git-sops/internal/proc"
)

// DefaultTTL is how long an unlocked identity stays available.
const DefaultTTL = 8 * time.Hour

// SocketEnv overrides the socket location (used by tests and for multiple profiles).
const SocketEnv = "GIT_SOPS_AGENT_SOCK"

// ErrNotRunning means no agent answered on the socket.
var ErrNotRunning = errors.New("the git-sops key agent is not running")

// SocketPath returns where the agent listens.
func SocketPath() (string, error) {
	if p := os.Getenv(SocketEnv); p != "" {
		return p, nil
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "git-sops", "agent", "agent.sock"), nil
}

type request struct {
	Op string `json:"op"`
}

type response struct {
	Identity string    `json:"identity,omitempty"`
	Expires  time.Time `json:"expires,omitzero"`
	Error    string    `json:"error,omitempty"`
}

// Serve listens until ttl elapses or a client sends lock. ready is called once the
// socket accepts connections. identity is cleared before Serve returns.
func Serve(identity []byte, ttl time.Duration, ready func()) error {
	defer clear(identity)

	path, err := SocketPath()
	if err != nil {
		return err
	}
	if err := mkdirPrivate(filepath.Dir(path)); err != nil {
		return err
	}
	if _, err := call(path, "status"); err == nil {
		return errors.New("an unlocked git-sops key agent is already running; run 'git-sops key lock' first")
	}
	// A socket left behind by a killed agent blocks Listen.
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	if err := restrictSocket(path); err != nil {
		ln.Close()
		return err
	}

	var (
		mu     sync.Mutex
		closed bool
	)
	expires := time.Now().Add(ttl)
	stop := func() {
		mu.Lock()
		defer mu.Unlock()
		if !closed {
			closed = true
			ln.Close()
		}
	}
	timer := time.AfterFunc(ttl, stop)
	defer timer.Stop()

	if ready != nil {
		ready()
	}

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			var req request
			if json.NewDecoder(conn).Decode(&req) != nil {
				return
			}
			var resp response
			mu.Lock()
			switch {
			case closed:
				resp.Error = "locked"
			case req.Op == "identity":
				resp.Identity, resp.Expires = string(identity), expires
			case req.Op == "status":
				resp.Expires = expires
			case req.Op == "lock":
			default:
				resp.Error = "unknown request"
			}
			mu.Unlock()
			json.NewEncoder(conn).Encode(resp)
			if req.Op == "lock" {
				stop()
			}
		}()
	}
	wg.Wait()
	return nil
}

func call(path, op string) (*response, error) {
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return nil, ErrNotRunning
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(conn).Encode(request{Op: op}); err != nil {
		return nil, err
	}
	var resp response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, ErrNotRunning
	}
	return &resp, nil
}

func do(op string) (*response, error) {
	path, err := SocketPath()
	if err != nil {
		return nil, err
	}
	return call(path, op)
}

// Identity returns the unlocked identity file content.
func Identity() ([]byte, error) {
	resp, err := do("identity")
	if err != nil {
		return nil, err
	}
	return []byte(resp.Identity), nil
}

// Status returns when the running agent locks itself.
func Status() (time.Time, error) {
	resp, err := do("status")
	if err != nil {
		return time.Time{}, err
	}
	return resp.Expires, nil
}

// Lock stops the agent. It returns ErrNotRunning when there was none.
func Lock() error {
	_, err := do("lock")
	return err
}

// Start launches `<this executable> key agent` in the background and hands it the identity
// over a pipe, so it never appears in a command line or a file.
func Start(identity []byte, ttl time.Duration) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "key", "agent", "--ttl", ttl.String())
	// Keep no handle on the caller's directory: Windows could not delete a worktree the agent sits in.
	if home, err := os.UserHomeDir(); err == nil {
		cmd.Dir = home
	}
	proc.Detach(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_, writeErr := stdin.Write(identity)
	if err := errors.Join(writeErr, stdin.Close()); err != nil {
		cmd.Process.Kill()
		return err
	}

	result := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		result <- strings.TrimSpace(line)
		io.Copy(io.Discard, stdout)
	}()
	select {
	case line := <-result:
		if line != "ok" {
			cmd.Wait()
			if line == "" {
				line = "the agent exited without a reason"
			}
			return fmt.Errorf("could not start the key agent: %s", line)
		}
	case <-time.After(15 * time.Second):
		cmd.Process.Kill()
		return errors.New("the key agent did not start within 15 seconds")
	}
	return cmd.Process.Release()
}
