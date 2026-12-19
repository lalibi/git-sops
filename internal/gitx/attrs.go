package gitx

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// Attrs reads one attribute of working-tree paths through one git check-attr process, for code
// that asks about files one at a time and would otherwise start Git for each. The process
// starts on the first Get; Close stops it. It is not safe for concurrent use.
type Attrs struct {
	g      *Git
	name   string
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Reader
	stderr bytes.Buffer
	err    error
}

// Attrs returns a reader for the attribute name.
func (g *Git) Attrs(name string) *Attrs { return &Attrs{g: g, name: name} }

// Get returns the attribute of path, relative to the repository root: its value, or "set",
// "unset" or "unspecified".
func (a *Attrs) Get(path string) (string, error) {
	if strings.ContainsRune(path, 0) {
		return "", fmt.Errorf("invalid path %q", path)
	}
	if a.cmd == nil && a.err == nil {
		a.err = a.start()
	}
	if a.err != nil {
		return "", a.err
	}
	if _, err := io.WriteString(a.in, path+"\x00"); err != nil {
		a.err = a.failed(err)
		return "", a.err
	}
	// The answer is "<path>\0<attribute>\0<value>\0".
	var fields [3]string
	for i := range fields {
		field, err := a.out.ReadString(0)
		if err != nil {
			a.err = a.failed(err)
			return "", a.err
		}
		fields[i] = strings.TrimSuffix(field, "\x00")
	}
	if fields[0] != path || fields[1] != a.name {
		a.err = fmt.Errorf("unexpected %s attribute response from Git", a.name)
		return "", a.err
	}
	return fields[2], nil
}

func (a *Attrs) start() error {
	cmd := a.g.command("check-attr", "-z", "--stdin", a.name)
	cmd.Env = append(cmd.Environ(), "GIT_FLUSH=1") // answer each path at once, not when the pipe closes
	cmd.Stderr = &a.stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	a.cmd, a.in, a.out = cmd, in, bufio.NewReader(out)
	return nil
}

// failed ends a process whose pipe broke and reports its stderr. Waiting first also makes
// stderr safe to read.
func (a *Attrs) failed(err error) error {
	a.in.Close()
	a.cmd.Wait()
	a.cmd = nil
	if msg := strings.TrimSpace(a.stderr.String()); msg != "" {
		return fmt.Errorf("git check-attr failed: %s", msg)
	}
	return fmt.Errorf("git check-attr failed: %w", err)
}

// Close stops the process. A reader that was never used started none.
func (a *Attrs) Close() error {
	cmd, broken := a.cmd, a.err != nil
	a.cmd, a.err = nil, errors.New("git check-attr reader is closed")
	if cmd == nil {
		return nil
	}
	a.in.Close()
	if broken {
		cmd.Process.Kill() // out of step: it may be blocked writing an answer nobody reads
		cmd.Wait()
		return nil
	}
	return cmd.Wait()
}
