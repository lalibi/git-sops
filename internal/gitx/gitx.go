// Package gitx runs the git executable and exposes the few helpers git-sops needs.
package gitx

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// MinimumVersion is required for config-based hooks (hook.<name>.command).
var MinimumVersion = [3]int{2, 55, 0}

type Git struct {
	Exe string
	// Dir is the working directory for every invocation; empty means the current directory.
	Dir string
	// IndexFile selects a private index while a repository operation holds Git's index lock.
	IndexFile string
	// Env adds variables to the environment of every invocation.
	Env []string
}

type ExitError struct {
	Args   []string
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	msg := strings.TrimSpace(e.Stderr)
	if msg == "" {
		return fmt.Sprintf("git %s failed with exit code %d", strings.Join(e.Args, " "), e.Code)
	}
	return fmt.Sprintf("git %s failed: %s", strings.Join(e.Args, " "), msg)
}

func New(dir string) (*Git, error) {
	exe, err := exec.LookPath("git")
	if err != nil {
		return nil, errors.New("git was not found on PATH")
	}
	return &Git{Exe: exe, Dir: dir}, nil
}

func (g *Git) command(args ...string) *exec.Cmd {
	cmd := exec.Command(g.Exe, args...)
	cmd.Dir = g.Dir
	if len(g.Env) > 0 || g.IndexFile != "" {
		cmd.Env = append(os.Environ(), g.Env...)
	}
	if g.IndexFile != "" {
		cmd.Env = append(cmd.Env, "GIT_INDEX_FILE="+g.IndexFile)
	}
	return cmd
}

// Run executes git with optional stdin and returns raw stdout.
func (g *Git) Run(stdin []byte, args ...string) ([]byte, error) {
	cmd := g.command(args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			return stdout.Bytes(), &ExitError{Args: args, Code: exitErr.ExitCode(), Stderr: stderr.String()}
		}
		return nil, err
	}

	return stdout.Bytes(), nil
}

// Output runs git and returns trimmed stdout.
func (g *Git) Output(args ...string) (string, error) {
	out, err := g.Run(nil, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// Passthrough runs git with stdout/stderr attached to this process and returns its exit error, if any.
func (g *Git) Passthrough(args ...string) error {
	cmd := g.command(args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			return &ExitError{Args: args, Code: exitErr.ExitCode()}
		}
		return err
	}
	return nil
}

// Blob returns the content of the blob that spec names, such as ":path" or "HEAD:path".
func (g *Git) Blob(spec string) ([]byte, error) {
	return g.Run(nil, "cat-file", "blob", spec)
}

// GitPath returns the absolute path of name inside the Git directory, as git rev-parse --git-path resolves it.
func (g *Git) GitPath(name string) (string, error) {
	return g.Output("rev-parse", "--path-format=absolute", "--git-path", name)
}

// ZList runs git and splits its NUL-delimited stdout into entries.
func (g *Git) ZList(args ...string) ([]string, error) {
	out, err := g.Run(nil, args...)
	if err != nil {
		return nil, err
	}

	var result []string
	for part := range strings.SplitSeq(string(out), "\x00") {
		if part != "" {
			result = append(result, part)
		}
	}
	return result, nil
}

// TrackedFilterPaths returns paths whose effective filter in the index matches keep.
func (g *Git) TrackedFilterPaths(keep func(string) bool) ([]string, error) {
	files, err := g.ZList("ls-files", "-z")
	if err != nil {
		return nil, err
	}
	attrs, err := g.FilterAttributes(files, true)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, path := range files {
		if keep(attrs[path]) {
			paths = append(paths, path)
		}
	}
	return paths, nil
}

// FilterAttributes reads each path's effective filter in one Git call. Use the
// working attributes before git add and the cached attributes to audit an index.
func (g *Git) FilterAttributes(paths []string, cached bool) (map[string]string, error) {
	if cached {
		return g.Attribute("filter", paths, "--cached")
	}
	return g.Attribute("filter", paths)
}

// Attribute reads one attribute of each path in one Git call. source is empty for the working
// tree's .gitattributes, "--cached" for the index or "--source=<commit>" for a commit.
func (g *Git) Attribute(name string, paths []string, source ...string) (map[string]string, error) {
	if len(paths) == 0 {
		return map[string]string{}, nil
	}
	args := append(append([]string{"check-attr"}, source...), "-z", "--stdin", name)
	out, err := g.Run([]byte(strings.Join(paths, "\x00")+"\x00"), args...)
	if err != nil {
		return nil, err
	}
	fields := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	if len(fields) != 3*len(paths) {
		return nil, fmt.Errorf("incomplete %s attributes from Git", name)
	}
	attrs := make(map[string]string, len(paths))
	for i, path := range paths {
		if fields[i*3] != path || fields[i*3+1] != name {
			return nil, fmt.Errorf("unexpected %s attribute response from Git", name)
		}
		attrs[path] = fields[i*3+2]
	}
	return attrs, nil
}

var versionPattern = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)

func (g *Git) Version() ([3]int, error) {
	out, err := g.Output("--version")
	if err != nil {
		return [3]int{}, err
	}

	m := versionPattern.FindStringSubmatch(out)
	if m == nil {
		return [3]int{}, fmt.Errorf("could not parse git version from %q", out)
	}

	var v [3]int
	for i := range 3 {
		if m[i+1] != "" {
			v[i], _ = strconv.Atoi(m[i+1])
		}
	}
	return v, nil
}

func VersionAtLeast(have, want [3]int) bool {
	for i := range 3 {
		if have[i] != want[i] {
			return have[i] > want[i]
		}
	}
	return true
}

func FormatVersion(v [3]int) string {
	return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])
}

// Open finds git and the working-tree root containing path, and runs git there.
func Open(path string) (*Git, error) {
	g, err := New("")
	if err != nil {
		return nil, err
	}
	if g.Dir, err = ToplevelOf(g.Exe, path); err != nil {
		return nil, err
	}
	return g, nil
}

// toplevels remembers the roots ToplevelOf found in this process, by Git executable and
// absolute path: one command often opens the same repository from several places.
var toplevels sync.Map

// ToplevelOf resolves the working-tree root containing path.
func ToplevelOf(exe, path string) (string, error) {
	key := ""
	if abs, err := filepath.Abs(path); err == nil {
		key = exe + "\x00" + abs
		if root, ok := toplevels.Load(key); ok {
			return root.(string), nil
		}
	}
	root, err := toplevelOf(exe, path)
	if err == nil && key != "" {
		toplevels.Store(key, root)
	}
	return root, err
}

func toplevelOf(exe, path string) (string, error) {
	cmd := exec.Command(exe, "-C", path, "rev-parse", "--show-toplevel")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" && !strings.Contains(msg, "not a git repository") {
			return "", fmt.Errorf("'%s' is not inside a Git working tree: %s", path, msg)
		}
		return "", fmt.Errorf("'%s' is not inside a Git working tree", path)
	}
	return strings.TrimSpace(string(out)), nil
}
