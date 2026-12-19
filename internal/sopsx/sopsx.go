// Package sopsx locates, installs and drives the sops executable.
package sopsx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type Client struct {
	Exe string
	// Dir is the working directory; sops resolves .sops.yaml relative to it.
	Dir string
	// Keys supplies the environment for decrypting runs. Without it SOPS finds the key itself.
	Keys KeySource
}

// KeySource resolves the environment that gives SOPS the local private identity.
type KeySource interface {
	Environ() ([]string, error)
}

// KeyError means the private identity could not be made available (for example, it is locked).
// SOPS did not run, so the error says nothing about the ciphertext itself.
type KeyError struct{ Err error }

func (e *KeyError) Error() string { return e.Err.Error() }
func (e *KeyError) Unwrap() error { return e.Err }

type Types struct {
	Plain     string
	Encrypted string
}

// Formats lists the values the sops-format attribute accepts.
var Formats = []string{"json", "yaml", "dotenv", "ini", "binary"}

// FormatOf returns the format a sops-format attribute sets for path, or "" to use the extension.
// The command sets it once it knows the repository; nil means extensions only.
var FormatOf func(path string) string

// TypesFor maps a path to the SOPS input/output formats: the sops-format attribute when set,
// else the extension. Unknown extensions are handled as binary, which SOPS stores in its JSON
// envelope.
func TypesFor(path string) Types {
	format := ""
	if FormatOf != nil {
		format = FormatOf(path)
	}
	if format == "" {
		format = ByExtension(path)
	}
	if format == "binary" {
		return Types{"binary", "json"}
	}
	return Types{format, format}
}

// ByExtension returns the format SOPS would pick from the file name alone.
func ByExtension(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return "json"
	case ".yaml", ".yml":
		return "yaml"
	case ".env":
		return "dotenv"
	case ".ini":
		return "ini"
	default:
		return "binary"
	}
}

func (c *Client) run(stdin []byte, args ...string) ([]byte, error) {
	return c.runEnv(os.Environ(), stdin, args...)
}

// runWithKey is for commands that need the private identity. Only these unlock it.
func (c *Client) runWithKey(stdin []byte, args ...string) ([]byte, error) {
	env := os.Environ()
	if c.Keys != nil {
		var err error
		if env, err = c.Keys.Environ(); err != nil {
			return nil, &KeyError{Err: err}
		}
	}
	return c.runEnv(env, stdin, args...)
}

// TimeoutEnv overrides DefaultTimeout with a Go duration such as 30s or 10m ("0" disables it).
const TimeoutEnv = "GIT_SOPS_TIMEOUT"

// DefaultTimeout bounds one SOPS run. It leaves time for a hardware key's touch or PIN, but keeps
// a hung SOPS from freezing Git, and the IDE driving it, without a word.
const DefaultTimeout = 5 * time.Minute

func timeout() time.Duration {
	if v := os.Getenv(TimeoutEnv); v != "" {
		if v == "0" {
			return 0
		}
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return DefaultTimeout
}

func (c *Client) runEnv(env []string, stdin []byte, args ...string) ([]byte, error) {
	ctx := context.Background()
	limit := timeout()
	if limit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, c.Exe, args...)
	cmd.Dir = c.Dir
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Env = env
	// A plugin started by SOPS can keep the output pipes open after SOPS is killed.
	cmd.WaitDelay = 5 * time.Second

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("sops %s did not finish within %s and was stopped (waiting for a hardware key or a prompt?); set %s to allow longer",
				args[0], limit, TimeoutEnv)
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}

	return stdout.Bytes(), nil
}

func (c *Client) Encrypt(path string, plain []byte) ([]byte, error) {
	t := TypesFor(path)
	return c.run(plain,
		"encrypt",
		"--filename-override", path,
		"--input-type", t.Plain,
		"--output-type", t.Encrypted)
}

// Decrypt returns the plaintext of encrypted, which belongs to path. It decrypts the shapes it
// knows itself, as decryptNative describes, and starts SOPS for everything else.
func (c *Client) Decrypt(path string, encrypted []byte) ([]byte, error) {
	t := TypesFor(path)
	if plain, ok := c.decryptInProcess(t, encrypted); ok {
		return plain, nil
	}
	return c.runWithKey(encrypted,
		"decrypt",
		"--filename-override", path,
		"--input-type", t.Encrypted,
		"--output-type", t.Plain)
}

// LooksEncrypted is a cheap pre-check before IsEncrypted: every SOPS format carries a
// "sops" metadata section with a MAC.
func LooksEncrypted(blob []byte) bool {
	return bytes.Contains(blob, []byte("sops")) && bytes.Contains(blob, []byte("mac"))
}

// IsEncrypted reports whether blob carries SOPS metadata with a MAC, as `sops filestatus` does.
// Authenticating the MAC requires decryption. Files in the shapes SOPS writes are classified
// without starting SOPS; anything else is left to filestatus.
func (c *Client) IsEncrypted(path string, blob []byte) bool {
	format := TypesFor(path).Encrypted
	if encrypted, sure := nativeStatus(format, blob); sure {
		return encrypted
	}
	return c.fileStatus(format, path, blob)
}

// fileStatus runs `sops filestatus`, which only accepts a file argument.
func (c *Client) fileStatus(format, path string, blob []byte) bool {
	tmp, err := os.CreateTemp("", "sops-check-*"+filepath.Ext(path))
	if err != nil {
		return false
	}
	defer os.Remove(tmp.Name())

	_, writeErr := tmp.Write(blob)
	closeErr := tmp.Close()
	if writeErr != nil || closeErr != nil {
		return false
	}

	out, err := c.run(nil, "filestatus", "--input-type", format, tmp.Name())
	if err != nil {
		return false
	}

	var status struct {
		Encrypted bool `json:"encrypted"`
	}
	if json.Unmarshal(out, &status) != nil {
		return false
	}
	return status.Encrypted
}

func (c *Client) Version() (string, error) {
	out, err := c.run(nil, "--version", "--disable-version-check")
	if err != nil {
		return "", err
	}
	first, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return strings.TrimSuffix(first, " (latest)"), nil
}

// InstallDir is where Install places sops; Find also looks here so PATH edits are unnecessary.
func InstallDir() (string, error) {
	if runtime.GOOS == "windows" {
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			return "", errors.New("LOCALAPPDATA is not set")
		}
		return filepath.Join(base, "git-sops", "bin"), nil
	}

	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "git-sops", "bin"), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "git-sops", "bin"), nil
}

func exeName() string {
	if runtime.GOOS == "windows" {
		return "sops.exe"
	}
	return "sops"
}

// Find returns the sops executable from PATH or the git-sops install directory.
func Find() (string, error) {
	if p, err := exec.LookPath("sops"); err == nil {
		return p, nil
	}

	var candidates []string
	if dir, err := InstallDir(); err == nil {
		candidates = append(candidates, filepath.Join(dir, exeName()))
	}
	if runtime.GOOS == "windows" {
		if base := os.Getenv("LOCALAPPDATA"); base != "" {
			candidates = append(candidates, filepath.Join(base, "Programs", "SOPS", "sops.exe"))
		}
	}

	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}

	return "", errors.New("sops was not found; run 'git-sops install-sops' or install it with your package manager")
}

// decryptInProcess decrypts without starting SOPS when decryptNative can, with the identities
// SOPS would get. It reports false when SOPS must run, which then also reports any error.
func (c *Client) decryptInProcess(t Types, encrypted []byte) ([]byte, bool) {
	if os.Getenv(NativeDecryptEnv) == "0" {
		return nil, false
	}
	env := os.Environ()
	if c.Keys != nil {
		var err error
		if env, err = c.Keys.Environ(); err != nil {
			return nil, false
		}
	}
	plain, err := decryptNative(t, encrypted, env)
	return plain, err == nil
}
