package gitx

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

// ErrMissing means an object name such as ":path" or "HEAD:path" names no object.
var ErrMissing = errors.New("no such object")

// Blobs reads blobs through one git cat-file process, for loops that would otherwise start a
// Git process per file. The process starts on the first Read and reads the index once, so use
// it only while the index does not change. Close stops it.
type Blobs struct {
	g      *Git
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Reader
	stderr bytes.Buffer
	err    error
}

// Blobs returns a reader for the blobs of g's repository.
func (g *Git) Blobs() *Blobs { return &Blobs{g: g} }

// Read returns the content of the blob that spec names. The error wraps ErrMissing when spec
// names no object.
func (b *Blobs) Read(spec string) ([]byte, error) {
	if strings.ContainsRune(spec, 0) {
		return nil, fmt.Errorf("invalid object name %q", spec)
	}
	if b.cmd == nil && b.err == nil {
		b.err = b.start()
	}
	if b.err != nil {
		return nil, b.err
	}
	data, kind, err := b.next(spec)
	if err != nil {
		if !errors.Is(err, ErrMissing) {
			b.err = err // the stream is out of step: fail every later read
		}
		return nil, err
	}
	if kind != "blob" {
		return nil, fmt.Errorf("%s is a %s, not a file", spec, kind)
	}
	return data, nil
}

func (b *Blobs) start() error {
	cmd := b.g.command("cat-file", "--batch", "-Z")
	cmd.Stderr = &b.stderr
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
	b.cmd, b.in, b.out = cmd, in, bufio.NewReader(out)
	return nil
}

// next sends one request and reads its answer: "<oid> <type> <size>\0<content>\0", or
// "<spec> missing\0".
func (b *Blobs) next(spec string) (data []byte, kind string, err error) {
	if _, err := io.WriteString(b.in, spec+"\x00"); err != nil {
		return nil, "", b.failed(err)
	}
	header, err := b.out.ReadString(0)
	if err != nil {
		return nil, "", b.failed(err)
	}
	header = strings.TrimSuffix(header, "\x00")
	if strings.HasSuffix(header, " missing") || strings.HasSuffix(header, " ambiguous") {
		return nil, "", fmt.Errorf("%s: %w", spec, ErrMissing)
	}
	fields := strings.Fields(header)
	if len(fields) != 3 {
		return nil, "", fmt.Errorf("unexpected git cat-file response %q", header)
	}
	size, err := strconv.Atoi(fields[2])
	if err != nil || size < 0 {
		return nil, "", fmt.Errorf("unexpected git cat-file response %q", header)
	}
	data = make([]byte, size+1)
	if _, err := io.ReadFull(b.out, data); err != nil {
		return nil, "", b.failed(err)
	}
	if data[size] != 0 {
		return nil, "", errors.New("git cat-file response is out of step")
	}
	return data[:size], fields[1], nil
}

// failed ends a process whose pipe broke, which means it exited or is about to, and reports
// its stderr. Waiting first also makes stderr safe to read.
func (b *Blobs) failed(err error) error {
	b.in.Close()
	b.cmd.Wait()
	b.cmd = nil
	if msg := strings.TrimSpace(b.stderr.String()); msg != "" {
		return fmt.Errorf("git cat-file failed: %s", msg)
	}
	return fmt.Errorf("git cat-file failed: %w", err)
}

// Close stops the process. A reader that was never used started none.
func (b *Blobs) Close() error {
	cmd, broken := b.cmd, b.err != nil
	b.cmd, b.err = nil, errors.New("git cat-file reader is closed")
	if cmd == nil {
		return nil
	}
	b.in.Close()
	if broken {
		cmd.Process.Kill() // out of step: it may be blocked writing an answer nobody reads
		cmd.Wait()
		return nil
	}
	return cmd.Wait()
}
