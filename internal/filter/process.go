package filter

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Git's long-running filter protocol (gitattributes(5), "Long Running Filter Process"): Git
// starts one filter process per command and sends it every file, instead of starting a clean
// or smudge process per file.

const (
	maxPacketData = 65516
	flushPacket   = "0000"
)

// errFlush marks the flush packet that ends a list or a content stream.
var errFlush = errors.New("flush packet")

// Handler filters one file. command is "clean" or "smudge"; path is relative to the worktree root.
type Handler func(command, path string, input []byte) ([]byte, error)

// Serve answers Git's handshake and then filters files until Git closes the pipe. A failing
// file is reported to Git as status=error, so Git fails that file and the process keeps serving.
// report receives those failures for the user.
func Serve(r io.Reader, w io.Writer, handle Handler, report func(path string, err error)) error {
	in := bufio.NewReader(r)
	out := bufio.NewWriter(w)

	hello, err := readList(in)
	if err != nil {
		return fmt.Errorf("filter handshake: %w", err)
	}
	if len(hello) == 0 || hello[0] != "git-filter-client" || !slices.Contains(hello[1:], "version=2") {
		return fmt.Errorf("filter handshake: unsupported client %q", hello)
	}
	if err := writeList(out, "git-filter-server", "version=2"); err != nil {
		return err
	}
	offered, err := readList(in)
	if err != nil {
		return fmt.Errorf("filter handshake: %w", err)
	}
	var capabilities []string
	for _, c := range []string{"capability=clean", "capability=smudge"} {
		if slices.Contains(offered, c) {
			capabilities = append(capabilities, c)
		}
	}
	if err := writeList(out, capabilities...); err != nil {
		return err
	}

	for {
		header, err := readList(in)
		if errors.Is(err, io.EOF) {
			return nil // Git is done
		}
		if err != nil {
			return err
		}
		var command, path string
		for _, line := range header {
			if v, ok := strings.CutPrefix(line, "command="); ok {
				command = v
			} else if v, ok := strings.CutPrefix(line, "pathname="); ok {
				path = v
			}
		}
		input, err := readContent(in)
		if err != nil {
			return err
		}
		if command != "clean" && command != "smudge" {
			if err := writeList(out, "status=error"); err != nil {
				return err
			}
			continue
		}

		output, err := safely(handle, command, path, input)
		if err != nil {
			report(path, err)
			if err := writeList(out, "status=error"); err != nil {
				return err
			}
			continue
		}
		if err := writeList(out, "status=success"); err != nil {
			return err
		}
		if err := writeContent(out, output); err != nil {
			return err
		}
		// An empty trailing list keeps status=success.
		if err := writeList(out); err != nil {
			return err
		}
	}
}

func safely(handle Handler, command, path string, input []byte) (out []byte, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("internal error while filtering: %v", p)
		}
	}()
	return handle(command, path, input)
}

// readPacket returns one packet's payload, errFlush for a flush packet, or io.EOF at a clean end.
func readPacket(r *bufio.Reader) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, errors.New("truncated packet header from Git")
		}
		return nil, err
	}
	size, err := strconv.ParseUint(string(head[:]), 16, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid packet header %q from Git", head)
	}
	if size == 0 {
		return nil, errFlush
	}
	if size <= 4 {
		return nil, fmt.Errorf("unsupported packet %q from Git", head)
	}
	data := make([]byte, size-4)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, errors.New("truncated packet from Git")
	}
	return data, nil
}

// readList reads text packets up to a flush. io.EOF is returned only before the first packet.
func readList(r *bufio.Reader) ([]string, error) {
	var lines []string
	for {
		data, err := readPacket(r)
		if errors.Is(err, errFlush) {
			return lines, nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(lines) > 0 {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		lines = append(lines, strings.TrimSuffix(string(data), "\n"))
	}
}

func readContent(r *bufio.Reader) ([]byte, error) {
	var content []byte
	for {
		data, err := readPacket(r)
		if errors.Is(err, errFlush) {
			return content, nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		content = append(content, data...)
	}
}

func writePacket(w *bufio.Writer, data []byte) error {
	if _, err := fmt.Fprintf(w, "%04x", len(data)+4); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// writeList writes text packets followed by a flush, and sends them.
func writeList(w *bufio.Writer, lines ...string) error {
	for _, line := range lines {
		if err := writePacket(w, []byte(line+"\n")); err != nil {
			return err
		}
	}
	if _, err := w.WriteString(flushPacket); err != nil {
		return err
	}
	return w.Flush()
}

func writeContent(w *bufio.Writer, content []byte) error {
	for len(content) > 0 {
		n := min(len(content), maxPacketData)
		if err := writePacket(w, content[:n]); err != nil {
			return err
		}
		content = content[n:]
	}
	if _, err := w.WriteString(flushPacket); err != nil {
		return err
	}
	return w.Flush()
}
