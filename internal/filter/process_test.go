package filter

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func pkt(s string) string { return fmt.Sprintf("%04x", len(s)+4) + s }

func TestServeSpeaksGitsFilterProtocol(t *testing.T) {
	big := strings.Repeat("x", maxPacketData+10) // spans two packets each way
	var in strings.Builder
	in.WriteString(pkt("git-filter-client\n") + pkt("version=2\n") + flushPacket)
	in.WriteString(pkt("capability=clean\n") + pkt("capability=smudge\n") + pkt("capability=delay\n") + flushPacket)
	in.WriteString(pkt("command=clean\n") + pkt("pathname=dir/a b.txt\n") + flushPacket)
	in.WriteString(pkt(big[:maxPacketData]) + pkt(big[maxPacketData:]) + flushPacket)
	in.WriteString(pkt("command=smudge\n") + pkt("pathname=bad\n") + pkt("ref=refs/heads/main\n") + flushPacket)
	in.WriteString(pkt("y") + flushPacket)
	in.WriteString(pkt("command=smudge\n") + pkt("pathname=empty\n") + flushPacket + flushPacket)

	var calls []string
	var reported []string
	handle := func(command, path string, input []byte) ([]byte, error) {
		calls = append(calls, command+" "+path)
		if path == "bad" {
			return nil, errors.New("boom")
		}
		return bytes.ToUpper(input), nil
	}
	var out bytes.Buffer
	if err := Serve(strings.NewReader(in.String()), &out, handle, func(path string, err error) { reported = append(reported, path+": "+err.Error()) }); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls, ","); got != "clean dir/a b.txt,smudge bad,smudge empty" {
		t.Fatalf("calls = %s", got)
	}
	if len(reported) != 1 || reported[0] != "bad: boom" {
		t.Fatalf("reported = %q", reported)
	}

	r := bufio.NewReader(&out)
	expectList := func(want ...string) {
		t.Helper()
		got, err := readList(r)
		if err != nil || strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("list = %q (%v), want %q", got, err, want)
		}
	}
	expectList("git-filter-server", "version=2")
	expectList("capability=clean", "capability=smudge")
	expectList("status=success")
	if content, err := readContent(r); err != nil || string(content) != strings.ToUpper(big) {
		t.Fatalf("content of %d bytes, err %v", len(content), err)
	}
	expectList()
	expectList("status=error")
	expectList("status=success")
	if content, err := readContent(r); err != nil || len(content) != 0 {
		t.Fatalf("empty content: %q, %v", content, err)
	}
	expectList()
	if _, err := readPacket(r); !errors.Is(err, io.EOF) {
		t.Fatalf("trailing output: %v", err)
	}
}

func TestServeRejectsUnknownClient(t *testing.T) {
	in := pkt("git-filter-client\n") + pkt("version=1\n") + flushPacket
	if err := Serve(strings.NewReader(in), io.Discard, nil, nil); err == nil {
		t.Fatal("expected a handshake error")
	}
}

func TestServeRecoversFromPanickingHandler(t *testing.T) {
	in := pkt("git-filter-client\n") + pkt("version=2\n") + flushPacket +
		pkt("capability=clean\n") + flushPacket +
		pkt("command=clean\n") + pkt("pathname=p\n") + flushPacket + pkt("x") + flushPacket
	var reported error
	err := Serve(strings.NewReader(in), io.Discard,
		func(string, string, []byte) ([]byte, error) { panic("oops") },
		func(_ string, err error) { reported = err })
	if err != nil || reported == nil || !strings.Contains(reported.Error(), "oops") {
		t.Fatalf("err = %v, reported = %v", err, reported)
	}
}
