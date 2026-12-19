package gitx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func newIndexRepo(t *testing.T) (*Git, string) {
	t.Helper()
	for _, name := range []string{"GIT_DIR", "GIT_INDEX_FILE"} {
		t.Setenv(name, "") // restored after the test
		os.Unsetenv(name)
	}
	dir := t.TempDir()
	g, err := New(dir)
	if err != nil {
		t.Skip(err)
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"config", "core.autocrlf", "false"}, {"config", "user.name", "t"}, {"config", "user.email", "t@example.com"}} {
		if _, err := g.Run(nil, args...); err != nil {
			t.Fatal(err)
		}
	}
	return g, dir
}

func stage(t *testing.T, g *Git, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(g.Dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Run(nil, "add", name); err != nil {
		t.Fatal(err)
	}
}

func readStaged(t *testing.T, r *IndexBlobs, name, want string) {
	t.Helper()
	got, err := r.Read(":" + name)
	if err != nil || string(got) != want {
		t.Fatalf("Read(:%s) = %q, %v; want %q", name, got, err, want)
	}
}

func TestIndexBlobsKeepsOneProcessUntilTheIndexChanges(t *testing.T) {
	g, _ := newIndexRepo(t)
	stage(t, g, "a.txt", "one")
	stage(t, g, "b.txt", "bee")

	r := g.IndexBlobs()
	defer r.Close()
	readStaged(t, r, "a.txt", "one")
	first := r.blobs
	if first == nil {
		t.Fatal("the reader must use a shared cat-file when it finds the index")
	}
	readStaged(t, r, "b.txt", "bee")
	if r.blobs != first {
		t.Fatal("an unchanged index must not start another cat-file")
	}

	// Same length, so the index keeps its size: its checksum still tells the versions apart.
	stage(t, g, "a.txt", "two")
	readStaged(t, r, "a.txt", "two")
	if r.blobs == first {
		t.Fatal("a rewritten index must start a new cat-file")
	}

	if _, err := r.Read(":nope"); !errors.Is(err, ErrMissing) {
		t.Fatalf("a missing path must wrap ErrMissing, got %v", err)
	}
	readStaged(t, r, "b.txt", "bee")

	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	readStaged(t, r, "a.txt", "two") // a process per read after Close
	if r.blobs != nil {
		t.Fatal("a closed reader must not start a shared cat-file again")
	}
}

func TestIndexBlobsFollowsTheIndexOfALinkedWorktree(t *testing.T) {
	g, dir := newIndexRepo(t)
	stage(t, g, "a.txt", "main")
	if _, err := g.Run(nil, "commit", "-qm", "init"); err != nil {
		t.Fatal(err)
	}
	wtDir := filepath.Join(t.TempDir(), "wt")
	if _, err := g.Run(nil, "worktree", "add", "-q", "-b", "other", wtDir); err != nil {
		t.Fatal(err)
	}
	wt, err := New(wtDir)
	if err != nil {
		t.Fatal(err)
	}
	stage(t, wt, "a.txt", "wt-1")

	r := wt.IndexBlobs()
	defer r.Close()
	readStaged(t, r, "a.txt", "wt-1")
	if r.index == "" || r.index == filepath.Join(dir, ".git", "index") {
		t.Fatalf("a linked worktree has an index of its own, got %q", r.index)
	}
	stage(t, wt, "a.txt", "wt-2")
	readStaged(t, r, "a.txt", "wt-2")

	main := g.IndexBlobs()
	defer main.Close()
	readStaged(t, main, "a.txt", "main")
}

func TestIndexFileFollowsGitsEnvironment(t *testing.T) {
	g, dir := newIndexRepo(t)
	if got, want := g.indexFile(), filepath.Join(dir, ".git", "index"); got != want {
		t.Fatalf("indexFile() = %q, want %q", got, want)
	}

	private := &Git{Exe: g.Exe, Dir: dir, IndexFile: "private-index"}
	if got, want := private.indexFile(), filepath.Join(dir, "private-index"); got != want {
		t.Fatalf("with IndexFile: %q, want %q", got, want)
	}
	abs := filepath.Join(t.TempDir(), "index")
	viaEnv := &Git{Exe: g.Exe, Dir: dir, Env: []string{"GIT_INDEX_FILE=elsewhere", "GIT_INDEX_FILE=" + abs}}
	if got := viaEnv.indexFile(); got != abs {
		t.Fatalf("with GIT_INDEX_FILE: %q, want the last value %q", got, abs)
	}
	t.Setenv("GIT_DIR", "custom.git")
	if got, want := g.indexFile(), filepath.Join(dir, "custom.git", "index"); got != want {
		t.Fatalf("with GIT_DIR: %q, want %q", got, want)
	}
	os.Unsetenv("GIT_DIR")

	// Below the top level no .git is in sight: every read starts cat-file of its own.
	stage(t, g, "a.txt", "top")
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	below := &Git{Exe: g.Exe, Dir: sub}
	r := below.IndexBlobs()
	defer r.Close()
	readStaged(t, r, "a.txt", "top")
	if r.blobs != nil {
		t.Fatal("without a known index the reader must not share a cat-file")
	}
}
