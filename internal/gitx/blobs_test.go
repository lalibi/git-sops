package gitx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBlobsReadsManyObjectsThroughOneProcess(t *testing.T) {
	dir := t.TempDir()
	g, err := New(dir)
	if err != nil {
		t.Skip(err)
	}
	files := map[string]string{"a b.txt": "spaced\n", "empty": "", "dir/c.json": "{}\x00binary"}
	if _, err := g.Run(nil, "init", "-q"); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.Run(nil, "-c", "core.autocrlf=false", "add", "."); err != nil {
		t.Fatal(err)
	}

	b := g.Blobs()
	defer b.Close()
	for range 2 {
		for name, want := range files {
			got, err := b.Read(":" + name)
			if err != nil || string(got) != want {
				t.Fatalf("Read(%q) = %q, %v; want %q", name, got, err, want)
			}
		}
	}
	if _, err := b.Read(":nope"); !errors.Is(err, ErrMissing) {
		t.Fatalf("a missing path must wrap ErrMissing, got %v", err)
	}
	tree, err := g.Output("write-tree")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Read(tree); err == nil {
		t.Fatal("a tree must not be returned as a file")
	}
	if got, err := b.Read(":empty"); err != nil || len(got) != 0 {
		t.Fatalf("the reader must keep working after a missing path and a tree: %q, %v", got, err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Read(":empty"); err == nil {
		t.Fatal("a closed reader must not restart")
	}
}
