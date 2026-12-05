package setup

import (
	"os"
	"path/filepath"
	"testing"
)

// A path can name the repository through another spelling than the one Git reports for its
// root: a symlink (macOS /var -> /private/var) or a Windows 8.3 short name (C:\Users\RUNNER~1).
func TestRelativeToRootResolvesOtherSpellingsOfTheRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "repo")
	if err := os.MkdirAll(filepath.Join(root, "secrets"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(root, link); err != nil {
		t.Skipf("cannot create a directory symlink here: %v", err)
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	e := &Env{Root: real}

	for _, p := range []string{
		filepath.Join(link, "secrets", "db.json"),           // does not exist yet
		filepath.Join(link, "secrets", "new", "token.txt"), // nor does its directory
	} {
		got, err := e.relativeToRoot(p)
		if err != nil {
			t.Fatalf("relativeToRoot(%q): %v", p, err)
		}
		want, _ := filepath.Rel(link, p)
		if got != filepath.ToSlash(want) {
			t.Fatalf("relativeToRoot(%q) = %q, want %q", p, got, filepath.ToSlash(want))
		}
	}

	if _, err := e.relativeToRoot(filepath.Join(base, "elsewhere.txt")); err == nil {
		t.Fatal("a path outside the repository must be refused")
	}
}
