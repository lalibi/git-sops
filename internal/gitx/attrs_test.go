package gitx

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAttrsAnswersManyPathsThroughOneProcess(t *testing.T) {
	dir := t.TempDir()
	g, err := New(dir)
	if err != nil {
		t.Skip(err)
	}
	if _, err := g.Run(nil, "init", "-q"); err != nil {
		t.Fatal(err)
	}
	attributes := "*.env fmt=dotenv\n/a?b.txt fmt\nsub/** -fmt\n"
	if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte(attributes), 0o644); err != nil {
		t.Fatal(err)
	}

	a := g.Attrs("fmt")
	defer a.Close()
	want := map[string]string{
		".env.local": "unspecified",
		"x.env":      "dotenv",
		"a b.txt":    "set",
		"sub/y.env":  "unset",
		"other.json": "unspecified",
	}
	for range 2 {
		for path, value := range want {
			if got, err := a.Get(path); err != nil || got != value {
				t.Fatalf("Get(%q) = %q, %v; want %q", path, got, err, value)
			}
		}
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Get("x.env"); err == nil {
		t.Fatal("a closed reader must not restart")
	}
}
