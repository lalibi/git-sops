package gitx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCachedVersionTrustsOnlyAnEntryForTheSameExecutable(t *testing.T) {
	g, err := New("")
	if err != nil {
		t.Skip(err)
	}
	file := filepath.Join(t.TempDir(), "cache", "git-version.json")
	saved := versionCacheFile
	versionCacheFile = func() (string, error) { return file, nil }
	t.Cleanup(func() { versionCacheFile = saved })

	real, err := g.Version()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := g.CachedVersion(); err != nil || got != real {
		t.Fatalf("first CachedVersion = %v, %v; want %v", got, err, real)
	}

	edit := func(change func(*cachedVersion)) {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		cache := map[string]cachedVersion{}
		if err := json.Unmarshal(data, &cache); err != nil {
			t.Fatal(err)
		}
		entry, ok := cache[g.Exe]
		if !ok {
			t.Fatalf("no entry for %s in %s", g.Exe, data)
		}
		change(&entry)
		cache[g.Exe] = entry
		if data, err = json.Marshal(cache); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The entry answers while the executable is unchanged: Git is not asked.
	edit(func(c *cachedVersion) { c.Version = [3]int{9, 9, 9} })
	if got, _ := g.CachedVersion(); got != [3]int{9, 9, 9} {
		t.Fatalf("an entry for the same executable must be used, got %v", got)
	}

	// A replaced executable (another size or time) is asked again, and the entry renewed.
	edit(func(c *cachedVersion) { c.Size++ })
	if got, _ := g.CachedVersion(); got != real {
		t.Fatalf("a stale entry must be replaced by the real version %v, got %v", real, got)
	}
	if got, _ := g.CachedVersion(); got != real {
		t.Fatalf("the renewed entry must hold %v, got %v", real, got)
	}

	// A damaged file is rebuilt.
	if err := os.WriteFile(file, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := g.CachedVersion(); err != nil || got != real {
		t.Fatalf("a damaged cache must fall back to Git: %v, %v", got, err)
	}
}
