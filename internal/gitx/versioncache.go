package gitx

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// versionCacheFile is where CachedVersion keeps what it learned; tests point it elsewhere.
var versionCacheFile = func() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "git-sops", "git-version.json"), nil
}

type cachedVersion struct {
	Size    int64  `json:"size"`
	ModTime int64  `json:"mtime"`
	Version [3]int `json:"version"`
}

// CachedVersion is Version, remembered for each Git executable while its size and modification
// time stay the same. Every git-sops command checks the version, and starting Git costs more
// than reading a small file.
func (g *Git) CachedVersion() ([3]int, error) {
	file, err := versionCacheFile()
	if err != nil {
		return g.Version()
	}
	st, err := os.Stat(g.Exe)
	if err != nil {
		return g.Version()
	}
	entry := cachedVersion{Size: st.Size(), ModTime: st.ModTime().UnixNano()}
	cache := map[string]cachedVersion{}
	if data, err := os.ReadFile(file); err == nil && json.Unmarshal(data, &cache) != nil {
		cache = map[string]cachedVersion{} // damaged: start over
	}
	if c, ok := cache[g.Exe]; ok && c.Size == entry.Size && c.ModTime == entry.ModTime && c.Version != [3]int{} {
		return c.Version, nil
	}

	v, err := g.Version()
	if err != nil {
		return v, err
	}
	entry.Version = v
	cache[g.Exe] = entry
	// Best effort: without the file, the next command asks Git again.
	if data, err := json.Marshal(cache); err == nil && os.MkdirAll(filepath.Dir(file), 0o700) == nil {
		os.WriteFile(file, data, 0o600)
	}
	return v, nil
}
