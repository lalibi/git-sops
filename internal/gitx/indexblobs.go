package gitx

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// IndexBlobs reads blobs, such as ":path", for a process that lives as long as a Git command,
// like a long-running filter. It keeps one git cat-file process while the index stays the same.
// cat-file reads the index only once, and a rebase or a stash rewrites it while the filter
// serving them keeps running, so a new cat-file starts whenever the index file changes. When
// the index file cannot be found, or cat-file fails, every read starts git cat-file of its own,
// as Blob does.
type IndexBlobs struct {
	g        *Git
	index    string // the index file; "" when unknown
	resolved bool
	broken   bool
	blobs    *Blobs
	version  indexVersion // of the index the running cat-file reads
}

// IndexBlobs returns a reader for the blobs of g's repository that follows changes of its index.
func (g *Git) IndexBlobs() *IndexBlobs { return &IndexBlobs{g: g} }

// Read returns the content of the blob that spec names. The error wraps ErrMissing when the
// shared cat-file finds no such object.
func (r *IndexBlobs) Read(spec string) ([]byte, error) {
	if !r.resolved {
		r.index, r.resolved = r.g.indexFile(), true
	}
	if r.index == "" || r.broken {
		return r.g.Blob(spec)
	}
	version, err := versionOf(r.index)
	if err != nil {
		r.stop() // no index yet, as in a new repository
		return r.g.Blob(spec)
	}
	if r.blobs != nil && version != r.version {
		r.stop()
	}
	if r.blobs == nil {
		r.blobs, r.version = r.g.Blobs(), version
	}
	data, err := r.blobs.Read(spec)
	if err != nil && !errors.Is(err, ErrMissing) {
		r.stop() // such as a Git too old for cat-file -Z
		r.broken = true
		return r.g.Blob(spec)
	}
	return data, err
}

// Close stops the cat-file process.
func (r *IndexBlobs) Close() error {
	r.broken = true
	return r.stop()
}

func (r *IndexBlobs) stop() error {
	if r.blobs == nil {
		return nil
	}
	err := r.blobs.Close()
	r.blobs = nil
	return err
}

// indexVersion tells versions of an index file apart. Git replaces the file on every write, and
// its last bytes are a checksum of the content unless index.skipHash is set, so a rewrite
// within the timestamp resolution of the file system is still noticed.
type indexVersion struct {
	size    int64
	modTime time.Time
	tail    [32]byte
}

func versionOf(path string) (indexVersion, error) {
	f, err := os.Open(path)
	if err != nil {
		return indexVersion{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return indexVersion{}, err
	}
	v := indexVersion{size: info.Size(), modTime: info.ModTime()}
	if v.size >= int64(len(v.tail)) {
		if _, err := f.ReadAt(v.tail[:], v.size-int64(len(v.tail))); err != nil && err != io.EOF {
			return indexVersion{}, err
		}
	}
	return v, nil
}

// indexFile returns the index file that Git commands run in g.Dir read, without starting Git:
// GIT_INDEX_FILE, else the index in GIT_DIR, else the index of the .git directory or gitdir
// file in g.Dir, the top level where Git runs filters. It returns "" for anything else.
func (g *Git) indexFile() string {
	dir := g.Dir
	if dir == "" {
		dir = "."
	}
	inDir := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, p)
	}
	if g.IndexFile != "" {
		return inDir(g.IndexFile)
	}
	if v := g.getenv("GIT_INDEX_FILE"); v != "" {
		return inDir(v)
	}
	if v := g.getenv("GIT_DIR"); v != "" {
		return filepath.Join(inDir(v), "index")
	}
	dotGit := filepath.Join(dir, ".git")
	info, err := os.Stat(dotGit)
	if err != nil {
		return ""
	}
	if info.IsDir() {
		return filepath.Join(dotGit, "index")
	}
	// A linked worktree or a submodule: the file names the Git directory.
	data, err := os.ReadFile(dotGit)
	if err != nil {
		return ""
	}
	gitDir, ok := strings.CutPrefix(string(bytes.TrimSpace(data)), "gitdir: ")
	if !ok || gitDir == "" {
		return ""
	}
	return filepath.Join(inDir(gitDir), "index")
}

// getenv returns the value g's Git processes see for name.
func (g *Git) getenv(name string) string {
	for i := len(g.Env) - 1; i >= 0; i-- {
		if k, v, ok := strings.Cut(g.Env[i], "="); ok && k == name {
			return v
		}
	}
	return os.Getenv(name)
}
