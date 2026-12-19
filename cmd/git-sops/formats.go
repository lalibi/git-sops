package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/lalibi/git-sops/internal/gitx"
	"github.com/lalibi/git-sops/internal/sopsx"
)

// formatAttribute names the .gitattributes setting that overrides the format SOPS would pick
// from a file's extension, such as sops-format=dotenv for .env.local.
const formatAttribute = "sops-format"

// attrFormats answers sops-format lookups for one repository. It costs nothing until a format
// is needed, and then one git check-attr process answers every file.
type attrFormats struct {
	repoPath string
	once     sync.Once
	attrs    *gitx.Attrs // nil outside a repository: extensions only, as for decrypt without Git
	root     string

	mu     sync.Mutex
	cache  map[string]string
	warned map[string]bool
}

// formats is the resolver of this command, kept so main can stop its Git process.
var formats *attrFormats

func installFormatResolver(repoPath string) {
	formats = &attrFormats{repoPath: repoPath, cache: map[string]string{}, warned: map[string]bool{}}
	sopsx.FormatOf = formats.format
}

// closeFormatResolver stops the resolver's Git process, if it started one.
func closeFormatResolver() {
	if formats == nil {
		return
	}
	formats.mu.Lock()
	defer formats.mu.Unlock()
	if formats.attrs != nil {
		formats.attrs.Close()
	}
}

func (a *attrFormats) init() {
	g, err := gitx.Open(a.repoPath)
	if err != nil {
		return
	}
	a.root, a.attrs = g.Dir, g.Attrs(formatAttribute)
}

func (a *attrFormats) format(path string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.once.Do(a.init)
	if a.attrs == nil {
		return ""
	}
	if filepath.IsAbs(path) {
		rel, err := filepath.Rel(a.root, path)
		if err != nil {
			return ""
		}
		path = rel
	}
	path = filepath.ToSlash(path)
	if path == ".." || strings.HasPrefix(path, "../") {
		return "" // outside the repository, where check-attr would fail
	}

	if v, ok := a.cache[path]; ok {
		return v
	}
	value, _ := a.attrs.Get(path)
	switch value {
	case "", "unspecified", "unset", "set":
		value = ""
	default:
		if !slices.Contains(sopsx.Formats, value) {
			if !a.warned[value] {
				a.warned[value] = true
				fmt.Fprintf(os.Stderr, "git-sops: ignoring %s=%s on %s (expected %s)\n", formatAttribute, value, path, strings.Join(sopsx.Formats, ", "))
			}
			value = ""
		}
	}
	a.cache[path] = value
	return value
}
