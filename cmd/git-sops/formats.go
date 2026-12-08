package main

import (
	"bytes"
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
// is needed, and no Git process per file unless an attributes file mentions the setting.
type attrFormats struct {
	repoPath string
	once     sync.Once
	g        *gitx.Git

	mu     sync.Mutex
	cache  map[string]string
	warned map[string]bool
}

func installFormatResolver(repoPath string) {
	a := &attrFormats{repoPath: repoPath, cache: map[string]string{}, warned: map[string]bool{}}
	sopsx.FormatOf = a.format
}

func (a *attrFormats) init() {
	g, err := gitx.Open(a.repoPath)
	if err != nil {
		return // not in a repository: extensions only, as for decrypt without Git
	}
	if mentionsFormat(g) {
		a.g = g
	}
}

// mentionsFormat reports whether any attributes file of the repository sets sops-format.
func mentionsFormat(g *gitx.Git) bool {
	files, _ := g.ZList("ls-files", "-z", "--", ":(glob)**/.gitattributes")
	paths := []string{filepath.Join(g.Dir, ".gitattributes")}
	for _, f := range files {
		paths = append(paths, filepath.Join(g.Dir, filepath.FromSlash(f)))
	}
	if info, err := g.GitPath("info/attributes"); err == nil {
		paths = append(paths, info)
	}
	for _, p := range paths {
		if data, err := os.ReadFile(p); err == nil && bytes.Contains(data, []byte(formatAttribute)) {
			return true
		}
	}
	return false
}

func (a *attrFormats) format(path string) string {
	a.once.Do(a.init)
	if a.g == nil {
		return ""
	}
	if filepath.IsAbs(path) {
		rel, err := filepath.Rel(a.g.Dir, path)
		if err != nil || strings.HasPrefix(rel, "..") {
			return ""
		}
		path = rel
	}
	path = filepath.ToSlash(path)

	a.mu.Lock()
	defer a.mu.Unlock()
	if v, ok := a.cache[path]; ok {
		return v
	}
	attrs, _ := a.g.Attribute(formatAttribute, []string{path})
	value := attrs[path]
	switch value {
	case "unspecified", "unset", "set":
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
