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
	g, err := gitx.New("")
	if err != nil {
		return
	}
	root, err := gitx.ToplevelOf(g.Exe, a.repoPath)
	if err != nil {
		return // not in a repository: extensions only, as for decrypt without Git
	}
	g.Dir = root
	if mentionsFormat(g, root) {
		a.g = g
	}
}

// mentionsFormat reports whether any attributes file of the repository sets sops-format.
func mentionsFormat(g *gitx.Git, root string) bool {
	files, _ := g.ZList("ls-files", "-z", "--", ":(glob)**/.gitattributes")
	paths := []string{filepath.Join(root, ".gitattributes")}
	for _, f := range files {
		paths = append(paths, filepath.Join(root, filepath.FromSlash(f)))
	}
	if info, err := g.Output("rev-parse", "--path-format=absolute", "--git-path", "info/attributes"); err == nil {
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
	value := ""
	if out, err := a.g.Run(nil, "check-attr", "-z", formatAttribute, "--", path); err == nil {
		if fields := strings.Split(string(out), "\x00"); len(fields) >= 3 {
			value = fields[2]
		}
	}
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
