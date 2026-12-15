// Package scan looks for likely secrets in files that git-sops does not protect: credentials in
// a known format, values assigned to names such as password or api_key, and long strings that
// look randomly generated. It reports where they are, never the values themselves.
package scan

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/lalibi/git-sops/internal/gitx"
)

// Confidence says how likely a finding is a real secret.
type Confidence int

const (
	// Low: a long string that looks randomly generated.
	Low Confidence = iota
	// Medium: a value assigned to a name such as password, or a password in a URL.
	Medium
	// High: a credential in a provider's published format.
	High
)

func (c Confidence) String() string {
	switch c {
	case High:
		return "high"
	case Medium:
		return "medium"
	}
	return "low"
}

// ParseConfidence reads low, medium or high.
func ParseConfidence(s string) (Confidence, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return Low, nil
	case "medium":
		return Medium, nil
	case "high":
		return High, nil
	}
	return Low, fmt.Errorf("unknown confidence %q (expected low, medium or high)", s)
}

// Finding is one likely secret. Lines count from 1; columns count UTF-16 code units from 1, as
// editors do, and EndColumn is the column just after the value.
type Finding struct {
	Path        string `json:"path"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
	EndColumn   int    `json:"end_column"`
	Rule        string `json:"rule"`
	Confidence  string `json:"confidence"`
	Description string `json:"description"`
	// Redacted shows the first characters of the value and hides the rest.
	Redacted string `json:"redacted"`
}

func (f Finding) confidence() Confidence {
	c, _ := ParseConfidence(f.Confidence)
	return c
}

// AllowMarker on a line skips that line; AllowNextLineMarker skips the line after it.
const (
	AllowMarker         = "git-sops:allow"
	AllowNextLineMarker = "git-sops:allow-next-line"
)

// span is a candidate's byte range within its line.
type span struct{ start, end int }

func overlaps(taken []span, s span) bool {
	for _, t := range taken {
		if s.start < t.end && t.start < s.end {
			return true
		}
	}
	return false
}

// Content scans one file's content. name is its repository-relative slash path; its extension
// decides whether unquoted values count.
func Content(name string, content []byte) []Finding {
	code := codeExtensions[strings.ToLower(path.Ext(name))]
	// In tests and fixtures, a value assigned to "password" is usually sample data.
	sample := testPath(name)
	var findings []Finding
	skipNext := false
	for i, raw := range bytes.Split(content, []byte("\n")) {
		line := string(bytes.TrimSuffix(raw, []byte("\r")))
		skip := skipNext
		skipNext = strings.Contains(line, AllowNextLineMarker)
		if skip || strings.Contains(line, AllowMarker) {
			continue
		}
		lower := strings.ToLower(line)
		var taken []span
		add := func(s span, rule, description string, c Confidence) {
			if overlaps(taken, s) {
				return
			}
			taken = append(taken, s)
			if sample && c == Medium {
				c = Low
			}
			findings = append(findings, Finding{
				Path:        name,
				Line:        i + 1,
				Column:      utf16Len(line[:s.start]) + 1,
				EndColumn:   utf16Len(line[:s.end]) + 1,
				Rule:        rule,
				Confidence:  c.String(),
				Description: description,
				Redacted:    redact(line[s.start:s.end]),
			})
		}

		for _, r := range formatRules {
			if !slices.ContainsFunc(r.keywords, func(k string) bool { return strings.Contains(line, k) }) {
				continue
			}
			secret := r.re.SubexpIndex("secret")
			for _, m := range r.re.FindAllStringSubmatchIndex(line, -1) {
				s := span{m[0], m[1]}
				if secret > 0 && m[2*secret] >= 0 {
					s = span{m[2*secret], m[2*secret+1]}
				}
				if check := formatChecks[r.id]; check != nil && !check(line[s.start:s.end]) {
					continue
				}
				add(s, r.id, r.description, r.confidence)
			}
		}

		if mentionsSecret(lower) {
			for _, re := range []*regexpLike{{assignment, "generic-secret"}, {xmlElement, "generic-secret"}, {keyValueAttributes, "generic-secret"}} {
				keyAt, quoteAt, secretAt := re.re.SubexpIndex("key"), re.re.SubexpIndex("quote"), re.re.SubexpIndex("secret")
				for _, m := range re.re.FindAllStringSubmatchIndex(line, -1) {
					key := strings.Trim(line[m[2*keyAt]:m[2*keyAt+1]], `"'`)
					value := line[m[2*secretAt]:m[2*secretAt+1]]
					quoted := quoteAt < 0 || m[2*quoteAt] < m[2*quoteAt+1]
					if nonSecretKey.MatchString(key) || fileLikeKey.MatchString(key) || !plausibleValue(value) || code && !quoted {
						continue
					}
					add(span{m[2*secretAt], m[2*secretAt+1]}, re.rule, "Value assigned to "+key, Medium)
				}
			}
		}

		for _, re := range []*regexpLike{{quotedToken, "high-entropy-string"}, {bareToken, "high-entropy-string"}} {
			if re.re == bareToken && code {
				continue
			}
			secret := re.re.SubexpIndex("secret")
			for _, m := range re.re.FindAllStringSubmatchIndex(line, -1) {
				s := span{m[2*secret], m[2*secret+1]}
				if randomLooking(line[s.start:s.end], lower) {
					add(s, re.rule, "Random-looking string", Low)
				}
			}
		}
	}
	return findings
}

type regexpLike struct {
	re   *regexp.Regexp
	rule string
}

// mentionsSecret is a cheap check before the name-based expressions run.
func mentionsSecret(lower string) bool {
	for _, w := range []string{"password", "passwd", "passphrase", "pwd", "secret", "token", "key", "credential"} {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n += len(utf16.Encode([]rune{r}))
	}
	return n
}

// redact keeps a short prefix, enough to recognize a token's kind, and hides the rest.
func redact(value string) string {
	runes := []rune(value)
	keep := min(len(runes)/4, 4)
	return string(runes[:keep]) + strings.Repeat("*", min(len(runes)-keep, 8))
}

// MaxFileSize: larger files are skipped.
const MaxFileSize = 1 << 20

// Options select what Run scans.
type Options struct {
	// Paths limits the scan to these files and directories, absolute or relative to the current
	// directory. Empty scans the whole worktree.
	Paths []string
	// MinConfidence drops findings below it.
	MinConfidence Confidence
	// NoCache reads every file again and leaves the cache alone.
	NoCache bool
}

// Report is the result of Run, and the --json document of git-sops scan.
type Report struct {
	Root string `json:"root"`
	// Scanned counts the files checked, read now or taken from the cache.
	Scanned int `json:"scanned"`
	// Protected counts files git-sops protects, which are not scanned.
	Protected int `json:"protected"`
	// Skipped counts other files left out: binary, too large, generated, or marked -git-sops-scan.
	Skipped  int       `json:"skipped"`
	Findings []Finding `json:"findings"`
}

// Run scans the tracked files and the untracked files Git does not ignore, except the files
// git-sops protects.
func Run(g *gitx.Git, o Options) (*Report, error) {
	root := g.Dir
	args := []string{"--literal-pathspecs", "ls-files", "-z", "--cached", "--others", "--exclude-standard"}
	if len(o.Paths) > 0 {
		args = append(args, "--")
		for _, p := range o.Paths {
			rel, err := relativeTo(root, p)
			if err != nil {
				return nil, err
			}
			args = append(args, rel)
		}
	}
	listed, err := g.ZList(args...)
	if err != nil {
		return nil, err
	}
	var files []string
	seen := map[string]bool{}
	for _, f := range listed {
		if !seen[f] {
			seen[f] = true
			files = append(files, f)
		}
	}
	filters, err := g.Attribute("filter", files)
	if err != nil {
		return nil, err
	}
	scanAttr, err := g.Attribute("git-sops-scan", files)
	if err != nil {
		return nil, err
	}

	cachePath, _ := g.GitPath("git-sops/scan-cache.json")
	cache := cacheFile{Rules: rulesVersion, Files: map[string]cacheEntry{}}
	if !o.NoCache && cachePath != "" {
		cache = loadCache(cachePath)
	}

	report := &Report{Root: root, Findings: []Finding{}}
	jobs := make(chan string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	fresh := map[string]cacheEntry{}
	workers := max(1, min(4, runtime.NumCPU()/2))
	for range workers {
		wg.Go(func() {
			for name := range jobs {
				entry, scanned := scanFile(root, name, cache.lookup(name))
				mu.Lock()
				if entry.ModTime != 0 {
					fresh[name] = entry // binary files too, so they are not read again
				}
				if scanned {
					report.Scanned++
					report.Findings = append(report.Findings, entry.Findings...)
				} else {
					report.Skipped++
				}
				mu.Unlock()
			}
		})
	}
	for _, name := range files {
		switch {
		case filters[name] == "sops":
			report.Protected++
		case scanAttr[name] == "unset" || scanAttr[name] == "false" || skipByName(name):
			report.Skipped++
		default:
			jobs <- name
		}
	}
	close(jobs)
	wg.Wait()

	if !o.NoCache && cachePath != "" {
		if len(o.Paths) == 0 {
			cache.Files = fresh
		} else {
			for name, entry := range fresh {
				cache.Files[name] = entry
			}
		}
		cache.Rules = rulesVersion
		_ = saveCache(cachePath, cache) // a cache that cannot be written only costs time
	}

	report.Findings = slices.DeleteFunc(report.Findings, func(f Finding) bool { return f.confidence() < o.MinConfidence })
	slices.SortFunc(report.Findings, func(a, b Finding) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column))
	})
	return report, nil
}

// scanFile returns the file's findings, from the cache when its size and modification time are
// unchanged. It reports false for a file it skipped.
func scanFile(root, name string, cached *cacheEntry) (cacheEntry, bool) {
	full := filepath.Join(root, filepath.FromSlash(name))
	info, err := os.Lstat(full)
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxFileSize {
		return cacheEntry{}, false
	}
	entry := cacheEntry{Size: info.Size(), ModTime: info.ModTime().UnixNano()}
	if cached != nil && cached.Size == entry.Size && cached.ModTime == entry.ModTime {
		return *cached, !cached.Binary
	}
	content, err := os.ReadFile(full)
	if err != nil {
		return cacheEntry{}, false
	}
	defer clear(content)
	if bytes.IndexByte(content[:min(len(content), 8000)], 0) >= 0 || encryptedBySops(content) {
		entry.Binary = true // not text, or SOPS ciphertext managed outside git-sops
		return entry, false
	}
	entry.Findings = Content(name, content)
	return entry, true
}

func encryptedBySops(content []byte) bool {
	return bytes.Contains(content, []byte("ENC[AES256_GCM,")) && bytes.Contains(content, []byte("sops")) && bytes.Contains(content, []byte("mac"))
}

// relativeTo turns a path given on the command line into a slash path relative to root.
func relativeTo(root, p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	inside := func(base, target string) (string, bool) {
		rel, err := filepath.Rel(base, target)
		return rel, err == nil && (rel == "." || filepath.IsLocal(rel))
	}
	rel, ok := inside(filepath.FromSlash(root), abs)
	if !ok {
		// Short names (C:\Users\RUNNER~1) and symlinks spell the same directory differently.
		rel, ok = inside(resolve(filepath.FromSlash(root)), resolve(abs))
	}
	if !ok {
		return "", fmt.Errorf("%s is outside the repository", p)
	}
	return filepath.ToSlash(rel), nil
}

func resolve(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	dir := filepath.Dir(p)
	if dir == p {
		return p
	}
	return filepath.Join(resolve(dir), filepath.Base(p))
}

// The cache lives in the worktree's Git directory and holds findings in redacted form only.
type cacheFile struct {
	Rules string                `json:"rules"`
	Files map[string]cacheEntry `json:"files"`
}

type cacheEntry struct {
	Size     int64     `json:"size"`
	ModTime  int64     `json:"mtime"`
	Binary   bool      `json:"binary,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

func (c cacheFile) lookup(name string) *cacheEntry {
	if e, ok := c.Files[name]; ok {
		return &e
	}
	return nil
}

func loadCache(p string) cacheFile {
	empty := cacheFile{Rules: rulesVersion, Files: map[string]cacheEntry{}}
	data, err := os.ReadFile(p)
	if err != nil {
		return empty
	}
	var c cacheFile
	if json.Unmarshal(data, &c) != nil || c.Rules != rulesVersion || c.Files == nil {
		return empty
	}
	return c
}

func saveCache(p string, c cacheFile) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", p, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
