// Package setup implements the repository-level workflows behind init, join, add-recipient and migrate-git-crypt.
package setup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lalibi/git-sops/internal/config"
	"github.com/lalibi/git-sops/internal/filter"
	"github.com/lalibi/git-sops/internal/gitx"
	"github.com/lalibi/git-sops/internal/sopsx"
	"github.com/lalibi/git-sops/internal/ui"
	"github.com/lalibi/git-sops/internal/worktree"
)

type Env struct {
	Root    string
	Git     *gitx.Git
	Sops    *sopsx.Client
	NoStage bool
	Force   bool
	// Sealed worktrees keep ciphertext on disk; setup never decrypts files into them.
	Sealed          bool
	beforeWorkWrite func(string) error
}

func (e *Env) writeWorkFile(path string, data []byte, mode os.FileMode) error {
	if e.beforeWorkWrite != nil {
		if err := e.beforeWorkWrite(path); err != nil {
			return err
		}
	}
	return worktree.WriteFile(e.Root, path, data, mode)
}

// ExitCodeError makes the process exit with a specific code after printing Message.
type ExitCodeError struct {
	Code    int
	Message string
}

func (e *ExitCodeError) Error() string { return e.Message }

// selfCommand pins the current executable. GUI Git clients may inherit a PATH
// that differs from the terminal that configured the repository.
func selfCommand() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}

	if strings.Contains(self, "'") {
		return "", fmt.Errorf("the git-sops path contains a single quote and cannot be used in Git config: %s", self)
	}

	// Git runs filter commands through sh, which treats backslashes as escapes.
	return "'" + filepath.ToSlash(self) + "'", nil
}

// ConfigureLocal writes the repository-local filter and hook config and decrypts protected files that are still ciphertext.
func ConfigureLocal(e *Env) error {
	for _, f := range []string{".gitattributes", ".sops.yaml"} {
		file, err := worktree.Open(e.Root, f)
		if err != nil {
			return fmt.Errorf("open required file %q: %w", f, err)
		}
		file.Close()
	}

	self, err := selfCommand()
	if err != nil {
		return err
	}

	var toSmudge []string
	err = ui.Task("Configuring Git filter and pre-commit hook", func() error {
		protected, err := e.Git.ZList("ls-files", "-z", ":(attr:filter=sops)")
		if err != nil {
			return err
		}

		if !e.Sealed {
			toSmudge, err = e.pendingDecryption(protected)
			if err != nil {
				return err
			}
		}

		settings := [][]string{
			{"filter.sops.clean", self + " clean %f"},
			{"filter.sops.smudge", self + " smudge %f"},
			// Git prefers the long-running process; clean and smudge remain for tools that read them.
			{"filter.sops.process", self + " filter-process"},
			{"filter.sops.required", "true"},
			// cachetextconv stays off: it would store decrypted text in the repository.
			{"diff.sops.textconv", self + " textconv"},
			{"diff.sops.cachetextconv", "false"},
			{"merge.sops.name", "SOPS-aware three-way merge"},
			{"merge.sops.driver", self + " merge %O %A %B %P %L"},
			{"hook.sops-index.command", self + " verify"},
		}
		for _, kv := range settings {
			if _, err := e.Git.Run(nil, "config", "--local", kv[0], kv[1]); err != nil {
				return err
			}
		}

		// Exit code 5 just means the key was not set yet.
		_, _ = e.Git.Run(nil, "config", "--local", "--unset-all", "hook.sops-index.event")
		if _, err := e.Git.Run(nil, "config", "--local", "--add", "hook.sops-index.event", "pre-commit"); err != nil {
			return err
		}

		hooks, err := e.Git.Output("hook", "list", "--show-scope", "pre-commit")
		if err != nil || !hasHook(hooks, "sops-index") {
			return errors.New("could not find the configured pre-commit hook; Git 2.55 or newer is required")
		}
		return nil
	})
	if err != nil {
		return err
	}

	if len(toSmudge) > 0 {
		total := int64(len(toSmudge))
		bar := ui.NewProgress("Decrypting working tree", total, false)

		for i, path := range toSmudge {
			bar.Set(int64(i), path)
			if err := e.decryptToWorkingTree(path); err != nil {
				bar.Abort()
				return err
			}
		}

		bar.Set(total, "")
		bar.Finish("Prepared %d protected working-tree file(s)", len(toSmudge))
	}

	return nil
}

func hasHook(list, name string) bool {
	for _, line := range strings.Split(list, "\n") {
		if strings.HasSuffix(strings.TrimSpace(line), name) {
			return true
		}
	}
	return false
}

// pendingDecryption selects protected files whose working copy still holds the ciphertext
// (or is missing) while the index blob really is SOPS ciphertext.
func (e *Env) pendingDecryption(protected []string) ([]string, error) {
	var pending []string

	for _, path := range protected {
		abs := filepath.Join(e.Root, filepath.FromSlash(path))

		if _, err := os.Stat(abs); err == nil {
			indexHash, err := e.Git.Output("rev-parse", ":"+path)
			if err != nil {
				return nil, err
			}
			workHash, err := e.Git.Output("hash-object", "--no-filters", "--", path)
			if err != nil {
				return nil, err
			}
			if indexHash != workHash {
				continue
			}
		}

		blob, err := e.Git.Run(nil, "cat-file", "blob", ":"+path)
		if err != nil {
			return nil, err
		}
		// Plaintext that was tracked before protection was enabled must be left alone.
		if e.Sops.IsEncrypted(path, blob) {
			pending = append(pending, path)
		}
	}

	return pending, nil
}

func (e *Env) decryptToWorkingTree(path string) error {
	blob, err := e.Git.Run(nil, "cat-file", "blob", ":"+path)
	if err != nil {
		return fmt.Errorf("could not read the encrypted index blob for '%s': %w", path, err)
	}

	plain, err := e.Sops.Decrypt(path, blob)
	if err != nil {
		if locked, policyErr := filter.Locked(e.Sops, path, blob); policyErr != nil {
			return policyErr
		} else if locked {
			if _, err := os.Lstat(filepath.Join(e.Root, filepath.FromSlash(path))); errors.Is(err, os.ErrNotExist) {
				return e.writeWorkFile(path, blob, 0o600)
			}
			ui.Infof("Keeping %s encrypted (outside this identity's groups)", path)
			return nil
		}
		return fmt.Errorf("could not decrypt '%s': %w", path, err)
	}

	if err := e.writeWorkFile(path, plain, 0o600); err != nil {
		return err
	}

	before, err := e.Git.Output("rev-parse", ":"+path)
	if err != nil {
		return err
	}
	if _, err := e.Git.Run(nil, "add", "--", path); err != nil {
		return fmt.Errorf("could not refresh '%s' through the clean filter: %w", path, err)
	}
	after, err := e.Git.Output("rev-parse", ":"+path)
	if err != nil {
		return err
	}
	if before != after {
		return fmt.Errorf("unexpected index change while refreshing '%s'; aborting", path)
	}

	return nil
}

// ValidateIndex runs the pre-commit hook so setup ends with the same check commits will face.
func ValidateIndex(e *Env) error {
	s := ui.Spin("Validating SOPS-protected index")

	if _, err := e.Git.Run(nil, "hook", "run", "pre-commit"); err != nil {
		s.Fail("SOPS index validation failed")

		var exitErr *gitx.ExitError
		if errors.As(err, &exitErr) && strings.TrimSpace(exitErr.Stderr) != "" {
			return errors.New(strings.TrimSpace(exitErr.Stderr))
		}
		return errors.New("SOPS index validation failed")
	}

	s.Done("SOPS index validation passed")
	return nil
}

// Stage adds the generated config and pushes every protected path through the clean filter.
func Stage(e *Env, specs []config.Spec) error {
	if e.NoStage {
		return nil
	}
	// git add writes objects before a hook can reject the index. Check new
	// files and nested working-tree overrides before giving any data to Git.
	var paths []string
	if len(specs) != 0 {
		var err error
		paths, err = e.Git.ZList("ls-files", "-z", "--cached", "--others", "--exclude-standard")
		if err != nil {
			return err
		}
		if err := checkSelectedFilters(e.Git, paths, specs, false); err != nil {
			return err
		}
	}

	if _, err := e.Git.Run(nil, "add", "--", ".gitattributes", ".sops.yaml"); err != nil {
		return fmt.Errorf("could not stage the SOPS configuration: %w", err)
	}

	bar := ui.NewProgress("Encrypting and staging", int64(len(specs)), false)
	staged := 0

	for i, spec := range specs {
		bar.Set(int64(i), spec.RelativePath)

		if spec.IsGlob() {
			for _, file := range paths {
				if !config.Matches(spec, file) {
					continue
				}
				// A tracked filename may now be a directory. Passing it to git
				// add would also stage children outside the filename pattern.
				info, err := os.Lstat(filepath.Join(e.Root, filepath.FromSlash(file)))
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					bar.Abort()
					return err
				}
				if !info.Mode().IsRegular() {
					bar.Abort()
					return fmt.Errorf("cannot protect non-regular file %q matching %q", file, spec.RelativePath)
				}
				if err := e.stagePath(file); err != nil {
					bar.Abort()
					return err
				}
				staged++
			}
			continue
		}
		abs := filepath.Join(e.Root, filepath.FromSlash(spec.RelativePath))
		if _, err := os.Stat(abs); err != nil {
			ui.Warnf("Protected path '%s' does not exist yet; the rule was configured but no file was staged.", spec.RelativePath)
			continue
		}

		if err := e.stagePath(spec.RelativePath); err != nil {
			bar.Abort()
			return err
		}
		staged++
	}

	bar.Set(int64(len(specs)), "")
	bar.Finish("Staged %d protected path(s)", staged)
	return validateSelectedAttributes(e.Git, specs)
}

// Selected paths must actually use the filter, even when unmanaged or nested
// attributes override a managed rule. A generic index check cannot detect this.
func validateSelectedAttributes(g *gitx.Git, specs []config.Spec) error {
	if len(specs) == 0 {
		return nil
	}
	files, err := g.ZList("ls-files", "-z")
	if err != nil {
		return err
	}
	return checkSelectedFilters(g, files, specs, true)
}

func checkSelectedFilters(g *gitx.Git, files []string, specs []config.Spec, cached bool) error {
	var selected []string
	for _, p := range files {
		if config.Protected(specs, p) {
			selected = append(selected, p)
		}
	}
	if len(selected) == 0 {
		return nil
	}
	attrs, err := g.FilterAttributes(selected, cached)
	if err != nil {
		return err
	}
	for _, path := range selected {
		if attrs[path] != "sops" {
			return fmt.Errorf("attributes do not protect %q; another attribute rule overrides the managed policy", path)
		}
	}
	return nil
}

func (e *Env) stagePath(path string) error {
	tracked, err := e.Git.ZList("--literal-pathspecs", "ls-files", "-z", "--", path)
	if err != nil {
		return err
	}

	renormalize := false
	for _, f := range tracked {
		blob, err := e.Git.Run(nil, "cat-file", "blob", ":"+f)
		if err != nil || !e.Sops.IsEncrypted(f, blob) {
			renormalize = true
			break
		}
	}

	// Files tracked as plaintext have to be rewritten through the clean filter.
	if renormalize {
		if _, err := e.Git.Run(nil, "--literal-pathspecs", "add", "--renormalize", "--", path); err != nil {
			return fmt.Errorf("could not renormalize '%s': %w", path, err)
		}
	}

	// Stages new files and refreshes tracked ones; existing ciphertext stays stable through clean.
	if _, err := e.Git.Run(nil, "--literal-pathspecs", "add", "--", path); err != nil {
		return fmt.Errorf("could not stage protected path '%s': %w", path, err)
	}
	return nil
}

// legacyTooling lists files the PowerShell-based implementation copied into every repository.
var legacyTooling = []string{
	".githooks/git-sops-filter.ps1",
	".githooks/Test-SopsIndex.ps1",
	".githooks/Setup-SopsGit.ps1",
	".githooks/Initialize-SopsGit.ps1",
}

// RemoveLegacyTooling deletes the repository-local PowerShell scripts left by the old initializer.
func RemoveLegacyTooling(e *Env) error {
	info, err := os.Lstat(filepath.Join(e.Root, ".githooks"))
	if errors.Is(err, os.ErrNotExist) || err == nil && !info.IsDir() {
		return nil
	}
	if err != nil {
		return err
	}
	var found []string
	for _, f := range legacyTooling {
		if _, err := os.Stat(filepath.Join(e.Root, filepath.FromSlash(f))); err == nil {
			found = append(found, f)
		}
	}
	if len(found) == 0 {
		return nil
	}

	ui.Infof("Removing legacy PowerShell tooling: %s", strings.Join(found, ", "))

	for _, f := range found {
		if !e.NoStage {
			if _, err := e.Git.Run(nil, "rm", "-f", "--ignore-unmatch", "--quiet", "--", f); err != nil {
				return err
			}
		}
		if err := os.Remove(filepath.Join(e.Root, filepath.FromSlash(f))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	// Succeeds only when the directory is empty, which is the case we want.
	_ = os.Remove(filepath.Join(e.Root, ".githooks"))
	return nil
}
