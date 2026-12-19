package setup

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lalibi/git-sops/internal/agekey"
	"github.com/lalibi/git-sops/internal/filter"
	"github.com/lalibi/git-sops/internal/gitx"
	"github.com/lalibi/git-sops/internal/proc"
	"github.com/lalibi/git-sops/internal/sealstate"
	"github.com/lalibi/git-sops/internal/sopsx"
	"github.com/lalibi/git-sops/internal/ui"
	"github.com/lalibi/git-sops/internal/worktree"
)

// SealOptions controls seal and unseal.
type SealOptions struct {
	Paths []string
	// For limits an unseal: the worktree is sealed again when it ends.
	For time.Duration
	// IfSealed makes unseal return at once when the worktree is already unsealed (build hooks).
	IfSealed bool
	// Auto is a timed seal: files that differ from their committed version stay as they are.
	Auto bool
	// AutoAt only seals when the worktree still carries this unseal deadline.
	AutoAt time.Time
	Quiet  bool
}

type sealReport struct {
	changed, modified, kept, skipped []string
	// unchanged files match their staged version; only their index stat data must be refreshed.
	unchanged []string
	// known are unchanged files now holding plaintext, so refreshing them need not decrypt again.
	known []knownFile
}

// knownFile is plaintext written to the working tree and the staged blob it decrypts from.
type knownFile struct {
	path        string
	plain, blob []byte
}

// merge appends the report of other files.
func (r *sealReport) merge(o *sealReport) {
	r.changed = append(r.changed, o.changed...)
	r.modified = append(r.modified, o.modified...)
	r.kept = append(r.kept, o.kept...)
	r.skipped = append(r.skipped, o.skipped...)
	r.unchanged = append(r.unchanged, o.unchanged...)
	r.known = append(r.known, o.known...)
}

func (e *Env) say(o SealOptions, format string, args ...any) {
	if !o.Quiet {
		ui.Okf(format, args...)
	}
}

// protectedWorkFiles lists tracked protected files, limited to paths (files or directories,
// relative to the current directory). Unmerged files are reported separately.
func (e *Env) protectedWorkFiles(paths []string) (files, unmerged []string, err error) {
	// One listing with stages: "<mode> <object> <stage>\t<path>", where a stage other than 0
	// marks an unresolved conflict.
	entries, err := e.Git.ZList("ls-files", "-z", "--stage", ":(attr:filter=sops)")
	if err != nil {
		return nil, nil, err
	}
	var all []string
	conflicted := map[string]bool{}
	for _, entry := range entries {
		info, path, ok := strings.Cut(entry, "\t")
		if !ok {
			continue
		}
		all = append(all, path)
		if fields := strings.Fields(info); len(fields) == 3 && fields[2] != "0" {
			conflicted[path] = true
		}
	}

	var scopes []string
	for _, p := range paths {
		rel, ok, err := e.inRepository(p)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			return nil, nil, fmt.Errorf("%q is outside the repository", p)
		}
		scopes = append(scopes, rel)
	}
	inScope := func(path string) bool {
		if len(scopes) == 0 {
			return true
		}
		for _, s := range scopes {
			if s == "." || path == s || strings.HasPrefix(path, strings.TrimSuffix(s, "/")+"/") {
				return true
			}
		}
		return false
	}

	seen := map[string]bool{}
	for _, path := range all {
		if seen[path] || !inScope(path) {
			continue
		}
		seen[path] = true
		if conflicted[path] {
			unmerged = append(unmerged, path)
		} else {
			files = append(files, path)
		}
	}
	if len(scopes) > 0 && len(files)+len(unmerged) == 0 {
		return nil, nil, fmt.Errorf("no protected files match %s", strings.Join(paths, ", "))
	}
	return files, unmerged, nil
}

func encrypted(s *sopsx.Client, path string, data []byte) bool {
	return sopsx.LooksEncrypted(data) && s.IsEncrypted(path, data)
}

// sealFile replaces a plaintext working file with ciphertext. Unchanged content gets the exact
// staged ciphertext, so Git sees no change; changed content is encrypted and stays an unstaged change.
func (e *Env) sealFile(staged func(string) ([]byte, error), path string, auto bool, r *sealReport) error {
	work, err := worktree.ReadFile(e.Root, path)
	if errors.Is(err, os.ErrNotExist) {
		return nil // deleted in the working tree: nothing to seal
	}
	if err != nil {
		return err
	}
	index, err := staged(":" + path)
	if err != nil {
		return err
	}
	if bytes.Equal(work, index) || encrypted(e.Sops, path, work) {
		return nil // already sealed
	}
	var current []byte // the staged plaintext, when this identity can decrypt it
	haveCurrent := false
	if encrypted(e.Sops, path, index) {
		plain, err := e.Sops.Decrypt(path, index)
		if _, noKey := errors.AsType[*sopsx.KeyError](err); noKey {
			return err
		}
		if err == nil && bytes.Equal(plain, work) {
			return e.restoreStaged(path, index, r)
		}
		if err == nil {
			current, haveCurrent = plain, true
		} else if locked, policyErr := filter.Locked(e.Sops, path, index); policyErr != nil || !locked {
			return fmt.Errorf("could not decrypt the staged version of '%s': %w", path, err)
		}
	}
	// The working file differs from what is staged (or nothing encrypted is staged yet).
	var cipher []byte
	haveCipher := false
	if haveCurrent && sopsx.TypesFor(path).Plain != "binary" {
		// SOPS re-serializes structured formats, and the clean filter compares what it would store:
		// plaintext that differs from the staged content only in formatting is no change.
		if cipher, err = e.Sops.Encrypt(path, work); err == nil {
			haveCipher = true
			if canonical, err := e.Sops.Decrypt(path, cipher); err == nil && bytes.Equal(canonical, current) {
				return e.restoreStaged(path, index, r)
			}
		}
	}
	if auto {
		r.kept = append(r.kept, path)
		return nil
	}
	if !haveCipher {
		if cipher, err = e.Sops.Encrypt(path, work); err != nil {
			return fmt.Errorf("SOPS encrypt failed for '%s': %w", path, err)
		}
	}
	if err := e.writeWorkFile(path, cipher, 0o600); err != nil {
		return err
	}
	r.modified = append(r.modified, path)
	return nil
}

// restoreStaged puts the staged ciphertext back for content that has not changed, so Git sees
// no change.
func (e *Env) restoreStaged(path string, index []byte, r *sealReport) error {
	if err := e.writeWorkFile(path, index, 0o600); err != nil {
		return err
	}
	r.changed = append(r.changed, path)
	r.unchanged = append(r.unchanged, path)
	return nil
}

// unsealFile decrypts a working file that holds ciphertext, keeping any edits made while sealed.
func (e *Env) unsealFile(staged func(string) ([]byte, error), path string, r *sealReport) error {
	work, err := worktree.ReadFile(e.Root, path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !encrypted(e.Sops, path, work) {
		return nil // already plaintext
	}
	plain, err := e.Sops.Decrypt(path, work)
	if err != nil {
		if _, noKey := errors.AsType[*sopsx.KeyError](err); noKey {
			return err
		}
		if locked, policyErr := filter.Locked(e.Sops, path, work); policyErr == nil && locked {
			r.skipped = append(r.skipped, path)
			return nil
		}
		return fmt.Errorf("could not decrypt '%s': %w", path, err)
	}
	if err := e.writeWorkFile(path, plain, 0o600); err != nil {
		return err
	}
	r.changed = append(r.changed, path)
	if index, err := staged(":" + path); err == nil && bytes.Equal(index, work) {
		r.unchanged = append(r.unchanged, path)
		r.known = append(r.known, knownFile{path, plain, index})
	}
	return nil
}

// Seal puts ciphertext back in the working tree. Without paths it also records the worktree as
// sealed, so later checkouts and pulls keep ciphertext too.
func Seal(o Options, so SealOptions) error {
	e, err := NewEnv(o)
	if err != nil {
		return err
	}
	unlock, err := sealstate.Lock(e.Root)
	if err != nil {
		return err
	}
	defer unlock()

	state, err := sealstate.Load(e.Root)
	if err != nil {
		return err
	}
	if !so.AutoAt.IsZero() && (state.Sealed() || !state.Deadline.Equal(so.AutoAt)) {
		return nil // sealed or unsealed again by hand since the timer started
	}
	if !so.Quiet {
		ui.Header("seal", e.Root)
	}

	files, unmerged, err := e.protectedWorkFiles(so.Paths)
	if err != nil {
		return err
	}
	var r sealReport
	blobs := e.Git.Blobs()
	defer blobs.Close()
	seal := func(staged func(string) ([]byte, error), path string, r *sealReport) error {
		return e.sealFile(staged, path, so.Auto, r)
	}
	jobs := decryptJobs()
	if so.Auto {
		// A timed seal runs unattended, so speed matters little, and a hidden process starting
		// many others to overwrite files looks most like ransomware to behavior monitors.
		jobs = 1
	}
	if err := eachFile(files, jobs, blobs.Read, &r, seal); err != nil {
		return err
	}
	e.refreshIndex(&r)

	if len(so.Paths) == 0 {
		if err := sealstate.Save(e.Root, sealstate.State{Mode: sealstate.Sealed}); err != nil {
			return err
		}
		if changed, err := sealstate.SetDefaultIfUnset(e.Git, sealstate.Sealed); err != nil {
			return err
		} else if changed && !so.Quiet {
			ui.Infof("New worktrees and fresh joins of this clone now start sealed (%s).", sealstate.DefaultKey)
		}
	}

	e.say(so, "Sealed %d file(s)", len(r.changed)+len(r.modified))
	if len(r.modified) > 0 && !so.Quiet {
		ui.Infof("Encrypted with uncommitted changes (git diff still shows them): %s", strings.Join(r.modified, ", "))
	}
	if len(r.kept) > 0 {
		ui.Warnf("Left unsealed because they differ from the committed version: %s. Run 'git-sops seal' to encrypt them with their changes.", strings.Join(r.kept, ", "))
	}
	if len(unmerged) > 0 {
		ui.Warnf("Left unsealed until the merge conflict is resolved: %s", strings.Join(unmerged, ", "))
	}
	return nil
}

// Unseal decrypts protected working files. Without paths it records the worktree as unsealed.
func Unseal(o Options, so SealOptions) error {
	e, err := NewEnv(o)
	if err != nil {
		return err
	}
	unlock, err := sealstate.Lock(e.Root)
	if err != nil {
		return err
	}
	defer unlock()

	state, err := sealstate.Load(e.Root)
	if err != nil {
		return err
	}
	if so.IfSealed && !state.Sealed() {
		return nil
	}
	if !so.Quiet {
		ui.Header("unseal", e.Root)
	}

	files, unmerged, err := e.protectedWorkFiles(so.Paths)
	if err != nil {
		return err
	}
	var r sealReport
	blobs := e.Git.Blobs()
	defer blobs.Close()
	if err := eachFile(files, decryptJobs(), blobs.Read, &r, e.unsealFile); err != nil {
		return err
	}
	e.refreshIndex(&r)

	if len(so.Paths) == 0 {
		next := sealstate.State{Mode: sealstate.Unsealed, Since: state.Since}
		if state.Sealed() || next.Since.IsZero() {
			next.Since = time.Now().UTC().Truncate(time.Second)
		}
		if so.For > 0 {
			next.Deadline = time.Now().Add(so.For).UTC().Truncate(time.Second)
		}
		if err := sealstate.Save(e.Root, next); err != nil {
			return err
		}
		if so.For > 0 {
			if err := startSealTimer(e.Root, next.Deadline); err != nil {
				ui.Warnf("Could not start the seal timer (%v); the next git-sops command after %s seals the worktree.", err, next.Deadline.Local().Format("15:04"))
			}
		}
	}

	e.say(so, "Unsealed %d file(s)", len(r.changed))
	if len(r.skipped) > 0 && !so.Quiet {
		ui.Infof("Kept encrypted (outside this identity's groups): %s", strings.Join(r.skipped, ", "))
	}
	if len(unmerged) > 0 {
		ui.Warnf("Not touched while the merge conflict is unresolved: %s", strings.Join(unmerged, ", "))
	}
	if so.For > 0 && len(so.Paths) == 0 && !so.Quiet {
		ui.Infof("The worktree seals itself again at %s; files with uncommitted changes stay unsealed.", time.Now().Add(so.For).Format("15:04"))
	}
	return nil
}

// startSealTimer launches `git-sops seal --auto-at <deadline>` in the background.
func startSealTimer(root string, deadline time.Time) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "-C", root, "seal", "--quiet", "--auto-at", deadline.Format(time.RFC3339))
	cmd.Dir = root
	proc.Detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// ExpireUnseal seals the worktree when a timed unseal has run out and its timer did not fire
// (for example after a reboot). It is called by interactive commands, never by Git filters.
func ExpireUnseal(o Options) {
	g, err := gitx.Open(o.RepoPath)
	if err != nil {
		return
	}
	state, err := sealstate.Load(g.Dir)
	if err != nil || state.Sealed() || state.Deadline.IsZero() || time.Now().Before(state.Deadline) {
		return
	}
	so := SealOptions{Auto: true, AutoAt: state.Deadline, Quiet: true}
	if err := Seal(o, so); err != nil {
		ui.Warnf("The timed unseal ended, but sealing failed: %v", err)
		return
	}
	ui.Infof("The timed unseal ended at %s; the worktree is sealed again.", state.Deadline.Local().Format("2006-01-02 15:04"))
}

// UnsealReminder describes a long-unsealed worktree, or returns "".
func UnsealReminder(root string) string {
	state, err := sealstate.Load(root)
	if err != nil || state.Sealed() || !state.Recorded || state.Since.IsZero() {
		return ""
	}
	g, err := gitx.New(root)
	if err != nil {
		return ""
	}
	limit := sealstate.Reminder(g)
	age := time.Since(state.Since)
	if limit == 0 || age < limit {
		return ""
	}
	return fmt.Sprintf("this worktree has been unsealed for %s; run 'git-sops seal' when you are done", humanDuration(age))
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	default:
		return d.Round(time.Minute).String()
	}
}

// relativeToRoot turns a file path given on the command line into a repository-relative slash path.
func (e *Env) relativeToRoot(p string) (string, error) {
	rel, ok, err := e.inRepository(p)
	if err != nil {
		return "", err
	}
	if !ok || rel == "." {
		return "", fmt.Errorf("%q is not a file inside the repository", p)
	}
	return rel, nil
}

// inRepository turns a path given on the command line into a repository-relative slash path
// ("." for the root), and reports false for a path outside the repository.
func (e *Env) inRepository(p string) (rel string, ok bool, err error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", false, err
	}
	inside := func(root, path string) (string, bool) {
		rel, err := filepath.Rel(root, path)
		return rel, err == nil && (rel == "." || filepath.IsLocal(rel))
	}
	rel, ok = inside(e.Root, abs)
	if !ok {
		// The same directory can be spelled differently: Windows 8.3 short names
		// (C:\Users\RUNNER~1) or a symlink such as macOS /var -> /private/var. Git reports
		// the root in its resolved form, so compare resolved paths.
		rel, ok = inside(resolvePath(e.Root), resolvePath(abs))
	}
	return filepath.ToSlash(rel), ok, nil
}

// resolvePath resolves symlinks and short names in the longest existing prefix of p, so it
// also works for a file that does not exist yet.
func resolvePath(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	dir := filepath.Dir(p)
	if dir == p {
		return p
	}
	return filepath.Join(resolvePath(dir), filepath.Base(p))
}

// Show prints the plaintext of a protected file without writing it anywhere.
func Show(o Options, path string) ([]byte, error) {
	e, err := NewEnv(o)
	if err != nil {
		return nil, err
	}
	rel, err := e.relativeToRoot(path)
	if err != nil {
		return nil, err
	}
	work, err := worktree.ReadFile(e.Root, rel)
	if err != nil {
		return nil, err
	}
	if !encrypted(e.Sops, rel, work) {
		return work, nil
	}
	return e.Sops.Decrypt(rel, work)
}

// Edit unseals one file, waits for the editor and seals it again when it was sealed.
func Edit(o Options, path string, editor []string) error {
	e, err := NewEnv(o)
	if err != nil {
		return err
	}
	rel, err := e.relativeToRoot(path)
	if err != nil {
		return err
	}
	files, _, err := e.protectedWorkFiles([]string{path})
	if err != nil {
		return err
	}
	if !slices.Contains(files, rel) {
		return fmt.Errorf("%s is not a tracked protected file", rel)
	}
	work, err := worktree.ReadFile(e.Root, rel)
	if err != nil {
		return err
	}
	reseal := e.Sealed || encrypted(e.Sops, rel, work)

	var r sealReport
	if err := e.withLock(func() error { return e.unsealFile(e.Git.Blob, rel, &r) }); err != nil {
		return err
	}
	e.refreshIndex(&r)
	r = sealReport{}
	cmd := exec.Command(editor[0], append(editor[1:], filepath.Join(e.Root, filepath.FromSlash(rel)))...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	started := time.Now()
	runErr := cmd.Run()
	if !reseal {
		return runErr
	}
	if runErr == nil && time.Since(started) < time.Second {
		// GUI editors without a wait flag return at once; sealing now would pull the file away.
		ui.Warnf("The editor returned immediately, so %s stays unsealed. Seal it when you are done: git-sops seal %s", rel, rel)
		ui.Printf("  For VS Code, set GIT_SOPS_EDITOR=\"code --wait\".")
		return nil
	}
	if err := e.withLock(func() error { return e.sealFile(e.Git.Blob, rel, false, &r) }); err != nil {
		return errors.Join(runErr, err)
	}
	e.refreshIndex(&r)
	if runErr == nil {
		ui.Okf("Sealed %s again", rel)
	}
	return runErr
}

func (e *Env) withLock(fn func() error) error {
	unlock, err := sealstate.Lock(e.Root)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// refreshIndex updates the index stat data of files whose content still matches the staged blob.
// Git treats a size change as a content change without running the clean filter, so swapping
// ciphertext and plaintext would otherwise show unchanged files as modified.
func (e *Env) refreshIndex(r *sealReport) {
	if len(r.unchanged) == 0 {
		return
	}
	g := *e.Git
	if len(r.known) > 0 {
		known := filter.NewKnown()
		for _, f := range r.known {
			known.Add(f.path, f.plain, f.blob)
		}
		// Without the hints the clean filter decrypts every staged blob again: slower, same result.
		if env, remove, err := known.Write(); err == nil {
			defer remove()
			g.Env = slices.Concat(g.Env, env)
		}
	}
	args := append([]string{"--literal-pathspecs", "add", "--"}, r.unchanged...)
	if _, err := g.Run(nil, args...); err != nil {
		ui.Warnf("Could not refresh the index (%v); git status may list unchanged protected files until the next git add.", err)
	}
}

// TimerLog is where a background seal timer records failures, inside the worktree's Git directory.
func TimerLog(root string) (string, error) {
	dir, err := sealstate.GitDir(root)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "git-sops", "seal-timer.log"), nil
}

// LogTimerFailure appends a timer failure to TimerLog.
func LogTimerFailure(o Options, failure error) {
	g, err := gitx.Open(o.RepoPath)
	if err != nil {
		return
	}
	path, err := TimerLog(g.Dir)
	if err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s timed seal failed: %v\n", time.Now().Format(time.RFC3339), failure)
}

// verifyAccess checks, without decrypting, that this identity is a recipient of every protected
// file it is meant to read. A sealed join would otherwise report success to a revoked member.
func (e *Env) verifyAccess() error {
	local, err := agekey.LocalRecipients()
	if err != nil {
		return err
	}
	protected, err := e.protectedFiles()
	if err != nil {
		return err
	}
	blobs := e.Git.Blobs()
	defer blobs.Close()
	for _, path := range protected {
		blob, err := blobs.Read(":" + path)
		if err != nil {
			return err
		}
		if !sopsx.LooksEncrypted(blob) {
			continue
		}
		keys, err := sopsx.CipherRecipients(path, blob)
		if err != nil {
			continue // not SOPS ciphertext after all
		}
		if slices.ContainsFunc(local, func(k string) bool { return slices.Contains(keys, k) }) {
			continue
		}
		if locked, err := filter.Locked(e.Sops, path, blob); err != nil {
			return err
		} else if locked {
			continue // assigned to groups that exclude this identity on purpose
		}
		return fmt.Errorf("this age identity cannot decrypt '%s'; ask a maintainer to run 'git-sops add-recipient' for your public key", path)
	}
	return nil
}
