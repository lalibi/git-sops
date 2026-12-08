package setup

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/lalibi/git-sops/internal/config"
	"github.com/lalibi/git-sops/internal/gitx"
	"github.com/lalibi/git-sops/internal/sopsx"
	"github.com/lalibi/git-sops/internal/ui"
)

// ReviewOptions selects the commits to compare.
type ReviewOptions struct {
	Base, Head string
	// Strict fails on any change to recipients, groups or protection, for a required review.
	Strict bool
}

// Review summarizes what a range of commits changes about who can read which files, and fails
// when a protected path received plaintext in any commit of the range. It needs no private key.
func Review(o Options, ro ReviewOptions) (*ReviewReport, error) {
	g, err := gitx.New("")
	if err != nil {
		return nil, err
	}
	if g.Dir, err = gitx.ToplevelOf(g.Exe, o.RepoPath); err != nil {
		return nil, err
	}
	sopsExe, err := sopsx.Find()
	if err != nil {
		return nil, err
	}
	s := &sopsx.Client{Exe: sopsExe, Dir: g.Dir}
	base, err := g.Output("rev-parse", "--verify", "--end-of-options", ro.Base+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("unknown base %q", ro.Base)
	}
	head, err := g.Output("rev-parse", "--verify", "--end-of-options", ro.Head+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("unknown head %q", ro.Head)
	}
	ui.Header("review", g.Dir)
	ui.Printf("%s..%s", ro.Base, ro.Head)

	r := &reviewReport{out: ReviewReport{Base: base, Head: head}}
	if err := r.policy(g, base, head); err != nil {
		return nil, err
	}
	if err := r.protection(g, base, head); err != nil {
		return nil, err
	}
	if err := r.plaintext(g, s, base, head); err != nil {
		return nil, err
	}

	r.out.Changed = r.changed
	r.out.emptyLists()
	ui.Printf("")
	switch {
	case r.plaintextFound:
		return &r.out, &ExitCodeError{Code: 1, Message: "Plaintext reached protected paths in this range. Rewrite the commits before merging and rotate the exposed values."}
	case ro.Strict && r.changed:
		return &r.out, &ExitCodeError{Code: 1, Message: "Access or protection changed in this range (--strict): review the changes above."}
	case r.changed:
		ui.Warnf("Access or protection changed in this range: review the changes above.")
	default:
		ui.Okf("No change to recipients or protection, and no plaintext in protected paths.")
	}
	return &r.out, nil
}

// emptyLists turns nil lists into empty ones, so --json always prints arrays.
func (o *ReviewReport) emptyLists() {
	for _, l := range []*[]ReviewKey{&o.RecipientsAdded, &o.RecipientsRemoved} {
		if *l == nil {
			*l = []ReviewKey{}
		}
	}
	for _, l := range []*[]ReviewRule{&o.RulesAdded, &o.RulesRemoved, &o.RulesReassigned} {
		if *l == nil {
			*l = []ReviewRule{}
		}
	}
	for _, l := range []*[]string{&o.Unprotected, &o.Protected} {
		if *l == nil {
			*l = []string{}
		}
	}
	if o.Plaintext == nil {
		o.Plaintext = []ReviewLeak{}
	}
}

// ReviewKey is a recipient added to or removed from a group.
type ReviewKey struct {
	Recipient string `json:"recipient"`
	Name      string `json:"name,omitempty"`
	Group     string `json:"group"`
}

// ReviewRule is a protection rule that was added, removed or assigned to another group.
type ReviewRule struct {
	Rule  string `json:"rule"`
	Group string `json:"group,omitempty"`
	From  string `json:"from,omitempty"`
}

// ReviewLeak is a version of a protected path committed without SOPS encryption.
type ReviewLeak struct {
	Path string `json:"path"`
	Blob string `json:"blob"`
}

// ReviewReport is what review found, as review --json prints it.
type ReviewReport struct {
	Base string `json:"base"`
	Head string `json:"head"`
	// Changed is true when recipients, rules or protection changed.
	Changed bool `json:"changed"`
	// HandWritten is true when a policy not managed by git-sops changed; it is not compared.
	HandWritten       bool         `json:"hand_written_policy_changed"`
	RecipientsAdded   []ReviewKey  `json:"recipients_added"`
	RecipientsRemoved []ReviewKey  `json:"recipients_removed"`
	RulesAdded        []ReviewRule `json:"rules_added"`
	RulesRemoved      []ReviewRule `json:"rules_removed"`
	RulesReassigned   []ReviewRule `json:"rules_reassigned"`
	Unprotected       []string     `json:"no_longer_protected"`
	Protected         []string     `json:"newly_protected"`
	// Checked counts the protected versions read in the range.
	Checked   int          `json:"versions_checked"`
	Plaintext []ReviewLeak `json:"plaintext"`
}

type reviewReport struct {
	changed, plaintextFound bool
	out                     ReviewReport
}

func (r *reviewReport) row(status ui.Status, label, value string, details ...string) {
	if status == ui.StatusWarn {
		r.changed = true
	}
	if status == ui.StatusFail {
		r.plaintextFound = true
	}
	ui.Row(status, label, value, details...)
}

// policyAt reads the managed .sops.yaml of a commit. raw is nil when the commit has none.
func policyAt(g *gitx.Git, commit string) (policy *config.Managed, raw []byte, err error) {
	raw, err = g.Run(nil, "cat-file", "blob", commit+":.sops.yaml")
	if err != nil {
		var exitErr *gitx.ExitError
		if errors.As(err, &exitErr) {
			return nil, nil, nil // no policy in this commit
		}
		return nil, nil, err
	}
	policy, err = config.ParseManaged(raw)
	if err != nil {
		return nil, nil, fmt.Errorf(".sops.yaml in %s: %w", commit, err)
	}
	return policy, raw, nil
}

// groups returns the recipient groups of a policy; a shared policy is one default group.
func groups(m *config.Managed) map[string][]string {
	if m == nil {
		return map[string][]string{}
	}
	if m.Groups == nil {
		return map[string][]string{config.DefaultGroup: config.UniqueRecipients(m.Recipients)}
	}
	return m.Groups
}

func (r *reviewReport) policy(g *gitx.Git, base, head string) error {
	ui.Section("Recipients and rules")
	before, beforeRaw, err := policyAt(g, base)
	if err != nil {
		return err
	}
	after, afterRaw, err := policyAt(g, head)
	if err != nil {
		return err
	}
	if string(beforeRaw) == string(afterRaw) {
		r.row(ui.StatusOK, ".sops.yaml", "unchanged")
		return nil
	}
	if before == nil && beforeRaw != nil || after == nil && afterRaw != nil {
		r.out.HandWritten = true
		r.row(ui.StatusWarn, ".sops.yaml", "a hand-written policy changed", "Review its creation rules and keys manually.")
		return nil
	}

	label := func(m *config.Managed, key string) string {
		if m != nil && m.RecipientNames[key] != "" {
			return key + " (" + m.RecipientNames[key] + ")"
		}
		return key
	}
	old, cur := groups(before), groups(after)
	names := slices.Sorted(func(yield func(string) bool) {
		seen := map[string]bool{}
		for _, m := range []map[string][]string{old, cur} {
			for name := range m {
				if !seen[name] && !yield(name) {
					return
				}
				seen[name] = true
			}
		}
	})
	quiet := true
	for _, name := range names {
		for _, key := range cur[name] {
			if !slices.Contains(old[name], key) {
				r.out.RecipientsAdded = append(r.out.RecipientsAdded, ReviewKey{key, after.RecipientNames[key], name})
				r.row(ui.StatusWarn, "Recipient added", label(after, key), "group "+name)
				quiet = false
			}
		}
		for _, key := range old[name] {
			if !slices.Contains(cur[name], key) {
				r.out.RecipientsRemoved = append(r.out.RecipientsRemoved, ReviewKey{key, before.RecipientNames[key], name})
				r.row(ui.StatusWarn, "Recipient removed", label(before, key), "group "+name,
					"Older commits stay readable with this key; rotate the values it could see.")
				quiet = false
			}
		}
	}

	var oldRules, newRules []string
	if before != nil {
		oldRules = before.ProtectedPaths
	}
	if after != nil {
		newRules = after.ProtectedPaths
	}
	for _, rule := range newRules {
		if !slices.Contains(oldRules, rule) {
			r.out.RulesAdded = append(r.out.RulesAdded, ReviewRule{Rule: rule, Group: after.GroupForRule(rule)})
			r.row(ui.StatusWarn, "Rule added", rule, "group "+after.GroupForRule(rule))
			quiet = false
		} else if before.GroupForRule(rule) != after.GroupForRule(rule) {
			r.out.RulesReassigned = append(r.out.RulesReassigned, ReviewRule{Rule: rule, Group: after.GroupForRule(rule), From: before.GroupForRule(rule)})
			r.row(ui.StatusWarn, "Rule reassigned", rule, before.GroupForRule(rule)+" -> "+after.GroupForRule(rule))
			quiet = false
		}
	}
	for _, rule := range oldRules {
		if !slices.Contains(newRules, rule) {
			r.out.RulesRemoved = append(r.out.RulesRemoved, ReviewRule{Rule: rule, Group: before.GroupForRule(rule)})
			r.row(ui.StatusWarn, "Rule removed", rule)
			quiet = false
		}
	}
	if quiet {
		r.row(ui.StatusInfo, ".sops.yaml", "reformatted or renamed recipients only")
	}
	return nil
}

// attributesAt reads the effective filter attribute of paths as the given commit's .gitattributes sets it.
func attributesAt(g *gitx.Git, commit string, paths []string) (map[string]string, error) {
	if len(paths) == 0 {
		return map[string]string{}, nil
	}
	out, err := g.Run([]byte(strings.Join(paths, "\x00")+"\x00"), "check-attr", "--source="+commit, "-z", "--stdin", "filter")
	if err != nil {
		return nil, err
	}
	fields := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	if len(fields) != 3*len(paths) {
		return nil, errors.New("incomplete filter attributes from Git")
	}
	attrs := make(map[string]string, len(paths))
	for i := 0; i < len(fields); i += 3 {
		attrs[fields[i]] = fields[i+2]
	}
	return attrs, nil
}

func (r *reviewReport) protection(g *gitx.Git, base, head string) error {
	ui.Section("Protection")
	files, err := g.ZList("ls-tree", "-r", "-z", "--name-only", head)
	if err != nil {
		return err
	}
	before, err := attributesAt(g, base, files)
	if err != nil {
		return err
	}
	after, err := attributesAt(g, head, files)
	if err != nil {
		return err
	}
	var lost, gained []string
	for _, f := range files {
		switch {
		case before[f] == "sops" && after[f] != "sops":
			lost = append(lost, f)
		case before[f] != "sops" && after[f] == "sops":
			gained = append(gained, f)
		}
	}
	r.out.Unprotected, r.out.Protected = lost, gained
	if len(lost) > 0 {
		r.row(ui.StatusWarn, "No longer protected", fmt.Sprintf("%d file(s)", len(lost)), lost...)
	}
	if len(gained) > 0 {
		r.row(ui.StatusInfo, "Newly protected", fmt.Sprintf("%d file(s)", len(gained)), gained...)
	}
	if len(lost)+len(gained) == 0 {
		r.row(ui.StatusOK, "Protected files", "unchanged")
	}
	return nil
}

// plaintext checks every blob written to a protected path by a commit in the range, so plaintext
// that a later commit encrypted again is still found: it remains readable in history.
func (r *reviewReport) plaintext(g *gitx.Git, s *sopsx.Client, base, head string) error {
	ui.Section("Commits")
	entries, err := g.ZList("log", "--format=", "--raw", "-z", "--no-renames", "--no-abbrev", "--diff-merges=first-parent", base+".."+head)
	if err != nil {
		return err
	}
	type change struct{ path, blob string }
	var changes []change
	var paths []string
	for i := 0; i+1 < len(entries); i += 2 {
		fields := strings.Fields(entries[i])
		if len(fields) != 5 || fields[4] == "D" || strings.HasPrefix(fields[1], "160000") {
			continue // deletions and submodules carry no new content
		}
		changes = append(changes, change{entries[i+1], fields[3]})
		paths = append(paths, entries[i+1])
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	before, err := attributesAt(g, base, paths)
	if err != nil {
		return err
	}
	after, err := attributesAt(g, head, paths)
	if err != nil {
		return err
	}

	checked := map[string]bool{}
	var leaks []string
	for _, c := range changes {
		if before[c.path] != "sops" && after[c.path] != "sops" || checked[c.blob] {
			continue
		}
		checked[c.blob] = true
		data, err := g.Run(nil, "cat-file", "blob", c.blob)
		if err != nil {
			return err
		}
		if !s.IsEncrypted(c.path, data) {
			leaks = append(leaks, fmt.Sprintf("%s (blob %s)", c.path, c.blob[:12]))
			r.out.Plaintext = append(r.out.Plaintext, ReviewLeak{c.path, c.blob})
		}
	}
	r.out.Checked = len(checked)
	switch {
	case len(leaks) > 0:
		r.row(ui.StatusFail, "Plaintext", fmt.Sprintf("%d protected version(s) without SOPS encryption", len(leaks)), leaks...)
	case len(checked) == 0:
		r.row(ui.StatusOK, "Protected content", "not changed in this range")
	default:
		r.row(ui.StatusOK, "Protected content", fmt.Sprintf("%d version(s) checked, all encrypted", len(checked)))
	}
	return nil
}
