package setup

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lalibi/git-sops/internal/config"
	"github.com/lalibi/git-sops/internal/sopsx"
	"github.com/lalibi/git-sops/internal/ui"
)

// AccessRecipient is one age recipient as access reports it.
type AccessRecipient struct {
	Recipient string `json:"recipient"`
	Name      string `json:"name,omitempty"`
	// Groups lists the policy groups naming the recipient; empty when only the index does.
	Groups []string `json:"groups"`
	// Files counts the staged protected files encrypted for the recipient.
	Files int `json:"files"`
}

// AccessRule is a protection rule and the group it is assigned to.
type AccessRule struct {
	Rule  string `json:"rule"`
	Group string `json:"group"`
}

// AccessReport is what access prints: every recipient, or one recipient's rules and files.
type AccessReport struct {
	// Managed is false when .sops.yaml is absent or hand-written; recipients then come from
	// the staged ciphertext only.
	Managed bool `json:"managed"`
	Files   int  `json:"files"`

	Recipients []AccessRecipient `json:"recipients,omitempty"`

	Recipient  *AccessRecipient `json:"recipient,omitempty"`
	Rules      []AccessRule     `json:"rules,omitempty"`
	Accessible []string         `json:"accessible_files,omitempty"`
}

// ShowAccess prints every recipient with its staged file count, or, given one recipient, its
// groups, rules and files. It returns the same data for --json.
func ShowAccess(o Options, recipient ...string) (*AccessReport, error) {
	var key string
	if len(recipient) > 0 {
		if err := config.ValidateGroup(config.DefaultGroup, recipient); err != nil {
			return nil, err
		}
		key = recipient[0]
	}
	e, err := NewEnv(o)
	if err != nil {
		return nil, err
	}
	m, err := config.ReadManaged(filepath.Join(e.Root, ".sops.yaml"))
	if err != nil {
		return nil, err
	}
	if m == nil {
		ui.Infof("No managed policy found. Showing age recipients from staged filter=sops files only.")
	} else if m.Groups == nil {
		specs, err := config.BuildSpecs(e.Root, m.ProtectedPaths)
		if err != nil {
			return nil, err
		}
		m.ProtectedPaths = specPaths(specs)
		m.Groups = map[string][]string{config.DefaultGroup: m.Recipients}
	}
	files, err := e.Git.TrackedFilterPaths(func(value string) bool { return value == "sops" })
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	accessible := []string{}
	blobs := e.Git.Blobs()
	defer blobs.Close()
	for _, file := range files {
		blob, err := blobs.Read(":" + file)
		if err != nil {
			return nil, err
		}
		keys, err := sopsx.CipherRecipients(file, blob)
		if err != nil {
			return nil, fmt.Errorf("read recipients for %q: %w", file, err)
		}
		if m != nil && !slices.Equal(keys, config.UniqueRecipients(m.KeysFor(file))) {
			ui.Warnf("%s: staged recipients differ from the working policy", file)
		}
		for _, k := range slices.Compact(keys) {
			counts[k]++
			if k == key {
				accessible = append(accessible, file)
			}
		}
	}
	groups := map[string][]string{}
	if m != nil {
		for _, group := range m.GroupNames() {
			for _, k := range config.UniqueRecipients(m.Groups[group]) {
				groups[k] = append(groups[k], group)
				if _, seen := counts[k]; !seen {
					counts[k] = 0
				}
			}
		}
	}
	describe := func(k string) AccessRecipient {
		r := AccessRecipient{Recipient: k, Groups: groups[k], Files: counts[k]}
		if r.Groups == nil {
			r.Groups = []string{}
		}
		if m != nil {
			r.Name = m.RecipientNames[k]
		}
		return r
	}
	report := &AccessReport{Managed: m != nil, Files: len(files)}

	if key == "" {
		ui.Section("Age recipient / staged files / policy groups / name")
		for _, k := range slices.Sorted(maps.Keys(counts)) {
			r := describe(k)
			report.Recipients = append(report.Recipients, r)
			label := strings.Join(r.Groups, ", ")
			if label == "" {
				label = "(index only)"
			}
			if r.Name != "" {
				label += "  " + r.Name
			}
			ui.Printf("  %s  %d  %s", k, r.Files, label)
		}
		ui.Infof("%d recipient(s) across %d protected tracked file(s)", len(counts), len(files))
		return report, nil
	}

	r := describe(key)
	report.Recipient, report.Accessible = &r, accessible
	if m != nil {
		if r.Name != "" {
			ui.Infof("Recipient %s: %s", key, r.Name)
		}
		ui.Section("Groups")
		for _, group := range r.Groups {
			ui.Printf("  %s", group)
		}
		ui.Section("Configured rules (more specific paths take precedence)")
		for _, rule := range m.ProtectedPaths {
			group := m.GroupForRule(rule)
			if slices.Contains(m.Groups[group], key) {
				ui.Printf("  %s  [%s]", rule, group)
				report.Rules = append(report.Rules, AccessRule{rule, group})
			}
		}
	}
	ui.Section("Effective tracked files in the index")
	for _, file := range accessible {
		ui.Printf("  %s", file)
	}
	ui.Infof("%d accessible tracked file(s)", len(accessible))
	return report, nil
}
