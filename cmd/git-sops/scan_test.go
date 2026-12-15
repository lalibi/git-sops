package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type scanReport struct {
	Root                        string
	Scanned, Protected, Skipped int
	Findings                    []struct {
		Path                  string
		Line, Column          int
		EndColumn             int `json:"end_column"`
		Rule, Confidence      string
		Description, Redacted string
	}
}

func TestScanReportsSecretsOutsideProtectedFiles(t *testing.T) {
	s := newSandbox(t)
	repo := protectedRepo(t, s) // secrets/ holds "password": "hunter2", protected
	write(t, filepath.Join(repo, "config", "app.env"), "LOG_LEVEL=debug\nDB_PASSWORD=hunter22\n")

	var report scanReport
	jsonOf(t, s, repo, 1, &report, "scan")
	if report.Protected != 2 || len(report.Findings) != 1 {
		t.Fatalf("report = %+v", report)
	}
	f := report.Findings[0]
	if f.Path != "config/app.env" || f.Line != 2 || f.Column != 13 || f.EndColumn != 21 || f.Rule != "generic-secret" || f.Confidence != "medium" || f.Redacted != "hu******" {
		t.Errorf("finding = %+v", f)
	}

	human := s.gitSops(repo, "scan")
	if human.code != 1 || !strings.Contains(human.out, "config/app.env:2:13") || strings.Contains(human.out, "hunter22") {
		t.Errorf("scan exited %d:\n%s", human.code, human.out)
	}
	if cache, err := os.ReadFile(filepath.Join(repo, ".git", "git-sops", "scan-cache.json")); err != nil || strings.Contains(string(cache), "hunter22") {
		t.Errorf("cache missing or holds the value (%v):\n%s", err, cache)
	}

	// Limiting the scan to a path, and the cached result, report the same finding.
	report = scanReport{}
	jsonOf(t, s, repo, 1, &report, "scan", filepath.Join(repo, "config"))
	if len(report.Findings) != 1 || report.Protected != 0 {
		t.Errorf("scan config/ = %+v", report)
	}

	// An allow marker, then a .gitattributes exclusion, silence it.
	write(t, filepath.Join(repo, "config", "app.env"), "LOG_LEVEL=debug\n# git-sops:allow-next-line\nDB_PASSWORD=hunter22\n")
	report = scanReport{}
	jsonOf(t, s, repo, 0, &report, "scan")
	if len(report.Findings) != 0 {
		t.Errorf("allow marker ignored: %+v", report)
	}
	write(t, filepath.Join(repo, "config", "app.env"), "DB_PASSWORD=hunter22\n")
	attrs := read(t, filepath.Join(repo, ".gitattributes"))
	write(t, filepath.Join(repo, ".gitattributes"), attrs+"config/app.env -git-sops-scan\n")
	report = scanReport{}
	jsonOf(t, s, repo, 0, &report, "scan")
	if len(report.Findings) != 0 || report.Skipped == 0 {
		t.Errorf("-git-sops-scan ignored: %+v", report)
	}
}
