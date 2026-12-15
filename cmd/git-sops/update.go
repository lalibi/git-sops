package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/lalibi/git-sops/internal/ghrelease"
	"github.com/lalibi/git-sops/internal/setup"
	"github.com/lalibi/git-sops/internal/ui"
	"github.com/spf13/cobra"
	"golang.org/x/mod/semver"
)

const releaseRepo = "lalibi/git-sops"
const maxUpdateSize = 64 << 20

func newUpdateCommand() *cobra.Command {
	var check, asJSON bool
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Update this git-sops executable to the latest stable GitHub release",
		Long: `Installs the latest stable GitHub release at the path of the running executable.

With --check, only reports whether a newer release exists and exits with 1 if it does.
--check --json prints the installed and latest versions for scripts and editors.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if asJSON && !check {
				return errors.New("--json works only with --check")
			}
			if check {
				startJSON(asJSON)
				return reportUpdate(cmd.Context(), &http.Client{Timeout: time.Minute}, installedVersion(), asJSON)
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			return updateExecutable(cmd.Context(), &http.Client{Timeout: 5 * time.Minute}, exe, installedVersion())
		},
	}
	cmd.Flags().BoolVar(&check, "check", false, "only report whether a newer release exists")
	cmd.Flags().BoolVar(&asJSON, "json", false, "with --check, print the result as JSON")
	return cmd
}

// installedVersion returns this executable's version, such as v0.12.0, or "dev" when it has
// none. Release builds set it with ldflags. go build and go install embed the module version
// from the VCS tag, or a pseudo-version for a commit after it.
func installedVersion() string {
	if version != "dev" {
		return "v" + strings.TrimPrefix(version, "v")
	}
	if info, ok := debug.ReadBuildInfo(); ok && semver.IsValid(info.Main.Version) {
		return info.Main.Version
	}
	return "dev"
}

// latestRelease looks up the latest stable release.
func latestRelease(ctx context.Context, client *http.Client) (*ghrelease.Release, error) {
	release, err := ghrelease.Lookup(ctx, client, releaseRepo, "latest")
	if err != nil {
		return nil, err
	}
	tag := release.Tag
	if release.Draft || release.Prerelease || !semver.IsValid(tag) || semver.Prerelease(tag) != "" {
		return nil, fmt.Errorf("expected a stable git-sops release, got %q", tag)
	}
	return release, nil
}

// updateFrom reports whether update installs tag over current. An unversioned build always does.
func updateFrom(current, tag string) bool {
	return !semver.IsValid(current) || semver.Compare(current, tag) < 0
}

type updateCheck struct {
	Installed       string `json:"installed"`
	Latest          string `json:"latest"`
	UpdateAvailable bool   `json:"update_available"`
	ReleaseURL      string `json:"release_url"`
}

func checkUpdate(ctx context.Context, client *http.Client, current string) (updateCheck, error) {
	release, err := latestRelease(ctx, client)
	if err != nil {
		return updateCheck{}, err
	}
	url := release.URL
	if url == "" {
		url = "https://github.com/" + releaseRepo + "/releases/tag/" + release.Tag
	}
	return updateCheck{Installed: current, Latest: release.Tag, UpdateAvailable: updateFrom(current, release.Tag), ReleaseURL: url}, nil
}

func reportUpdate(ctx context.Context, client *http.Client, current string, asJSON bool) error {
	report, err := checkUpdate(ctx, client, current)
	if err != nil {
		return err
	}
	if asJSON {
		if err := printJSON(report); err != nil {
			return err
		}
	}
	if !report.UpdateAvailable {
		ui.Okf("No update needed (installed %s, latest release %s).", current, report.Latest)
		return nil
	}
	ui.Infof("git-sops %s is available (installed %s): %s", report.Latest, current, report.ReleaseURL)
	return &setup.ExitCodeError{Code: 1, Message: "Run git-sops update to install it."}
}

func updateExecutable(ctx context.Context, client *http.Client, exe, current string) error {
	target, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return err
	}
	original, err := os.Stat(target)
	if err != nil {
		return err
	}
	release, err := latestRelease(ctx, client)
	if err != nil {
		return err
	}
	tag := release.Tag
	if !updateFrom(current, tag) {
		ui.Okf("No update needed (installed %s, latest release %s).", current, tag)
		return nil
	}

	name := fmt.Sprintf("git-sops_%s_%s_%s", strings.TrimPrefix(tag, "v"), runtime.GOOS, runtime.GOARCH)
	binaryName := "git-sops"
	if runtime.GOOS == "windows" {
		name += ".zip"
		binaryName += ".exe"
	} else {
		name += ".tar.gz"
	}
	for _, asset := range release.Assets {
		if asset.Name != name {
			continue
		}
		raw, ok := strings.CutPrefix(asset.Digest, "sha256:")
		sum, err := hex.DecodeString(raw)
		if !ok || err != nil || len(sum) != sha256.Size {
			return fmt.Errorf("missing valid GitHub SHA-256 for %s", name)
		}
		if asset.Size > maxUpdateSize {
			return fmt.Errorf("release archive %s exceeds %d bytes", name, maxUpdateSize)
		}
		var archive bytes.Buffer
		if err := asset.Download(ctx, client, &archive, sum); err != nil {
			return err
		}
		if err := installUpdate(target, original, binaryName, archive.Bytes()); err != nil {
			return err
		}
		ui.Okf("Updated git-sops to %s at %s", tag, target)
		return nil
	}
	return fmt.Errorf("release %s has no archive %s", tag, name)
}

func installUpdate(target string, original os.FileInfo, binaryName string, archive []byte) error {
	staged, err := os.CreateTemp(filepath.Dir(target), ".git-sops-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	err = extractUpdate(archive, binaryName, staged)
	if err == nil {
		err = staged.Chmod(original.Mode().Perm())
	}
	closeErr := staged.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	info, err := os.Stat(target)
	if err != nil {
		return err
	}
	if !os.SameFile(original, info) {
		return fmt.Errorf("%s changed during the download, rerun update", target)
	}
	if runtime.GOOS != "windows" {
		return os.Rename(staged.Name(), target)
	}
	// Windows permits renaming a running executable but keeps its image
	// locked until exit. Rotate one backup beside the active executable.
	backup := target + ".git-sops-old"
	if _, err := os.Lstat(backup); err == nil {
		old, err := buildinfo.ReadFile(backup)
		if err != nil || old.Path != "github.com/"+releaseRepo+"/cmd/git-sops" {
			return fmt.Errorf("move the existing file %s before updating", backup)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(target, backup); err != nil {
		return err
	}
	if err := os.Rename(staged.Name(), target); err != nil {
		if restoreErr := os.Rename(backup, target); restoreErr != nil {
			return fmt.Errorf("install failed (%v), restore %s manually: %w", err, backup, restoreErr)
		}
		return err
	}
	return nil
}

func extractUpdate(data []byte, binaryName string, dest io.Writer) error {
	var src io.Reader
	var size int64
	if strings.HasSuffix(binaryName, ".exe") {
		archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return err
		}
		for _, file := range archive.File {
			if file.Name == binaryName && file.Mode().IsRegular() {
				r, err := file.Open()
				if err != nil {
					return err
				}
				defer r.Close()
				src, size = r, int64(file.UncompressedSize64)
				break
			}
		}
	} else {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return err
		}
		defer gz.Close()
		archive := tar.NewReader(io.LimitReader(gz, maxUpdateSize))
		for {
			header, err := archive.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if header.Name == binaryName && header.Typeflag == tar.TypeReg {
				src, size = archive, header.Size
				break
			}
		}
	}
	if src == nil || size <= 0 || size > maxUpdateSize {
		return fmt.Errorf("archive lacks a valid %s executable", binaryName)
	}
	n, err := io.Copy(dest, io.LimitReader(src, size+1))
	if err == nil && n != size {
		return fmt.Errorf("incorrect size for archived executable %s", binaryName)
	}
	return err
}
