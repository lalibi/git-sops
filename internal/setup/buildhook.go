package setup

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/lalibi/git-sops/internal/ui"
)

// BuildHookFile is the MSBuild file that .NET builds import automatically from the repository root.
const BuildHookFile = "Directory.Build.targets"

const buildHookDeclinedKey = "git-sops.buildHook"

// BuildHook unseals a sealed worktree before every .NET build, so F5 in Visual Studio or
// VS Code and `dotnet run` find plaintext configuration without code changes.
const BuildHook = `<Project>
  <!--
    git-sops: decrypt protected files before building, so F5 and dotnet run work in a sealed worktree.
    It does nothing in an unsealed worktree. Seal again with: git-sops seal
    Skip it with -p:GitSopsUnseal=false. Without git-sops on PATH the build only shows a warning.
  -->
  <Target Name="GitSopsUnseal" BeforeTargets="BeforeBuild"
          Condition="'$(GitSopsUnseal)' != 'false' And '$(DesignTimeBuild)' != 'true'">
    <Exec Command="git-sops unseal --if-sealed --quiet"
          WorkingDirectory="$(MSBuildThisFileDirectory)"
          ContinueOnError="true" />
  </Target>
</Project>
`

// InstallBuildHook writes Directory.Build.targets at the repository root. It never replaces an
// existing file; it reports false so the caller can show the snippet to merge by hand.
func InstallBuildHook(root string) (bool, error) {
	path := filepath.Join(root, BuildHookFile)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, writeErr := f.WriteString(BuildHook)
	return true, errors.Join(writeErr, f.Close())
}

// OfferBuildHook asks once per clone, and only in .NET repositories without the file.
func OfferBuildHook(e *Env) {
	if !ui.Interactive() {
		return
	}
	if _, err := os.Stat(filepath.Join(e.Root, BuildHookFile)); err == nil {
		return
	}
	if v, _ := e.Git.Output("config", "--get", buildHookDeclinedKey); v == "declined" {
		return
	}
	projects, err := e.Git.ZList("ls-files", "-z", "--", "*.csproj", "*.fsproj", "*.vbproj", "*.sln", "*.slnx")
	if err != nil || len(projects) == 0 {
		return
	}
	yes, err := ui.Confirm(
		"Create "+BuildHookFile+" so .NET builds unseal protected files first?",
		"F5 and dotnet run then find plaintext configuration in a sealed worktree, without code changes. The file is committed like any other; collaborators without git-sops only see a build warning.",
		false)
	if err != nil {
		return
	}
	if !yes {
		_, _ = e.Git.Run(nil, "config", "--local", buildHookDeclinedKey, "declined")
		ui.Infof("Not created. Run %s later if you change your mind.", ui.Code("git-sops build-hook"))
		return
	}
	if _, err := InstallBuildHook(e.Root); err != nil {
		ui.Warnf("Could not write %s: %v", BuildHookFile, err)
		return
	}
	ui.Okf("Wrote %s; review and commit it.", BuildHookFile)
}
