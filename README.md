# git-sops

Edit a secret as an ordinary file. When you run `git add`, Git sends it through SOPS and stages the encrypted version. Collaborators with the matching age key get the working file back, either as plaintext or kept encrypted on disk until they unseal it. This works with text configuration, certificates and binary backups on Windows, Linux and macOS.

## Install

Download a binary for your platform from the [releases page](https://github.com/lalibi/git-sops/releases), or build from source with Go 1.27.5 or newer. Release archives carry signed build provenance. To confirm that an archive was built by this repository's release workflow, run `gh attestation verify <archive> --repo lalibi/git-sops`.

```sh
go install github.com/lalibi/git-sops/cmd/git-sops@latest
```

Run `git-sops update` from any directory to install the latest stable GitHub release at the path of the running executable. The updater verifies the archive's SHA-256 before replacing the binary. It skips the download when your installed version is equal to or newer than the release. An unversioned build can update directly to the stable release. On Windows the previous executable stays beside the new one as `<executable>.git-sops-old`. `git-sops update --check` only reports whether a newer release exists, and exits with 1 if it does.

You need Git 2.55 or newer for config-based hooks, and a SOPS executable. If you manage SOPS separately, put it on your `PATH`. Otherwise run `git-sops install-sops`. Use `git-sops check` to see which executable and age identity this clone uses.

### PowerShell completion

To preview the profile block, install it in the current PowerShell host's profile, and load it in this session:

```powershell
git-sops completion powershell --show
git-sops completion powershell --install $PROFILE
. $PROFILE
```

The installer creates the profile if needed. It appends a loader between `# BEGIN git-sops PowerShell completion` and `# END git-sops PowerShell completion`. Repeating the install recognizes the markers and leaves the profile alone. To remove the setup, delete that block.

The loader calls the installed executable by its full path and sets `gs` as its alias. Try typing `gs sta` and pressing Tab. Command and flag suggestions come from the installed CLI, and repository-specific suggestions include recipient groups, public keys and protected rules. Running `git-sops completion powershell` without options still prints the full registration script.

### bash, zsh and fish completion

```sh
echo 'source <(git-sops completion bash)' >> ~/.bashrc
git-sops completion zsh > "${fpath[1]}/_git-sops"
git-sops completion fish > ~/.config/fish/completions/git-sops.fish
```

Open a new shell afterwards. The suggestions include commands, flags, recipient groups, public keys and protected rules.

## Protect your first file

From a Git repository containing the files you want to protect, run:

```sh
git-sops init --protect secrets/
git-sops status --protected
git-sops verify
git diff --cached --stat
git commit -m "Protect secrets with SOPS"
```

`init` creates a local age identity if needed. It writes the path and public recipient rules to `.gitattributes` and `.sops.yaml`, configures this clone’s filters and pre-commit hook, and stages the files. Back up your private identity outside the repository. Losing the last authorized key means losing the ability to decrypt those files.

To add one more file later, run `git-sops protect path/to/file`. A normal `git add` handles subsequent edits. To see exactly what the next commit will store for a file, use `git cat-file blob :path/to/file`. Git’s normal diff driver can show decrypted values.

## Give someone access

1. The collaborator clones the repository and runs `git-sops join`. If they need a new identity, the command generates one, prints its public `age1…` key, and exits with code 2. A fresh clone stays sealed, with ciphertext on disk, until they run `git-sops unseal`. See [Sealed worktrees](docs/sealed-worktrees.md).
2. A maintainer runs `git-sops add-recipient <public-age-key> --commit`, reviews the commit, and pushes it.
3. The collaborator pulls that commit and runs `git-sops join` again.

Run `git-sops access` to list the public keys and their file counts, or supply one public key to see its files. The CLI reads existing shared and grouped policies. Its next policy write uses the v2 format with indented path comments. Upgrade clients and CI before committing the updated policy. [Policy examples and compatibility](docs/policies.md#named-recipient-groups)

## Keep secrets encrypted at rest

Your age identity and your protected files can stay encrypted on disk. This works with Visual Studio, VS Code and `dotnet run` without code changes.

**Seal the key.** By default `keys.txt` is plaintext. `git-sops key seal` encrypts it with Windows DPAPI, so only your Windows account can read it, without prompting. Elsewhere it uses a passphrase. Use `--method passphrase` for a passphrase on Windows too. After a passphrase prompt, a key agent keeps the identity in memory for 8 hours. `git-sops key lock` forgets it sooner, and `git-sops key status` shows what is in use. `git-sops key rotate` replaces the key with a new one, one repository at a time. See [Protecting your age identity](docs/key-protection.md).

**Seal the worktree.** A sealed worktree keeps protected files as SOPS ciphertext on disk, so indexers, sync tools and agents reading the files see only encrypted values. Git behaves the same in both states: diffs show plaintext, commits store ciphertext, and `git status` stays clean. Fresh clones and new worktrees start sealed.

```sh
git-sops unseal --for 4h        # plaintext while you work, sealed again afterwards
git-sops seal                   # seal now; uncommitted edits are kept, encrypted
git-sops show secrets/db.json   # print one file without unsealing it
git-sops edit secrets/db.json   # unseal one file in your editor, then seal it again
git-sops run -f secrets/app.env -- npm start   # pass values as environment variables, still sealed
git-sops build-hook             # .NET: unseal before each build, so F5 just works
```

`git-sops status` and `git-sops check` show the worktree's state and remind you after a day unsealed. Run `git-sops join --unseal` for a clone that stays unsealed. See [Sealed worktrees](docs/sealed-worktrees.md).

## Security and operations

Structured SOPS files expose field names. Paths, commit messages, public recipients and earlier versions remain visible in Git. A trusted checkout can contain plaintext in files, diffs and build output. Review the policy and run `git-sops verify` in CI if you rely on it for contributor changes. For a pull request, `git-sops review <base>` lists added and removed recipients, rule changes and files that lost protection. It fails if any commit in the range wrote plaintext to a protected path. Add `--strict` to also fail on any access change. `git-sops scan` looks for likely secrets, such as tokens, private keys and values assigned to `password` or `api_key`, in files git-sops does not protect. `status`, `check`, `access`, `review`, `scan` and `update --check` print JSON with `--json`. [Security model and reporting](SECURITY.md)

| Task | Guide |
| --- | --- |
| Select paths, assign groups or inspect file formats | [Paths and recipients](docs/policies.md) |
| Move machines, grant or revoke access, use worktrees or troubleshoot filters | [Working with an encrypted repository](docs/operations.md) |
| Find secrets in files that are not protected | [Finding secrets outside protected files](docs/operations.md#finding-secrets-outside-protected-files) |
| Keep your age key encrypted at rest (DPAPI, passphrase, hardware) | [Protecting your age identity](docs/key-protection.md) |
| Keep protected files encrypted on disk, and unseal them only while you work | [Sealed worktrees](docs/sealed-worktrees.md) |
| Migrate git-crypt files or rewrite an existing history | [Migration and recovery](docs/migration.md) |
| Know what stays stable across releases, for scripts and CI | [Compatibility](docs/compatibility.md) |

## Build and test

For a local development build, run the PowerShell script:

```powershell
./scripts/build.ps1
```

The executable is written to `bin/git-sops.exe` on Windows or `bin/git-sops` on Linux and macOS. To build and test with Go directly:

```sh
go build -o bin/ ./cmd/git-sops
go vet ./...
go test -count=1 -timeout 30m ./...
```

The CLI tests create temporary repositories and use real Git and SOPS. Install both to run these tests. The mixed-version tests also use the local `v0.3.2` and `v0.5.1` Git tags. CI runs the suite on all three supported operating systems.

Command and flag definitions live in `cmd/git-sops`. For filter and index behavior, start in `internal/filter`. For policy parsing, see `internal/config`. Clone setup, recipient changes, migration and history operations live in separate files under `internal/setup`. `internal/sopsx` runs the SOPS executable, and decrypts the common shapes of SOPS files itself.

## Release

From the repository root in PowerShell 7.4 or newer, install PwshSpectreConsole once and preview the next release.

```powershell
Install-Module PwshSpectreConsole -Scope CurrentUser -MinimumVersion 2.0.0
./scripts/release.ps1
```

The preview lists commits since the highest reachable stable version tag in your clone. A breaking change (`!` before the header colon or a `BREAKING CHANGE:` or `BREAKING-CHANGE:` footer) bumps the major version, `feat` bumps minor, and `fix` or `perf` bumps patch. The largest bump wins, including before 1.0. Other commit types alone skip the release. With no previous release, calculation starts at `v0.0.0`.

Commit the changes you want to release on `main`, then publish.

```powershell
./scripts/release.ps1 -Publish
```

Publishing fetches tags from `origin`, recalculates against its published tags, and pushes the reviewed commit and an annotated version tag together. The script uses the GitHub CLI (`gh`) to show each test step's progress side by side for Linux, Windows, and macOS. After the workflow succeeds, the script verifies that all six platform archives and `checksums.txt` are available and prints the release URL. Sign in with `gh auth login` before publishing.

To check an existing release or resume an interrupted watch, run `./scripts/release.ps1 -WatchTag v0.4.0` with the tag you want to follow. To preview the archives locally, run `goreleaser release --snapshot --clean`.

[MIT license](LICENSE)
