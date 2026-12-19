# Compatibility

git-sops follows [semantic versioning](https://semver.org). From 1.0.0, everything this page lists as stable keeps working in every later 1.x release. Changing it takes a new major version, and that release's notes say what to do. Patch releases fix bugs. Minor releases add commands, flags, settings and JSON fields. Until 1.0.0, a minor release can still change what this page lists, and its notes say how to adapt.

git-sops is a command, not a Go library: its packages are internal and can change in any release.

## Repositories and clones

A repository and a clone set up by an earlier release keep working after you update.

- **`.sops.yaml`.** git-sops reads every policy header it has written: `# Managed by git-sops (v2)`, `# Managed by git-sops (recipient groups v2)`, their v1 forms, and `# Managed by Initialize-SopsGit.ps1` from the PowerShell script.
- **`.gitattributes`.** The block between `# BEGIN SOPS TRANSPARENT ENCRYPTION` and `# END SOPS TRANSPARENT ENCRYPTION`, the `filter=sops`, `diff=sops` and `merge=sops` attributes, and `sops-format`.
- **Clone settings.** Git keeps running the commands that `init` and `join` stored, so these keep their arguments:

  | Setting | Runs |
  | --- | --- |
  | `filter.sops.process` | `git-sops filter-process` |
  | `filter.sops.clean`, `filter.sops.smudge` | `git-sops clean %f`, `git-sops smudge %f` |
  | `diff.sops.textconv` | `git-sops textconv` |
  | `merge.sops.driver` | `git-sops merge %O %A %B %P %L` |
  | `hook.sops-index.command` | `git-sops verify` |

- **Build hook.** A committed `Directory.Build.targets` runs `git-sops unseal --if-sealed --quiet`, and `-p:GitSopsUnseal=false` skips it.
- **Settings.** `git-sops.worktreeDefault`, `git-sops.unsealReminder`, and `git-sops.buildHook`, which records that you declined the build hook.
- **Scan exclusions.** The `git-sops-scan` attribute, where `-git-sops-scan` skips a path, and the `git-sops:allow` and `git-sops:allow-next-line` markers in files.

A release that changes the `.sops.yaml` format gives it a new header. Older releases treat a header they do not know as a hand-written policy and refuse to edit it rather than overwrite it. Update collaborators and CI before you commit a policy in a new format; the release notes say when one arrives. See [`.sops.yaml`](policies.md#sopsyaml-deciding-which-age-recipients-can-encryptdecrypt).

Installing an older release over a newer one is not supported. Settings the newer release wrote can need repair, as with [`filter-process` before v0.9.0](operations.md#filter-process-fails-after-installing-an-older-git-sops).

## Your age key

The key stays where SOPS looks for it: `SOPS_AGE_KEY_FILE`, else `keys.txt` under `sops/age` in your user configuration directory. Its protected forms keep their format, so a later release unlocks a key that an earlier one protected:

- `keys.txt.age`, encrypted with a passphrase
- `keys.txt.dpapi`, wrapped with Windows DPAPI
- `keys.txt.pub`, the public recipients of a protected key
- the retired keys that `key rotate` keeps at the end of the key file until `key rotate --finish`

## Command line

Commands and flags in `git-sops --help` and each command's help are stable. A renamed command or flag keeps working under its old name, hidden from help and completion, until the next major release: `git-sops key protect` still runs `key seal`.

These environment variables are stable:

| Variable | Effect |
| --- | --- |
| `GIT_SOPS_EDITOR` | Editor for `git-sops edit` |
| `GIT_SOPS_TIMEOUT` | Time limit for each SOPS run |
| `GIT_SOPS_JOBS` | How many files `seal` and `unseal` work on at once |
| `GIT_SOPS_NATIVE_DECRYPT` | `0` starts SOPS for every decryption |
| `GIT_SOPS_AGENT_SOCK` | Socket of the key agent |
| `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE` | The age key, as SOPS defines them |
| `GITHUB_TOKEN`, `GH_TOKEN` | Token for GitHub API requests by `update` and `install-sops` |
| `NO_COLOR` | Plain output without colour |

Human-readable output is for people: wording, colour and layout can change in any release. Scripts should read `--json` and exit codes.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | The command failed, or found what it checks for: `status` (index problems), `check` (something required is broken), `review` (plaintext in the range, or with `--strict` any access change), `verify` (the staged files fail its check), `scan` (a likely secret), `update --check` (a newer release) and the merge driver (a conflict) |
| `2` | `join` generated a new identity that cannot decrypt the repository yet |
| `130` | Cancelled at a prompt |

`git-sops run` exits with the code of the command it ran.

### JSON output

`status`, `check`, `access`, `review`, `scan` and `update --check` print one JSON document with `--json`. Its first field is `schema_version`, currently `1`. [Scripts and CI](operations.md#scripts-and-ci) lists the fields. Which values `scan` reports can change in any release as its rules improve; its fields follow the rules below.

- New fields can appear in any release. Ignore fields you do not know.
- Within one `schema_version`, a field keeps its name, type and meaning. Removing, renaming or redefining a field raises `schema_version`, and the release notes say so.
- A field with a fixed set of values, such as `index` in `status` or `status` in `check`, gains a new value only with a new `schema_version`.
- In `check`, `label`, `value` and `details` are text for people: rows can be added and reworded. Base decisions on `ok`, `warnings`, and each row's `section` and `status`.

## Updates and platforms

- Archives keep their names, `git-sops_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows), next to `checksums.txt`, so `git-sops update` in any 1.x release can install any later one.
- Releases are built for Linux, macOS and Windows on amd64 and arm64.
- git-sops needs Git 2.55 or newer and SOPS. `git-sops install-sops` installs the SOPS release that git-sops is tested with. A minor release can raise either requirement; its notes say so.

## Not covered

These are internal and can change in any release:

- Hidden commands and flags not listed above, such as `key agent` and `seal --auto-at`
- The key agent's protocol
- The seal state git-sops keeps inside the Git directory
- Variables used only by the test suite, such as `GIT_SOPS_FAKE_SOPS`
