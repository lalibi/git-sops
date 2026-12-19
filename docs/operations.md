# Working with an encrypted repository

## Preparing commits

To inspect the Git index, run `git-sops status`. You can limit the check to repository-root-relative files, directories, or quoted patterns:

```powershell
git-sops status secrets/ observability/portal.env
git-sops status --protected '**/*.env'
```

`'*.env'` selects root-level files and `'**/*.env'` includes subdirectories. Counts and the exit status apply to the selected tracked files. The `--protected` and `--unprotected` flags filter the displayed rows and still count issues in the selection.

`init`, `protect`, `unprotect`, `add-recipient`, `remove-recipient`, and `migrate-git-crypt` stage their repository changes by default. Add `--commit` to create a commit after encryption and validation:

```powershell
git-sops init --protect "secrets/,Web.config" --commit
git-sops protect src/Worker/service-secrets.txt --commit
git-sops unprotect examples/ --commit
git-sops add-recipient age1... --commit
git-sops remove-recipient age1... --commit
git-sops migrate-git-crypt --protect secrets/ --commit
```

With `--commit`, the index and tracked working tree must be clean before the operation starts. Finish any active merge, rebase, cherry-pick or revert first. Unrelated untracked files are left alone. `--commit` cannot be combined with `--no-stage`.

The generated message uses the repository's conventional format and lists the affected files and folders, keeping trailing `/` characters for folders. For example:

```text
chore(git-sops): 🔐 Configure transparent file encryption

Protect the following paths:
- secrets/
- Web.config
```

Recipient-change messages also list the public age recipients added or removed and the protected paths re-encrypted. Private keys and file contents are never included in the generated message. Override the complete message with `--message`:

```powershell
git-sops protect config/ --commit --message "chore(config): 🔐 Encrypt application configuration"
```

`--message` requires `--commit` and cannot be empty. Commits use normal Git hooks, identity settings and signing configuration. If committing fails, the command reports failure and leaves the prepared changes staged for inspection and a normal `git commit` retry. Empty commits are skipped; adding an already configured recipient does not re-encrypt files or create another commit. An `unprotect` invocation that only warns and skips paths also creates no commit.

`join`, `decrypt`, `install-sops`, and `encrypt-history` do not accept these flags: they perform local setup, produce output, or rewrite existing commits.

## Creating an age identity

`git-sops init` and `git-sops join` create an identity automatically when none exists. It is written in the key location SOPS reads:

| OS | Key file |
| --- | --- |
| Windows | `%APPDATA%\sops\age\keys.txt` |
| Linux | `$XDG_CONFIG_HOME/sops/age/keys.txt` (default `~/.config/sops/age/keys.txt`) |
| macOS | `~/Library/Application Support/sops/age/keys.txt` |

`SOPS_AGE_KEY_FILE` overrides the location. The file is restricted to the current user (`0600` on Unix, a protected, owner-only DACL on Windows). To keep it encrypted at rest, see [Protecting your age identity](key-protection.md).

### Generate the private key manually

Optional; use the `age-keygen` tool from [age](https://github.com/FiloSottile/age) if you prefer to manage the key yourself:

```text
age-keygen -o <key file from the table above>
```

Restrict access to your account when creating a key manually. The git-sops generator applies those permissions before writing the identity.

### Obtain the public recipient

```text
age-keygen -y <key file>
```

`git-sops check` also prints the recipient of the local identity.

Example:

```text
age1xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

Only the public `age1...` recipient goes into the repository.

## Using `--no-stage`

`--no-stage` leaves staging under your control. When introducing SOPS protection to files that are **already tracked as plaintext**, stage the configuration **and the protected files before committing**:

```text
git add .gitattributes .sops.yaml secrets appsettings.json

git hook run pre-commit

git commit -m "Protect secrets with SOPS"
```

Do not commit a new `.gitattributes` rule that marks an already-tracked plaintext file as `filter=sops` while leaving that file's plaintext blob in the index. The validator intentionally treats that as unsafe and rejects the commit.

If you require separate infrastructure and secret-history commits, introduce the infrastructure before activating the protection rules, rather than bypassing validation.

## Fresh clone / new machine

A fresh clone does **not** inherit local Git filter configuration.

That is intentional.

Before setup, protected files will normally appear in their encrypted repository form.

### Same user, new machine: reuse the private identity

Securely transfer the age private key file from the old trusted machine (see the key location table in [Creating an age identity](#creating-an-age-identity)). Do not transfer it through Git.

After cloning:

```text
git-sops join --age-key /secure/sops-age-keys.txt
```

The command:

- requires SOPS to be available;
- imports the private identity;
- configures the local filter;
- configures the pre-commit hook;
- keeps a fresh clone sealed (ciphertext on disk), or with `--unseal` decrypts the encrypted working-tree copies and verifies that re-adding the plaintext maps to exactly the same index ciphertext. See [Sealed worktrees](sealed-worktrees.md);
- runs the validator.

Final checks:

```text
git status --short
git hook list --show-scope pre-commit
```

`git status --short` should be empty.

### Same user, key already installed

If the age key file is already present:

```text
git-sops join
```

## Collaborator onboarding with an independent age key

Using a different age identity for each collaborator is preferable to sharing one private key.

### Step 1 — collaborator generates an identity

The collaborator clones the repository and runs:

```text
git-sops join
```

If no local age identity exists, the command generates one and prints the **public** recipient:

```text
age1...
```

At this stage the collaborator cannot decrypt existing files yet, and the command exits with code `2`.

They send only that public recipient to the maintainer. Never send or commit an `AGE-SECRET-KEY-...` value.

Alternatively, generate the identity manually with `age-keygen` and send the output of `age-keygen -y`, as described in [Creating an age identity](#creating-an-age-identity).

### Step 2 — maintainer adds the recipient

On a machine that already has access:

```text
git-sops add-recipient --name "Alex Morgan" age1...
```

The optional `--name` identifies one public key in the repository. Run `git-sops access` to see the names alongside the keys. To rename a collaborator, repeat the command with their current key and group. A name change alone leaves the encrypted files untouched. The interactive `git-sops add-recipient` prompt also accepts a name.

The label appears immediately above its key as an indented `# recipient-name: Alex Morgan` comment. The CLI reads v0.5.0 label comments and converts them the next time it writes the policy. The rewritten policy uses the v2 header and requires an upgraded client for further policy edits.

The tracked working tree must be clean, and `.sops.yaml` must have been generated by `git-sops` (or the earlier PowerShell script); a hand-written `.sops.yaml` is rejected.

The command:

- adds the public recipient to the managed `.sops.yaml`;
- freshly re-encrypts every tracked protected file for the updated recipient set;
- preserves the plaintext files in the maintainer's working tree;
- directly updates the Git index with the new ciphertext;
- confirms that normal clean-filter processing preserves that ciphertext;
- runs the pre-commit validator.

Review:

```powershell
git status
git diff --cached
git hook run pre-commit
```

Then commit and push:

```powershell
git commit -m "Grant SOPS access to collaborator"
git push
```

### Step 3 — collaborator pulls and joins again

```text
git pull

git-sops join
```

The existing collaborator private key can now decrypt the new SOPS metadata.

Verify as in the Quick start: `git status --short` should be empty and `git hook run pre-commit` should report `SOPS index validation passed.`

## Adding a new protected file later

Use `protect` to add files or directories to an initialized repository without replacing existing rules or recipients:

```powershell
git-sops protect src/Worker/service-secrets.txt
git-sops protect '**/*.env'
git-sops protect --protect "secrets/,appsettings.json"
git-sops protect --protect config/ --protect credentials.txt
git-sops verify
git diff --cached
git commit -m "Protect additional files"
```

Paths are relative to the repository root. Quote wildcard patterns so the shell passes them to git-sops as one rule. `'**/*.env'` covers `.env`, `app.env` and matching files in every subdirectory, including files added later. `'*.env'` covers only the repository root. New files ignored by Git stay untracked.

CSV parsing applies to `--protect`. Quote paths containing spaces. For a literal comma in a filename, use a positional argument. End directory paths with `/` when the directory does not currently exist. Already tracked plaintext is re-encrypted and staged, while working copies remain plaintext. These commands require a clean tracked working tree.

`init --protect` remains available for replacing the **complete** managed path set. It preserves existing recipients, but use `unprotect` when removing protection so the old encrypted index entry is converted to plaintext explicitly.

### Removing protection

Remove secrets from a file before publishing its plaintext, then commit that edit. To remove a complete configured rule:

```powershell
git-sops unprotect appsettings.json
git-sops unprotect --protect "secrets/,credentials.txt"
git-sops verify
git diff --cached
git commit -m "Publish files that no longer need encryption"
```

`unprotect` updates both configuration files and stages current contents as **plaintext**. It preserves recipients and all remaining rules. Earlier encrypted versions remain encrypted in history. Removing the last rule leaves an initialized repository with no protected paths; a later plain `init` preserves that empty set.

Only complete rules can be removed. If `secrets/` is protected, `unprotect secrets/token.txt` warns and skips the file, leaving it protected: individual exclusions are not supported. An explicitly configured child rule still covered by a remaining folder rule is also skipped with a warning. If every requested path is skipped, the command succeeds without changing configuration, the index or working files, even when changes are already staged. Other valid complete rules in the same invocation are processed normally. Independently configured child rules remain protected when their parent rule is removed. Files still covered by unmanaged attributes cause the operation to fail and restore the previous policy, index and touched files.

This is useful for public defaults, example files, or configuration that now references an external secret store. It is not a way to revoke access to previously disclosed secrets.

## Finding secrets outside protected files

`git-sops scan` reads the tracked files and the untracked files Git does not ignore, skips the ones git-sops protects, and reports values that look like secrets. It prints where each one is and the first few characters, never the whole value.

```text
git-sops scan                              # the whole worktree
git-sops scan config/ appsettings.json     # some files or directories
git-sops scan --min-confidence low         # also long random-looking strings
```

| Confidence | What it finds |
| --- | --- |
| `high` | Credentials in a published format: age secret keys, private keys, GitHub, GitLab, AWS, Slack, Stripe, Google, Anthropic, OpenAI and npm tokens |
| `medium` (default) | Values assigned to names such as `password`, `secret`, `token` or `api_key`, in code, JSON, YAML, `.env`, INI, XML and connection strings; JSON Web Tokens; passwords in URLs |
| `low` | Long strings that look randomly generated |

A password a person chose, such as `hunter2`, is found by its name, not by how random it looks. Names that hold something else are left out, such as `TokenUrl`, `PasswordLength` or `secretName`, and so are values that are references or placeholders, such as `${DB_PASSWORD}`, `{{ .Values.password }}` or `changeme`. In code, only quoted values count. In test files and fixtures, `medium` findings are reported as `low`, because they are usually sample data. An age secret key counts only when its checksum is valid, so placeholders such as `AGE-SECRET-KEY-1QQQ…` are not reported.

To silence a finding:

- put `git-sops:allow` on the line, or `git-sops:allow-next-line` in a comment on the line above;
- add `<path> -git-sops-scan` to `.gitattributes` to skip a file or pattern;
- protect the file with `git-sops protect <path>`. If it was committed before, its plaintext stays in history: change the secret if it was pushed.

Binary files, files over 1 MiB, lockfiles, minified files and source maps are skipped. Results are cached per file in `<git-dir>/git-sops/scan-cache.json`, which holds only the shortened values, so a repeated scan reads only files whose size or modification time changed. `--no-cache` reads everything again.

`scan` exits with 1 when it finds something at or above `--min-confidence`. The [VS Code extension](../editors/vscode/README.md) runs it in the background and shows the findings in the Problems panel.

## Git worktrees

The design avoids storing repository encryption state in a fixed `.git/git-crypt`-style directory.

The local Git configuration is shared appropriately by linked worktrees, while each worktree has its own index.

Each worktree is sealed or unsealed independently, and a new worktree starts sealed. See [Sealed worktrees](sealed-worktrees.md). To test:

```text
git worktree add ../repo-feature -b feature/example

cd ../repo-feature

git-sops unseal
cat secrets/secrets.txt
git status --short
```

After `unseal`, the protected working-tree file should be plaintext and the status clean.

Check the committed blob:

```powershell
git show HEAD:secrets/secrets.txt
```

It should be encrypted.

## Decrypt without Git

`git-sops decrypt` needs only `sops` and an age key, not Git or the repository filter. It suits CI and deploy scripts.

```text
# one file to stdout
git-sops decrypt secrets/db.json

# every encrypted file under a directory, overwritten with plaintext
git-sops decrypt --in-place --recursive secrets/
```

When walking a directory, files that are not SOPS ciphertext are left alone. Only decrypt in place in a throwaway checkout: the files become plaintext on disk.

## Scripts and CI

`status`, `check`, `access`, `review`, `scan` and `update --check` accept `--json`. Standard output then carries one JSON document, and the usual report goes to standard error, so CI logs still show it. Exit codes stay the same: `status` exits with 1 when the index has problems, `check` when something required is broken, `review` when it finds plaintext (or, with `--strict`, any access change), `scan` when it finds a likely secret, and `update --check` when a newer release exists.

Every document starts with `"schema_version": 1`. New fields can appear in any release, so ignore fields you do not know. A field is removed, renamed or changes meaning only together with a new `schema_version`. Check the number if your script depends on the exact shape. See [Compatibility](compatibility.md).

```sh
git-sops status --json | jq -r '.files[] | select(.problem) | .path'
git-sops review --json --strict "$BASE_SHA" > review.json
```

| Command | Main fields |
| --- | --- |
| `status` | `tracked`, `protected`, `issues`, `worktree.sealed`, `worktree.unsealed_until`, and `files[]` with `path`, `protected`, `index` (`encrypted`, `plaintext`, `unmerged` or `submodule`) and `problem` |
| `check` | `ok`, `warnings`, `repository`, and `checks[]` with `section`, `status` (`ok`, `warn`, `fail` or `info`), `label`, `value` and `details` |
| `access` | `managed`, `files`, and `recipients[]` with `recipient`, `name`, `groups` and `files`. Given a recipient: `recipient`, `rules[]` and `accessible_files` |
| `review` | `base`, `head`, `changed`, `recipients_added`, `recipients_removed`, `rules_added`, `rules_removed`, `rules_reassigned`, `no_longer_protected`, `newly_protected`, `versions_checked`, and `plaintext[]` with `path` and `blob` |
| `scan` | `root`, `scanned`, `protected`, `skipped`, and `findings[]` with `path`, `line`, `column`, `end_column` (UTF-16 units from 1, as editors count), `rule`, `confidence` (`low`, `medium` or `high`), `description` and `redacted` |
| `update --check` | `installed` (`dev` for a build without a version), `latest`, `update_available` and `release_url` |

## Recovery and troubleshooting

### `error loading config: no matching creation rules found`

The filename supplied through `--filename-override` did not match a `.sops.yaml` `path_regex`.

Check both:

```text
cat .sops.yaml
git check-attr -a -- path/to/file
```

The generated `path_regex` accepts both `/` and `\` as separators (`[\\/]`); keep that if you edit it by hand.

### Working tree contains ciphertext after clone

The repository has not been bootstrapped locally yet.

Run:

```text
git-sops join
```

with a usable local age identity.

### `git status` shows a protected file modified immediately after bootstrap

Check whether a normal clean-filter pass produces the same blob:

```text
before=$(git rev-parse ':path/to/file')
git add -- path/to/file
after=$(git rev-parse ':path/to/file')
[ "$before" = "$after" ] && echo same
```

Expected: `same`.

`git-sops join` already performs this check automatically.

### Repeated `git add` changes the blob hash

That indicates the stable-ciphertext logic is not functioning. Run the check from the previous entry; for unchanged plaintext it must print `same`.

### SOPS cannot find the age key

Run:

```text
git-sops check
```

It prints the key file in use and the recipient derived from it. The recipient should be listed in the encrypted file's SOPS metadata.

### `the age identity is passphrase-protected and locked`

The identity is passphrase-protected, and the command ran without a terminal, for example from an IDE, so git-sops could not ask for the passphrase. Run `git-sops key unlock` in a terminal, then retry, or rerun the command in a terminal. If the failed command was a checkout, run `git checkout -- <path>` again afterwards to restore the file. See [Protecting your age identity](key-protection.md).

### Filter executable is missing

Git runs `git-sops` through the filter config. Verify that it resolves and that SOPS is available:

```text
git-sops check
```

`init` and `join` store the quoted absolute path of the running `git-sops` executable in the filter, diff, merge and hook commands. This also works when a GUI Git client's `PATH` differs from your terminal's. Keep the executable in a stable location; if you move it, rerun `join` using its new path.

Older setups may refer to the bare `git-sops` command. A GUI client's reset, checkout or commit can then fail with `git-sops: command not found` even if the command works in your terminal. Rebuild or install the updated executable, then run it by its full path against the affected repository:

```powershell
& 'C:\path\to\git-sops.exe' -C 'C:\path\to\affected-repo' join
git -C 'C:\path\to\affected-repo' config --local --get filter.sops.clean
```

The configured command should start with the quoted absolute executable path, rather than bare `git-sops`. `join` repairs these local commands without rewriting history.

### `filter-process` fails after installing an older git-sops

`join` configures `filter.sops.process`, so Git starts one `git-sops filter-process` for a whole command instead of one process per file. Releases before v0.9.0 do not have that command. If you replace the executable with an older release, Git reports that the filter process failed to start. Remove the setting so Git falls back to the per-file filters:

```text
git config --local --unset filter.sops.process
```

### Git waits on SOPS, then reports that it was stopped

Each SOPS run is stopped after 5 minutes, so a SOPS waiting for a hardware key or a prompt nobody can see does not freeze Git or your IDE. Set `GIT_SOPS_TIMEOUT` to a Go duration such as `15m` to allow longer, or to `0` to turn the limit off.

### Seal and unseal run several SOPS processes at once

Starting SOPS takes far longer than the decryption itself, so `seal` and `unseal` work on up to eight files at once, one SOPS process each. With an age plugin identity, such as a YubiKey, or a key from `SOPS_AGE_KEY_CMD`, they take one file at a time, so touch and PIN prompts never overlap. Set `GIT_SOPS_JOBS` to choose the number yourself: `1` when your key asks for something on every decryption in a way git-sops cannot tell, or when security software objects to several SOPS processes at once.

### git-sops decrypts some files without SOPS

Starting SOPS costs about as much as everything else a Git command does for a file, so git-sops decrypts the most common files itself: binary and dotenv files encrypted for age recipients. It follows the SOPS 3.13 file format, checks the file's MAC as SOPS does, and prints the same plaintext byte for byte. Everything else goes to SOPS: JSON, YAML and INI files, key groups, comment encryption rules, metadata it does not know, age plugin identities such as a YubiKey, keys from `SOPS_AGE_KEY_CMD`, and any file it cannot decrypt, so SOPS reports the error. Encryption always uses SOPS.

Set `GIT_SOPS_NATIVE_DECRYPT=0` to have SOPS decrypt every file, for example to rule git-sops out when a decrypted file looks wrong.
