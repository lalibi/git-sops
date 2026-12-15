# Sealed worktrees

A worktree is either **sealed** or **unsealed**:

| State | Protected files on disk | Who can read the values |
| --- | --- | --- |
| sealed | SOPS ciphertext. In JSON, YAML, `.env` and INI files the keys stay readable and only the values are encrypted | Only git-sops, SOPS and programs that hold your age key |
| unsealed | Plaintext, like the classic transparent mode | Any program running as you, including IDE extensions, indexers and AI agents |

Git behaves the same in both states. `git diff` and `git log -p` show plaintext, commits store ciphertext, and `git status` stays clean.

## Defaults

- A **fresh clone** starts sealed after `git-sops join`. Use `git-sops join --unseal` to decrypt it straight away.
- A **new worktree** (`git worktree add`) starts sealed.
- A **clone that already holds plaintext**, such as one set up before this feature existed, or the repository where you ran `init`, stays unsealed until you run `git-sops seal`.

The state belongs to one worktree and is stored in that worktree's Git directory. The repository default is the Git config setting `git-sops.worktreeDefault` (`sealed` or `unsealed`). `init`, `join` and `seal` set it to `sealed` when it is unset.

## Daily commands

```text
git-sops unseal                       # decrypt every protected file in this worktree
git-sops unseal --for 4h              # ... and seal again after 4 hours
git-sops unseal appsettings.Development.json
git-sops seal                         # put ciphertext back; keep this worktree sealed
git-sops show secrets.md              # print plaintext without writing it to disk
git-sops edit appsettings.Development.json
git-sops status                       # the last lines show the worktree state
```

- **Sealing an unchanged file** writes back its committed ciphertext, so Git sees no change.
- **Sealing a file with uncommitted changes** encrypts it with those changes. Nothing is lost: `git diff` still shows the changes in plaintext, and `git add` and `git commit` store them as usual.
- **Unsealing a file you edited while sealed,** for example with a SOPS-aware editor, keeps that edit.
- A **merge conflict** in a protected file writes plaintext with conflict markers, because you have to read it to resolve it. `seal` and `unseal` leave conflicted files alone. Resolve the conflict, then run `git-sops seal`.

## Editing

| Editor | Unsealed worktree | Sealed worktree |
| --- | --- | --- |
| VS Code | Edit as usual | `git-sops edit <file>` with `GIT_SOPS_EDITOR="code --wait"`. The file is unsealed, opened, and sealed again when you close the tab |
| Visual Studio | Edit as usual | `git-sops unseal <file>`, edit, then `git-sops seal <file>` |

`edit` uses `GIT_SOPS_EDITOR`, or Git's editor if that is unset. The editor must wait until you close the file. An editor that returns immediately leaves the file unsealed, and git-sops tells you to seal it yourself.

**VS Code keeps copies of saved files.** Its Local History stores a copy each time you save, under your user data folder (`%APPDATA%\Code\User\History` on Windows). For a protected file that copy is plaintext, and it stays after you seal. Add protected files to `workbench.localHistory.exclude`, or let the extension do it.

The [VS Code extension](../editors/vscode/README.md) shows the seal state in the status bar, seals and unseals from the Explorer, and opens a protected file decrypted without writing plaintext to disk. Install it from a VSIX you build; it is not on the Marketplace.

## Running .NET apps without code changes (F5)

An app that reads `appsettings.Development.json` from disk needs plaintext while it runs. In a sealed worktree, the build hook unseals before every build:

```text
git-sops build-hook          # writes Directory.Build.targets at the repository root
```

`init` and `join` offer to create this file in repositories with .NET projects. They always ask first and never replace an existing file. If you already have a `Directory.Build.targets`, `build-hook` prints the target so you can merge it in.

How the hook behaves:

- It runs `git-sops unseal --if-sealed --quiet`, which does nothing in an unsealed worktree. It is skipped for Visual Studio design-time builds.
- Pass `-p:GitSopsUnseal=false` to skip it for one build.
- Collaborators without git-sops on `PATH`, or with a locked key, only get a build warning.
- **The worktree stays unsealed after the build.** Seal it when you are done, or use `unseal --for` the first time.

A running app sees ciphertext if you seal while it runs. ASP.NET Core reloads `appsettings*.json` when the files change, so seal after you stop debugging.

## Running an app without unsealing

`git-sops run` decrypts files in memory and passes their values to a command as environment variables. The worktree stays sealed, and the command's exit code is returned.

```text
git-sops run -f secrets/app.env -- npm start
git-sops run -f appsettings.Development.json -- dotnet run
```

- A `.env` file supplies each `NAME=value` line as written.
- JSON and YAML keys are joined with `__`, the convention .NET uses to read configuration from the environment. `ConnectionStrings:Default` becomes `ConnectionStrings__Default`, and list items are numbered (`Hosts__0`). INI files give `section__name`.
- Repeat `-f` to load several files. A later file overrides an earlier one, and both override the inherited environment.

.NET reads environment variables after `appsettings*.json`, so these values override the ciphertext the app finds on disk. Values in the environment are visible to other processes running as you, and to the command's child processes.

## Timed unseal and reminders

`git-sops unseal --for 4h` records a deadline, and a background timer seals the worktree when it ends. If the timer does not run, for example after a reboot, the next `git-sops status` or `git-sops check` seals instead. An automatic seal skips files with uncommitted changes and warns about them. If the timer itself fails, it writes the reason to `<git-dir>/git-sops/seal-timer.log`.

Without `--for`, the worktree stays unsealed until you seal it. After 24 hours, `git-sops status`, `git-sops check` and the pre-commit hook remind you. To change the delay, or turn the reminder off with `0`:

```text
git config git-sops.unsealReminder 72h
```

## What sealing protects

Sealing removes plaintext from your disk, so it covers copies of the folder, backups, file indexers, and tools that read files without asking. It does not protect against a program that runs git-sops or SOPS with your key. For that, protect the key itself: see [Protecting your age identity](key-protection.md).
