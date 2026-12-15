# git-sops for VS Code

Shows whether a [git-sops](https://github.com/lalibi/git-sops) worktree is sealed, seals and unseals it, and opens protected files decrypted without writing plaintext to disk. All the work is done by the `git-sops` command line; the extension only calls it.

## Install

The extension is not on the Marketplace. Build the package and install it:

```text
cd editors/vscode
npm install
npm run package                                 # writes git-sops-<version>.vsix
code --install-extension git-sops-0.3.0.vsix    # add --force to reinstall the same version
```

Cursor and VSCodium install the same file. Installing from a VSIX does not update automatically: build and install again after a change.

It needs `git-sops` on `PATH`, or its full path in the user setting `gitSops.path`, and it activates in trusted workspaces that contain a `.sops.yaml`.

## What it does

| Feature | How |
| --- | --- |
| Status bar | **Sealed**, **Unsealed 1h 20m** during a timed unseal, or **Unsealed** with a warning background when no timer will seal it. Click it to seal, unseal for a while, or put a timer on an unsealed worktree. |
| Explorer badges | 🔒 on protected files that hold ciphertext, 🔓 on those that hold plaintext. |
| Open Decrypted | Shows `git-sops show` output in a read-only editor. The file on disk stays sealed. Also in the editor title bar of a sealed file, and offered when you open one. |
| Seal File, Unseal File | Explorer and tab context menus, for one or several selected files. |
| Timed unseal | **Unseal Worktree For…** runs `git-sops unseal --for`. While VS Code is open, it also checks the seal state when the time is up, so the worktree is sealed on time even if the background timer did not run. |
| Locked key | When your passphrase-protected key is locked, it offers to run `git-sops key unlock` in a terminal and then retries. |
| Local History | Offers once per workspace to add protected files to `workbench.localHistory.exclude` and keeps that list current. |
| Secret scan | Runs `git-sops scan` in the background, below normal priority, and shows likely secrets in files git-sops does not protect in the Problems panel. Saving a file rescans it; the whole repository is rescanned at most every 10 minutes, reading only changed files. Quick fixes: **Protect with git-sops**, **Allow this value** (adds a `git-sops:allow-next-line` comment where the language has comments) and **Don't scan** (adds the file to `.gitattributes`). **git-sops: Scan for Unprotected Secrets** scans now. Needs a git-sops release with `scan`; with an older one, scanning stays off. |
| Version and updates | The status bar tooltip and the actions menu show the installed git-sops version. Once a day it runs `git-sops update --check`, and when a newer release exists it offers **Update** (runs `git-sops update`), **Release Notes** or **Skip This Version**. **git-sops: Check for Updates** checks now. Needs a git-sops release with `update --check`. |

Seal state changes made in a terminal show up within a second.

It never unseals on its own. A sealed worktree is meant to keep plaintext away from editor extensions, indexers and AI agents, and those start reading a workspace as soon as it opens.

## Things to know

- **Local History.** VS Code saves a copy of a file each time you save it, under your user data folder (`%APPDATA%\Code\User\History` on Windows). For a protected file that copy is plaintext and stays after you seal. The exclusion stops new copies; delete old ones from the Timeline view.
- **Decrypted views are in memory, not hidden.** Other extensions can read the text of any open editor, a decrypted view included. Close it when you are done.
- **Hot exit.** Unsaved changes to an unsealed protected file are backed up to disk when you close VS Code. Save or discard them before you seal.
- **Sealing with unsaved changes.** The extension asks you to save first. An unsaved editor holds plaintext, and saving it after the seal would write that plaintext back.
- **Antivirus.** Sealing rewrites many files at once. Behavior-based antivirus has flagged the background seal timer before. A seal that the extension starts runs as a child of VS Code, but no antivirus behavior is guaranteed.
- **Update checks ask GitHub.** The daily check sends one request to the GitHub API for the latest git-sops release. Turn it off with `gitSops.checkForUpdates`. **Update** replaces the executable `gitSops.path` points to, so leave it to your package manager if one installed git-sops.

## Settings

| Setting | Default | |
| --- | --- | --- |
| `gitSops.path` | `""` | Path to `git-sops`. Machine-level only, so a cloned repository cannot point it at a program of its own. |
| `gitSops.unsealDurations` | `["1h", "4h", "8h"]` | Choices offered for a timed unseal. |
| `gitSops.promptOnSealedFile` | `true` | Offer **Open Decrypted** and **Unseal File** when you open a sealed file. |
| `gitSops.localHistoryExclusion` | `ask` | `ask`, `always` or `never` change `workbench.localHistory.exclude`. |
| `gitSops.refreshInterval` | `60` | Seconds between seal-state checks while the window has focus; `0` turns them off. |
| `gitSops.scan.enabled` | `true` | Scan for likely secrets in the background. |
| `gitSops.scan.minConfidence` | `medium` | `high`: known credential formats only. `medium`: also values assigned to names such as `password`. `low`: also random-looking strings, which is noisy. |
| `gitSops.checkForUpdates` | `true` | Check once a day for a newer git-sops release and offer to install it. |

## Development

```text
npm install
npm test                    # unit tests, plain Node
npm run test:integration    # downloads VS Code into .vscode-test and runs the extension against a throwaway repository
```

The integration tests need Git, SOPS and `git-sops` (set `GIT_SOPS_CLI` to use a particular build). The test repository gets its own age key, so your key is never read or changed. Press F5 in this folder to try the extension in a development window.
