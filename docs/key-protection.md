# Protecting your age identity

Your age identity decrypts every file encrypted for its recipient. `git-sops init` and `join` create it as a plaintext file (`keys.txt`). Anyone who copies that file can decrypt every clone, worktree and backup of the repository, including its history. This guide explains how to keep the identity encrypted at rest.

## Check the current state

```text
git-sops key status
```

| `Identity` shows | Meaning |
| --- | --- |
| `plaintext` | The private key is readable by any program running as you, and by anyone who copies the file. |
| `dpapi` | Windows encrypts the key for your account. No prompts. |
| `passphrase` | The key is encrypted with a passphrase. Unlock it once per session. |
| `plugin` | An age plugin, such as a YubiKey, holds the private key in hardware. |

`git-sops check` shows the same information, along with whether the key is currently unlocked.

## Choose a protection

| | DPAPI (Windows) | Passphrase | Hardware (age plugin) |
| --- | --- | --- | --- |
| Copied key file, profile backups, disk images | Protected | Protected | Protected, and the key cannot be copied at all |
| Another Windows account or machine | Protected | Protected | Protected |
| Programs running as you | Not protected | Protected while locked | Protected: each decryption needs your PIN or a touch |
| Daily friction | None | One prompt per session (8 hours by default) | A touch per decryption, or per cached interval |
| Recovery risk | An administrator who resets your Windows password makes the blob unreadable | A forgotten passphrase loses the key | A lost device loses the key |

All three need an offline backup or a second recipient. Before you start, store the plaintext `keys.txt` in your password manager, or make sure that another recipient (a recovery key or a colleague) can decrypt the repository.

## DPAPI (Windows)

```powershell
git-sops key seal                          # writes keys.txt.dpapi and keys.txt.pub, then offers to delete keys.txt
```

git-sops checks that the new file decrypts back to the same key before it offers to delete anything. If you keep the plaintext for now, delete it later with `git-sops key seal --delete-plaintext`. It checks the protected copy again before deleting.

Git filters, `decrypt`, merges and diffs then unlock the key automatically.

## Passphrase

```text
git-sops key seal --method passphrase      # asks twice; at least 12 characters
```

The key is stored as an armored, scrypt-encrypted age file (`keys.txt.age`), which the `age` CLI can also decrypt (`age -d keys.txt.age`).

When the key is locked:

- **In a terminal,** the first Git command that needs the key asks for the passphrase once. git-sops then starts a background key agent that keeps the key in memory for 8 hours, so later commands don't ask again.
- **In an IDE or a GUI Git client** there is no terminal for the prompt, so checkout, merge and staging protected files fail with `run 'git-sops key unlock'`. git-sops never lets SOPS wait for a passphrase, because SOPS would block forever. Run `git-sops key unlock` in a terminal first:

```text
git-sops key unlock               # 8 hours
git-sops key unlock --ttl 30m
git-sops key lock                 # forget it now
```

The agent listens on a socket in a directory that only your account can open. While it is unlocked, any program running as you can ask it for the key. Lock it when you step away from sensitive work.

## Using plain `sops` with a protected key

git-sops hands the key to SOPS itself. For your own `sops` commands, or tools that call SOPS (such as a .NET configuration source), set `SOPS_AGE_KEY_CMD`:

```powershell
[Environment]::SetEnvironmentVariable('SOPS_AGE_KEY_CMD', '"C:/Users/me/bin/git-sops.exe" key emit', 'User')
```

SOPS splits this value like a POSIX shell, so quote the path and use forward slashes. A backslash is treated as an escape character and the command fails. `key emit` refuses to print the key to a terminal.

## Hardware keys

age plugin identities, such as [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey), keep the private key on the device. Save the plugin's identity file as `keys.txt`. git-sops reads the recipient from its `# Recipient:` comment, and SOPS calls the plugin, which must be on `PATH`. For many files, set the touch policy to `cached`.

Repository policies currently accept native `age1…` X25519 recipients only, so a plugin recipient (`age1yubikey1…`) cannot be added with `add-recipient` yet.

## Undo

```text
git-sops key unseal               # restores keys.txt and removes the protected copy
```

## Rotating your key

`git-sops key rotate` replaces your identity with a new one. It works across several repositories without leaving any of them unreadable:

```text
git-sops key rotate --commit                     # new identity; this repository switches to it
git-sops -C ../other-repo key rotate --commit    # repeat in each repository that lists the old key
git-sops key rotate --finish                     # remove the old identity from this machine
```

- The first run writes a new identity into your key file. It keeps the old one below it as **retired**, stored the same way: plaintext, DPAPI, or under the same passphrase. Files encrypted for either key still decrypt.
- In each repository, the old recipient is replaced by the new one in every recipient list and group, keeping its name, and the protected files are re-encrypted. Collaborators need to do nothing after they pull.
- `git-sops key status` lists the retired key until you finish. `--finish` refuses to run in a repository that still lists it, and asks before removing it.
- Back up the new identity offline. Earlier backups do not decrypt commits made after the rotation.

Old commits stay encrypted for the old key. If it may have been copied, change the values it could read at their source.

To move to a hardware key instead, which `key rotate` does not create, switch step by step:

1. Create the new identity with its plugin.
2. Run `git-sops add-recipient <new age1…> --commit` from an identity that can already decrypt.
3. Confirm that a fresh clone with only the new identity can run `git-sops join`.
4. Then remove the old recipient with `remove-recipient`, or keep it offline as a break-glass recovery key.
