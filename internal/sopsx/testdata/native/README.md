Fixtures for native decryption, made with SOPS 3.13.3 from the plaintexts the `.want`
files hold: each `.want` is what `sops decrypt` printed for the `.enc` file of the same name.

- `identity.txt` opens every fixture except `other-key.env.enc` (encrypted for a key that is
  not here) and `hybrid.env.enc` (encrypted for `hybrid-identity.txt`).
- `comment-regex.env.enc` and `mac-only-encrypted.env.enc` come from `.sops.yaml` creation
  rules with `encrypted_comment_regex` and `mac_only_encrypted`; the others from
  `sops encrypt` flags.
