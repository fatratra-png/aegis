# Threat model

A threat model says who we defend against, what they can do, and where our
protection stops. This one describes the design in [SPEC.md](SPEC.md). The vault
file is implemented. The clipboard and the interface are not yet.

## What we protect

The passwords first, then everything else in an entry: names, usernames, URLs,
notes, groups and dates. All of it is encrypted.

Some facts stay visible to anyone who has the file: that it is an Aegis vault, its
format version, its random ID, its key derivation settings, its approximate size
and when it was last modified.

## What Aegis protects against

| Attacker or event | Defence |
|---|---|
| Steals the laptop or copies the vault while it is locked | The contents are encrypted. Argon2id makes each password guess slow and memory-hungry. |
| Modifies the vault file | Authenticated encryption detects any change, and Aegis refuses to open the file. |
| Crafts a hostile vault file | Sizes and settings are checked against strict limits before any expensive work. |
| Crash or power cut during a save | The new version is written separately, then swapped in. The previous version is kept as an encrypted backup. |

Detecting a change is not repairing it. An attacker who can write to the file can
still destroy it, so keep backups.

## What Aegis does not protect against

- **Malware, a keylogger or an administrator while the vault is open.** They can
  read the keyboard, the screen and the memory of the program.
- **A weak master password.** Someone with the file can guess offline, for as long
  as they like, without using our program. Argon2id slows them down but cannot save
  a guessable password.
- **Rollback.** An older copy of the vault is still valid, so Aegis cannot tell
  that it was put back.
- **Full recovery of secrets from memory.** Go can copy data without telling us. We
  overwrite what we can, but cannot promise that no copy remains in memory or in swap.
- **A forgotten master password.** There is no recovery and no back door.

## Consequences worth knowing

- After a master password change, older copies still open with the old password.
- A deleted entry remains, encrypted, in the `.bak` file until the next save, and in
  any older copy you made.
- A copied password is readable by other programs until the clipboard is cleared.
  Clipboard history tools may keep it for longer.

## What we trust

The operating system, the Go toolchain and standard library, the libraries listed
in the specification, and the system's random number generator. If one of these is
compromised, Aegis is too.
