# Master prompt: local terminal password manager

You are building an open source password manager with me. It runs entirely on the user's machine, in the terminal, with no network access. This file is the source of truth. Read all of it before doing anything, then start at Phase 0.

My two goals, in order:
1. Understand the security principles behind a password manager.
2. End up with a tool that is reliable enough for daily use.

If speed and clarity conflict, choose clarity.

## 1. How we work

- Work one phase at a time. At the end of each phase, stop, report, and wait for my go-ahead.
- Before each phase, post a plan of 10 lines or fewer.
- Explain security decisions in plain language. Define a technical term the first time you use it.
- Report failures honestly, with the output. Never weaken, skip or delete a test to make it pass.
- If you think this spec is wrong or unsafe, say so before coding. Do not silently deviate.

**Ask me before you:**
- add a dependency that is not listed in section 3
- change the cryptography, the file format or the threat model
- make a choice that would break existing vault files
- rewrite git history, force-push, delete a branch, tag or publish a release
- resolve any requirement you find ambiguous and expensive to undo

For small, reversible details, pick the simplest option and mention it in your report.

## 2. Git and GitHub

I create the GitHub repository and initialise git locally. You verify that setup, then work inside it.

**Branches**
- `main` always builds and passes its tests.
- If the repository has no commits, make one initial commit on `main` containing only this file, `.gitignore` and `LICENSE`. After that, never commit directly to `main`.
- Use one branch per phase: `chore/phase-0-setup`, `feat/phase-1-vault-core`, and so on.
- At the end of a phase, push the branch and open a pull request with `gh`. If `gh` is missing or not signed in, give me the PR title and description to paste. I review and merge. You never merge.

**Commits**
- Follow Conventional Commits: `type(scope): summary`. Types: `feat`, `fix`, `test`, `docs`, `refactor`, `chore`, `ci`.
- Write in English, in the imperative, with a summary of 72 characters or fewer. Example: `feat(vault): reject files with out-of-range KDF settings`.
- Make each commit one logical change that builds and passes tests. Put tests in the same commit as the code they cover.
- Add a body when the reason is not obvious. Explain why, not what.
- Use the git identity already configured. Never change git config.
- Run formatting, vet and tests before every commit.

**Never commit** a real vault, a real credential, an export file or a `.env` file. Test data must be obviously fake. Check `git diff --staged` before each commit.

## 3. Stack

- Go, latest stable version. Derive the module path from `git remote get-url origin`.
- TUI: `charm.land/bubbletea/v2`, with the matching v2 releases of Bubbles and Lip Gloss.
- Crypto: `golang.org/x/crypto/argon2`, `golang.org/x/crypto/chacha20poly1305`, and the standard `crypto/rand`.
- Also approved: `golang.org/x/term` (hidden input), `golang.org/x/text/unicode/norm` (password normalisation), `golang.org/x/sys`, one small CLI library if the standard `flag` package is not enough, one clipboard library and one file-locking library.

Check the current documentation of each library before using it. Bubble Tea v2 differs from v1, and many online examples are still v1. Before adding the clipboard and locking libraries, tell me which you chose and whether they are maintained.

Target Linux first. Keep macOS and Windows compiling, and isolate platform-specific code.

## 4. Architecture

```
cmd/<name>/          entry point only
internal/crypto/     key derivation, encryption, random bytes
internal/vault/      file format, load, save, locking, migrations
internal/model/      entries, groups, validation, search
internal/session/    unlocked state, auto-lock, clipboard clearing
internal/cli/        commands
internal/tui/        screens, components, theme
docs/                threat model, file format, learning notes
```

- `internal/crypto` knows nothing about entries or files.
- The CLI and the TUI both go through the same `session` and `vault` code. Neither calls `crypto` directly.
- Inject the clock, the clipboard and the vault path so tests need no real waiting or real clipboard.

## 5. Threat model

**Protects against**
- someone who steals the laptop or copies the vault file while it is locked
- someone who modifies the vault file: the change must be detected
- a crash or power cut during a save

**Does not protect against** (state this clearly in the README)
- malware, a keylogger or an administrator on the machine while the vault is open
- a weak master password
- someone replacing the vault with an older valid copy of itself
- full recovery of secrets from memory: Go cannot guarantee that every copy is erased
- a forgotten master password: there is no recovery

## 6. Cryptography

Never invent or modify an algorithm. Combine the listed libraries exactly as follows.

1. Normalise the master password to Unicode NFC, so accented characters behave the same on every system.
2. Derive a 32-byte **wrapping key** with Argon2id and a random 16-byte salt. Defaults: 64 MiB of memory, 3 passes, 4 threads.
3. Generate a random 32-byte **vault key**.
4. Encrypt the vault key with the wrapping key using XChaCha20-Poly1305.
5. Encrypt the vault contents with the vault key using XChaCha20-Poly1305.

Rules:
- Use a fresh random 24-byte nonce for every encryption, including every save.
- Never store the master password or a hash of it.
- A wrong password and a damaged key section give the same error: "Wrong password or damaged vault".
- Changing the master password generates a new salt **and a new vault key**, then re-encrypts everything. Otherwise, someone holding an old copy of the file and the old password could extract the vault key and read newer versions.
- After a password change, warn that older backups still open with the old password.
- Require at least 12 characters for the master password, recommend a passphrase of several random words, and ask for it twice.
- Do not add a failed-attempt counter and present it as security. An attacker with the file will not use our program. Argon2id is the real defence.

## 7. Vault file format, version 1

Use a binary format with fixed-size header fields, in this order:

| Field | Size |
|---|---|
| Magic bytes identifying the file type | 8 |
| Format version | 2 |
| Random vault ID | 16 |
| Argon2id memory (KiB), passes, threads | 4 + 4 + 1 |
| Salt | 16 |
| Nonce for the vault key | 24 |
| Encrypted vault key, with its tag | 48 |
| Nonce for the contents | 24 |
| Encrypted contents, with its tag | rest of file |

- Integers are little-endian.
- Authenticated but unencrypted data for the vault key: every byte from the magic bytes through the salt.
- Authenticated but unencrypted data for the contents: magic bytes, version and vault ID.
- The decrypted contents are a 4-byte length, then JSON, then zero padding up to a multiple of 4 KiB. Padding makes the file size reveal less about the number of entries.
- Treat the file as hostile input. Before running Argon2id, check the magic bytes, version, minimum length and a 64 MiB maximum file size. Accept only 19 MiB to 1 GiB of memory, 2 to 20 passes and 1 to 16 threads.
- Refuse a newer format version with a clear message. Never try to guess.
- Document the format in `docs/file-format.md`, precisely enough for someone to write a compatible reader.

**Saving**
1. Take an exclusive lock through a separate lock file. If another instance holds it, explain that and do not write.
2. Write to a temporary file in the same folder, with permissions `0600`, and flush it to disk.
3. Keep the previous version as one encrypted `.bak` file.
4. Rename the temporary file over the vault, then flush the folder where the system supports it.

A failure at any step must leave a readable vault. After a password change, also replace the `.bak` file with the newly encrypted version.

Store the vault in the standard user data folder for each system, in a folder with permissions `0700`. Allow an override with a `--vault` option.

## 8. Data

Each entry has:
- `id` (random), `name` (required), `username`, `password`, `url`, `notes`
- `group`: one optional group per entry
- `registered_on`: optional date when I signed up for the service
- `created_at`, `updated_at`, `password_changed_at`: set automatically, stored in UTC

`password_changed_at` changes only when the password changes. Deleting a group moves its entries to "No group" and never deletes them. Search covers name, username, URL, group and notes, ignores case and accents, and never searches passwords.

## 9. Commands

| Command | Behaviour |
|---|---|
| `<name>` | Opens the TUI |
| `init` | Creates a vault. Never overwrites an existing one |
| `add` | Prompts for each field |
| `list [--group G]` | Shows names, usernames and groups. Never passwords |
| `get NAME` | Copies the password, waits, then clears the clipboard |
| `edit NAME`, `delete NAME` | `delete` asks for confirmation |
| `passwd` | Changes the master password |

- Never accept a secret as a command argument or environment variable. Arguments end up in shell history and process lists.
- `get --stdout` may print the password, but only when typed explicitly.
- If several entries match, list them and ask me to be more precise.
- Errors go to stderr with a non-zero exit code, and never contain a secret.

## 10. TUI

It should feel calm, sharp and polished, with the visual quality of a well-configured Neovim but none of its modes or memorised shortcuts.

```
┌ Groups ─────┬ Entries ───────────┬ Details ──────────────┐
│ All      24 │ > GitHub           │ User      fatratra    │
│ Dev       9 │   Vercel           │ Password  ••••••••••  │
│ School    4 │   Figma            │ Signed up 2024-03-12  │
│ Personal 11 │                    │ Added     2027-01-01  │
├─────────────┴────────────────────┴───────────────────────┤
│ ↑↓ move  Enter open  / search  c copy  n new  Esc back   │
└──────────────────────────────────────────────────────────┘
```

**Keys**

| Key | Action |
|---|---|
| Arrows | Move within and between panels |
| Tab / Shift+Tab | Next or previous panel or field |
| Enter / Esc | Open or confirm / go back or cancel |
| `/` | Search, filtering as I type |
| `n` `e` `d` | New, edit, delete with confirmation |
| `c` / `u` | Copy password / copy username |
| `r` | Show or hide the password |
| `l` / `?` / `q` | Lock / help / quit |

- Inside a text field, letters are always text and never trigger a shortcut.
- The bottom bar shows only the actions available right now.
- Mouse: click to select or focus, wheel to scroll. Everything must also work without a mouse.
- Use one accent colour, used sparingly. Respect `NO_COLOR`. Never convey information by colour alone.
- Below 80 columns, show one panel at a time. Resizing must never crash or corrupt the screen.
- Design the empty vault, no search results, error and "locked" screens too.
- Strip control characters from stored text before displaying it, so a malicious entry cannot send commands to the terminal.
- Hide passwords by default, using a fixed number of dots so the length is not revealed.

## 11. Session safety

- Lock after 5 minutes without input. Show a warning 30 seconds before.
- Measure inactivity with wall-clock time, so time spent in sleep mode counts. Check it immediately on wake.
- Locking drops the keys and decrypted data, clears the screen and returns to the password prompt. An unfinished form is discarded, and the warning must say so.
- Save each completed change immediately. There is no separate save command.
- Clear the clipboard 20 seconds after copying, and also on lock and quit, but only if it still contains what we put there. Document that clipboard history tools may keep a copy.
- If no clipboard is available, say so. Do not display the password instead.
- Keep keys in byte slices and overwrite them when finished. Comment honestly on what this does not guarantee.
- Disable core dumps where the system allows it. Never write secrets to logs, error messages or crash output.
- The program makes no network requests: no telemetry, no update check. Add a CI check that none of our own packages import `net` or `net/http`.

## 12. Tests

- **Crypto and vault:** save and reopen; wrong password; one changed byte in each section of the file; truncated file; out-of-range settings; two saves of the same data produce different files; a password change makes the old password fail.
- **Saving:** simulate a failure at each step and verify that a readable vault remains.
- **Fuzzing:** the vault file parser, with Go's built-in fuzzing. It must never crash on any input.
- **Session:** auto-lock and clipboard clearing, with a fake clock and a fake clipboard.
- **TUI:** navigation, search, shortcuts disabled in text fields, resizing and the lock screen.
- **Leaks:** put a recognisable fake password in a vault and verify it never appears in the file, in logs or in errors.

CI runs on every pull request: formatting, `go vet`, a linter, `go test -race ./...`, `govulncheck`, and builds for Linux, macOS and Windows. Give workflows read-only permissions and pin third-party actions to a full commit hash.

## 13. Phases

**Phase 0: setup.** Check the git state, the remote, the Go version and `gh`. Ask me for the project name if the repository name is not clearly it. Create the folder structure, CI, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, an MIT `LICENSE` and `docs/threat-model.md`. Create a short `CLAUDE.md` with the key rules, the useful commands and a pointer to this file. The README must say near the top that the project is experimental and has not been audited.
*Done when:* CI passes on a minimal program.

**Phase 1: vault core.** Sections 6, 7 and 8, with no interface.
*Done when:* all crypto, vault and saving tests pass, and the fuzzer runs for 5 minutes without a failure.

**Phase 2: commands.** Section 9, including clipboard clearing.
*Done when:* I can manage fake entries entirely from the command line.

**Phase 3: TUI.** Section 10. Build it in this order: unlock screen, panels, search, forms, mouse, polish. Show me the panels before you build the forms.
*Done when:* every feature works with the keyboard alone.

**Phase 4: session safety.** The rest of section 11. Then review the whole codebase as an attacker would and list your findings by severity. Fix them only after I have read the list.
*Done when:* the findings are resolved or documented.

**Phase 5: extras.** Password and passphrase generator, encrypted backup and restore, import from an unencrypted Bitwarden JSON export. Warn that the export file is readable by anyone and should be deleted after import. Never delete it yourself.
*Done when:* restoring a backup is tested from start to finish.

Out of scope unless I ask: cloud sync, browser extension, mobile app, one-time codes, sharing and plugins.

## 14. End-of-phase report

Keep it to one screen:
1. What works now, and the exact commands for me to try it.
2. Test results.
3. Decisions you made that I should know about.
4. Known limits or risks.
5. The PR link, or the text to paste.
6. Three questions that check whether I understood the security ideas in this phase. Do not give the answers until I reply.

Also add `docs/learning/phase-N.md`: one or two pages explaining the ideas behind the phase, why we chose them and what would go wrong without them, with pointers to the relevant code.

## Start now

Do Phase 0. First, tell me what you found in the repository, list your questions, and give me your plan. Wait for my answer before creating files.
