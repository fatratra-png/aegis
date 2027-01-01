# Phase 0: deciding what "secure" means

There is no cryptography in this phase. It settles two questions that come first:
who are we defending against, and how do we keep the project itself trustworthy?

## A threat model comes before the code

"Secure" means nothing alone. Secure against whom? A **threat model** answers that:
what we protect, who might attack it, and what we accept not to cover.

Two attackers show why it matters:

- **A thief with your switched-off laptop** has the file but not your password.
  Encryption works well here.
- **Malware running while your vault is open** can read your keystrokes. No
  encryption helps, because the program itself must see the passwords.

Without this distinction, we might add features that look protective and are not. A
failed-attempt counter is a good example: a thief with the file will not use our
program to guess, so the counter never runs. Writing the limits down also lets users
decide for themselves whether the tool fits their needs.

See [the threat model](../threat-model.md).

## The algorithm is public, the key is secret

The code and the file format are public, and that does not weaken the vault. This
is **Kerckhoffs's principle**: a system should stay safe even if everything about it
is known, except the key. If safety depended on hiding the method, one leak would
break every user at once, and nobody could check the method for mistakes.

It is also why the project never invents an algorithm. Anyone can design a cipher
they cannot break themselves. Known ones have survived years of attacks by others.

## Your dependencies are part of your program

A library we import runs with the same rights as our own code: it could read every
password. This is **supply-chain risk**, and it covers the tools that build and test
the project too. So:

- **Few dependencies.** Each must be approved. This phase adds none.
- **Checksums.** Once we add libraries, `go.sum` will record a **hash** of each one: a
  short fingerprint that changes if the content changes. Go refuses a mismatch.
- **Actions pinned by hash.** In [ci.yml](../../.github/workflows/ci.yml), a tag such
  as `v7` can be moved to different code later. A full commit hash cannot.
- **`govulncheck`** reports known vulnerabilities that our code actually reaches.

Pinning does not prove that code is honest. It guarantees that it does not change
behind our back.

## Give each part only the rights it needs

This is **least privilege**. Our CI only reads the code, so its token is limited to
`contents: read`. If a tool in CI were compromised, it could not use that token to
push to the repository. The same idea returns in Phase 1, when the vault file will
be readable only by you.

## Turning a promise into a check

"Aegis makes no network requests" is easy to write and easy to break by accident.
[check.sh](../../scripts/check.sh) fails if one of our packages imports `net` or
`net/http`.

Its limits matter: it does not inspect our dependencies, and code could reach the
network in other ways, such as by starting another program. It catches mistakes, not
a determined attacker. Reviewing changes covers the rest.

## Boundaries in the code

Each folder in `internal/` has one job, described in its `doc.go`. `crypto` knows
nothing about entries, and the interfaces never call it directly. Sensitive code
stays small and in one place, so there is less to review and fewer ways to misuse it.

## To remember

1. Name the attacker before choosing the defence.
2. Only the key needs to be secret.
3. Everything you import, or build with, is part of what you trust.
4. A check is worth more than a promise, if you know what it misses.
