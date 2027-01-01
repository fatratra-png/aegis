# Contributing

[docs/SPEC.md](docs/SPEC.md) is the source of truth. Open an issue before changing
the cryptography, the file format, the threat model or the dependencies.

## Workflow

1. Create a branch from `main`. Never commit to `main` directly.
2. Make each commit one logical change, with its tests.
3. Run `./scripts/check.sh` before every commit. CI runs the same script.
4. Open a pull request.

The checks need Go 1.27.5 or later, a C compiler for the race detector, and
network access for `staticcheck` and `govulncheck`. On Windows, run the script in
Git Bash.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org):
`type(scope): summary`, in English, in the imperative, 72 characters or fewer.
Types: `feat`, `fix`, `test`, `docs`, `refactor`, `chore`, `ci`.

Example: `feat(vault): reject files with out-of-range KDF settings`

## Never commit

A real vault, a real credential, an export file or a `.env` file. Test data must
be obviously fake. Read `git diff --staged` before each commit.
