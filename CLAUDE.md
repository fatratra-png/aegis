# Aegis

Local, offline terminal password manager in Go. `docs/SPEC.md` is the source of
truth: read it before starting work.

## Key rules

- One phase at a time, one branch per phase. Post a plan first, then stop and report at the end.
- Ask before changing the cryptography, file format, threat model or dependencies.
- Never invent or modify an algorithm.
- Never put a secret in an argument, environment variable, log or error message.
- Never import `net` or `net/http`.
- `internal/cli` and `internal/tui` never call `internal/crypto` directly.
- Never weaken, skip or delete a test to make it pass.
- Never commit to `main`, merge a pull request, or rewrite history.
- Conventional Commits, in English. No AI attribution.

## Commands

- `./scripts/check.sh`: every check, same as CI. Run it before each commit.
- `go test ./...`: tests only.
- `go run ./cmd/aegis`: run the program.

If Go refuses the version in `go.mod`, prefix commands with `GOTOOLCHAIN=go1.27.5`.
