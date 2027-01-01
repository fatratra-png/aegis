# Aegis

A password manager that runs entirely on your machine, in the terminal, with no
network access.

> **Experimental. Aegis has not been audited.** Do not trust it with your only
> copy of a real password.

Aegis is not related to Aegis Authenticator, the Android app for one-time codes.

## Status

Phase 1: the encrypted vault works and is tested, but has no interface yet, so you
cannot use Aegis. The full plan is in [docs/SPEC.md](docs/SPEC.md), and the file
format in [docs/file-format.md](docs/file-format.md).

## What it protects against

- Someone who steals your laptop or copies the vault file while it is locked.
- Someone who modifies the vault file: the change is detected.
- A crash or power cut during a save.

## What it does not protect against

- Malware, a keylogger or an administrator on your machine while the vault is open.
- A weak master password.
- Someone replacing the vault with an older valid copy of itself.
- Full recovery of secrets from memory: Go cannot guarantee that every copy is erased.
- A forgotten master password. **There is no recovery.**

[docs/threat-model.md](docs/threat-model.md) explains each of these.

## Build

You need Go 1.27.5 or later.

```sh
go build ./cmd/aegis
./aegis
```

If Go reports that your version is too old and `GOTOOLCHAIN=local`, as on
Fedora, run `go env -w GOTOOLCHAIN=auto` once. Go then downloads the right
version by itself.

## More

- [Contributing](CONTRIBUTING.md)
- [Reporting a vulnerability](SECURITY.md)
- [Learning notes](docs/learning), one per phase
- [MIT licence](LICENSE)
