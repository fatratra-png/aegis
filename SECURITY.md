# Security policy

Aegis is experimental and has not been audited. There is no release yet, so only
the latest commit on `main` receives fixes.

## Reporting a vulnerability

Please do not describe a vulnerability in a public issue.

Use [GitHub's private reporting form](https://github.com/fatratra-png/aegis/security/advisories/new).
If the form is not available, open an issue that only asks for a private contact,
with no details.

Include the version or commit, the steps to reproduce, and what an attacker
gains. Never send a real vault or a real password: use fake data.

## Scope

[docs/threat-model.md](docs/threat-model.md) lists what Aegis protects against and
what it does not. A way to break a promised protection is a vulnerability. A
listed limit is not, but a clearer explanation of it is welcome.
