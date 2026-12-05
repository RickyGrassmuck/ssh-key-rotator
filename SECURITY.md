# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: on this repository, open the
**Security** tab and choose **Report a vulnerability**. Don't open a public issue for a
security problem.

Include what you found, how to reproduce it, and what an attacker could gain. You'll get an
acknowledgment as soon as possible, and credit in the fix's release notes if you'd like it.

## Scope

In scope: anything that lets this tool leak a token or private key material, authorize a key
the user didn't intend, run unintended commands locally or remotely, corrupt `~/.ssh/config`
or `authorized_keys`, or contact a host without the user's confirmation.

The threat model and the tool's defenses are described in
[docs/security-model.md](docs/security-model.md).
