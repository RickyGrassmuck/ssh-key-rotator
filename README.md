# ssh-key-rotator

[![ci](https://github.com/RickyGrassmuck/ssh-key-rotator/actions/workflows/ci.yml/badge.svg)](https://github.com/RickyGrassmuck/ssh-key-rotator/actions/workflows/ci.yml)

Replace your Ed25519 or ECDSA P-256 SSH keys with a stronger one, and register it everywhere you
log in, in one interactive walkthrough.

The December 2026 NSA advisory points to weaknesses in 256-bit elliptic curves, which is what
Ed25519 and P-256 keys use. ssh-key-rotator moves you to a key type that's still approved:

- a **P-384 key on a YubiKey**, which never leaves the device, or
- the **strongest key file your system supports**: a post-quantum ML-DSA hybrid (OpenSSH 10.6+),
  otherwise RSA 4096.

It then adds the key to your SSH config, your servers, and GitHub, GitLab, Gitea/Forgejo,
Bitbucket and SourceHut.

> [!WARNING]
> **Use at your own risk.** ssh-key-rotator changes your YubiKey, your SSH configuration, and the
> keys authorized on your servers and code hosts. It's provided as is, without warranty of any
> kind (see [LICENSE](LICENSE)). The author isn't responsible for lost SSH access, locked or
> reset YubiKeys, or any other problem that results from using it.
>
> Before you start, keep a working way into every server (another key, or console access), know
> your YubiKey's PIV PIN and PUK, and try a `-dry-run` first.

## Install

Download the archive for your platform from
[Releases](https://github.com/RickyGrassmuck/ssh-key-rotator/releases) and unpack it:

```sh
tar -xzf ssh-key-rotator_*_linux_amd64.tar.gz
```

Or, with Go 1.26+:

```sh
go install github.com/RickyGrassmuck/ssh-key-rotator@latest
```

Runs on Linux and macOS. It needs OpenSSH. For a YubiKey you also need `ykman`
(yubikey-manager), `yubico-piv-tool` and a running `pcscd`; on Fedora:

```sh
sudo dnf install yubikey-manager yubico-piv-tool && sudo systemctl enable --now pcscd.socket
```

To verify a download, see [RELEASING.md](RELEASING.md#verifying-a-release).

## Quick start

```sh
ssh-key-rotator            # YubiKey: create a P-384 key and set it up everywhere
ssh-key-rotator keygen     # no YubiKey: create the strongest key file your system supports
ssh-key-rotator upload     # just add an existing public key to your code hosts
```

Add `-dry-run` to any of them to see every step without changing anything.

The walkthrough asks before each step. You choose which hosts get the key, and it never contacts
a server or code host without naming it and getting a yes.

## What it changes

| Where | What |
|---|---|
| Your YubiKey | A new P-384 key in a free slot (82 by default). Existing keys are never overwritten unless you say so. |
| `~/.ssh/yubikey/` or `~/.ssh/` | The new public key (and, for `keygen`, the passphrase-protected private key). |
| `~/.ssh/config` | A `Host` block for the hosts you name, so they use the new key. A backup is saved first. |
| Your servers | The key is added to `~/.ssh/authorized_keys` on the ones you approve. |
| Code hosts | The key is added to your account on the ones you pick. |

Your old keys aren't removed. Do that yourself once the new key works everywhere.

## Signing in to code hosts

If you're already logged in with the code host's command-line tool, ssh-key-rotator uses that
login, and your token never passes through it:

| Code host | Uses your login in | Or a token with |
|---|---|---|
| GitHub | [`gh`](https://cli.github.com) | `write:public_key` |
| GitLab | [`glab`](https://gitlab.com/gitlab-org/cli) | `api` |
| Gitea / Forgejo / Codeberg | [`tea`](https://gitea.com/gitea/tea) (0.14+) | `write:user` |
| Bitbucket Cloud | | An API token that can manage SSH keys |
| SourceHut | | A personal token with SSH-key access |

Without a login, it reads the token from an environment variable (`GH_TOKEN`, `GITLAB_TOKEN`,
`GITEA_TOKEN`, …) or asks for it with typing hidden. Tokens are never saved.

## Good to know

- **YubiKey PIN and touch.** Each login asks for your PIV PIN. Then the YubiKey blinks: touch it
  within about 15 seconds, or the login fails.
- **Keep a second way in.** A YubiKey can't be backed up. Keep another authorized key (a second
  YubiKey or a key file) on every server before removing old keys.
- **Custom `authorized_keys` locations** (a server's `AuthorizedKeysFile`) aren't handled; add the
  key there by hand.
- **Bitbucket and SourceHut** support hasn't been tested against the live services yet.

How it keeps your tokens, config and servers safe: [docs/security-model.md](docs/security-model.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
