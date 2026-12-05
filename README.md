# ssh-key-rotator

[![ci](https://github.com/RickyGrassmuck/ssh-key-rotator/actions/workflows/ci.yml/badge.svg)](https://github.com/RickyGrassmuck/ssh-key-rotator/actions/workflows/ci.yml)

An interactive tool for replacing 256-bit elliptic-curve SSH keys (Ed25519, ECDSA P-256) and
registering the new key everywhere you log in.

The December 2026 NSA advisory points to weaknesses in 256-bit elliptic curves. Larger curves,
RSA and the NIST post-quantum algorithms are still approved. This tool helps you move to one of
those:

- **`setup`:** an ECDSA P-384 key generated on a YubiKey (PIV), so the private key never leaves
  the device. FIDO2 SSH keys (`ed25519-sk`, `ecdsa-sk`) aren't used because they only come on
  256-bit curves.
- **`keygen`:** a standard key file of the best type your system supports:
  ML-DSA-44 + Ed25519 hybrid (post-quantum, OpenSSH 10.6+) > RSA 4096 > ECDSA P-384 > P-521.
- **`upload`:** register an existing public key with code hosts.

`setup` and `keygen` then update `~/.ssh/config` and can add the key to servers'
`authorized_keys`. All three commands can upload the key to GitHub, GitLab, Gitea/Forgejo
(incl. Codeberg), Bitbucket Cloud and SourceHut.

## Install

**From a release:** download the archive for your platform and `SHA256SUMS` from
[Releases](https://github.com/RickyGrassmuck/ssh-key-rotator/releases), then verify both the
checksum and the build provenance before running it:

```sh
sha256sum -c SHA256SUMS --ignore-missing     # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify ssh-key-rotator_*_linux_amd64.tar.gz --repo RickyGrassmuck/ssh-key-rotator
tar -xzf ssh-key-rotator_*_linux_amd64.tar.gz
```

The attestation proves the archive was built by this repository's release workflow from the
tagged commit. Release builds are also reproducible; see [RELEASING.md](RELEASING.md).

**From source:**

```sh
go install github.com/RickyGrassmuck/ssh-key-rotator@latest
# or, from a checkout:
make build      # static binary ./ssh-key-rotator (pure Go, no cgo, no dependencies)
make install    # copies it to ~/.local/bin
```

Needs Go 1.26+ to build. Runs on Linux and macOS (not Windows). At run time it needs `ssh` and
`ssh-keygen` (OpenSSH). `setup` also needs `ykman` (yubikey-manager), Yubico's PKCS#11 module
`libykcs11` (yubico-piv-tool), and a running `pcscd`.

## Usage

```sh
ssh-key-rotator -dry-run          # preview the YubiKey walkthrough
ssh-key-rotator                   # YubiKey walkthrough
ssh-key-rotator keygen            # make a standard key file of the best available type
ssh-key-rotator upload -key FILE  # only upload a public key to code hosts
```

`-dry-run` shows every command and API request that would change something, without running it.
It still reads the YubiKey's status, but never writes a file or contacts another machine.

### What `setup` does

1. Checks for the tools, finds the YubiKey, shows PIV status, and offers to change the PIN/PUK.
2. Picks a slot (default 82, a "retired" slot, so 9A/9C/9D/9E stay untouched). An occupied slot is
   never overwritten unless you type `overwrite <slot>`. Type `use` to reuse its key instead; the
   tool then has the slot sign a challenge (`ykman --verify`) to prove the public key belongs to
   the private key on the device.
3. Generates an ECDSA P-384 key on the device with your chosen PIN and touch policies, and adds the
   self-signed certificate that PKCS#11 needs to see the key.
4. Writes the public key to `~/.ssh/yubikey/` and adds a `Host` block (`PKCS11Provider`,
   `IdentityFile`, `IdentitiesOnly`) above `Host *` in `~/.ssh/config`.
5. Optionally adds the key to servers, tests a login with only this key, and uploads it to code
   hosts.

### What `keygen` does

1. Works out locally which key types your OpenSSH can create (`ssh -Q key`) and your config and
   system crypto policy allow (`PubkeyAcceptedAlgorithms`).
2. Optionally, and only for hosts you name and approve, connects to each one to read the
   `server-sig-algs` list it announces, then disconnects without logging in.
3. Recommends the best type that works everywhere checked, then runs `ssh-keygen -a 64`, which
   asks for the passphrase itself.
4. Continues with the same SSH config, server and code-host steps as `setup`.

## Security model

**What it protects:** your API tokens, the integrity of `~/.ssh/config` and `authorized_keys`,
and the guarantee that only the key you meant gets authorized. It runs as you, on your machine,
with your permissions. It treats everything that comes from a server, an API or the YubiKey as
untrusted.

**Consent**
- Nothing contacts another machine without a prompt that names it and defaults to **no**. That
  covers adding a key to a server, test logins, host checks and code-host API calls.
- Dry runs never write files and never contact anything.

**Tokens**
- With a `gh` (GitHub), `glab` (GitLab) or `tea` (Gitea/Forgejo) login for the server, that
  tool makes the API calls itself, and the token never passes through this one. The login is found from the tool's
  local config, without touching the token or the network.
- Otherwise tokens come from an environment variable or from a prompt with terminal echo off.
  Echo is restored even on Ctrl-C, SIGTERM or end of input.
- Tokens are never written to disk, printed, logged or passed on a command line.
- A token from an environment variable is only offered by default to the service the variable
  is meant for. For example, `GITEA_TOKEN` isn't sent to codeberg.org unless you say yes.
- API calls never follow redirects, so a token can't be bounced to another host. Bitbucket's
  pagination links must keep the same scheme and host.
- Base URLs must be `https://` (`http://` only after a warning), and can't contain credentials,
  a query or a fragment.

**Commands and files**
- Every ssh destination is validated (no leading `-`, no shell metacharacters) and passed after
  `--`, so a host name can't become an ssh option such as `-oProxyCommand`.
- Adding a key to a server runs a fixed POSIX `sh -s` script:
  - The key is in a quoted heredoc, so the remote shell never interprets it. The key line must
    be a single printable line with a base64 blob.
  - A key that's already present is matched by its blob, not its comment, so it isn't added
    twice.
  - If the file has no trailing newline, one is added first, so the last existing key isn't
    corrupted.
  - Permissions are set with `umask 077`, and SELinux labels are restored.
- `~/.ssh/config` is edited by writing a temporary file and renaming it over the original, after
  a timestamped backup.
  - Host patterns and paths are validated. `%` is escaped and paths with spaces are quoted.
  - A config that ssh can't parse is never edited.
  - If the edited config doesn't parse, the original is restored.
  - Symlinked configs (dotfiles repos) are edited at their target, so the link survives.
  - Running the tool again doesn't add a duplicate block.

**Terminal**
- Text from servers, APIs and the YubiKey (including certificate subjects, which anyone with the
  management key can write) is cleaned before it's printed. ANSI/OSC escape sequences, carriage
  returns and bidirectional-override characters show up as visible `\xNN` escapes and can't
  manipulate your terminal.

**Your SSH agent**
- The tool never runs `ssh-add` and never talks to a password manager.
- Its own test logins use `-F /dev/null` and `IdentityAgent=none`, so only the new key is tried.
- The one step that logs in your normal way (with your agent) is adding the key to a server's
  `authorized_keys`, and its prompt says so.

**Supply chain**
- The tool uses no third-party Go modules.
- Releases are reproducible and carry signed build-provenance attestations (see RELEASING.md).
- CI pins GitHub Actions to commit SHAs, runs with a read-only token, and doesn't persist
  checkout credentials.

## Limitations

- **The host check is a hint.** It reads the server's announced `server-sig-algs` without
  verifying the host key, so a network attacker could change the list. That can only change a
  recommendation: no credentials are sent. Code hosts may also filter key types further than they
  announce.
- **Only the default `authorized_keys` location is handled.** Servers with a custom
  `AuthorizedKeysFile` (for example `/etc/ssh/authorized_keys/%u`) need the key added by hand.
- **Test logins ignore your ssh_config.** They resolve the host with `ssh -G`, but then run
  without your config, so `ProxyCommand`, `HostKeyAlias` and similar settings aren't applied
  (`ProxyJump` is).
- **Bitbucket and SourceHut are untested live.** Their API clients are covered by tests against
  local fake servers, but haven't been tried against the live services.
- **A YubiKey can't be backed up.** Keep a second authorized key (another YubiKey, or a key
  file) on every server before removing old keys.

## Code hosts

| Host | API | Token needs |
|---|---|---|
| GitHub / GitHub Enterprise | `POST /user/keys` | classic `write:public_key`, or fine-grained "Git SSH keys: read and write"; or a [`gh`](https://cli.github.com) login with `admin:public_key` |
| GitLab | `POST /api/v4/user/keys` | `api` scope; or a [`glab`](https://gitlab.com/gitlab-org/cli) login |
| Gitea / Forgejo / Codeberg | `POST /api/v1/user/keys` | `write:user`; or a matching [`tea`](https://gitea.com/gitea/tea) login (0.14+), which makes the calls itself |
| Bitbucket Cloud | `POST /2.0/users/{uuid}/ssh-keys` | Atlassian email + API token that can manage SSH keys |
| SourceHut | meta.sr.ht GraphQL `createSSHKey` | personal token with SSH-key read/write |

Each upload first lists your keys and skips keys that are already there.

With a `gh`, `glab` or `tea` login for the server, the tool runs that tool's `api` command
instead of asking for a token, so the token never passes through it. They report failures
differently (`gh` and `glab` exit 1, `tea` exits 0), so the tool runs them with `-i` and goes by
the HTTP status they print.

## Development

```sh
make test   # gofmt check, go vet, go test -race
make fuzz   # fuzz the public-key parser and the ssh_config editor
```

To report a security problem, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
