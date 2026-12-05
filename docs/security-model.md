# Security model

How ssh-key-rotator protects your tokens, your SSH configuration and your servers. For reporting
a vulnerability, see [SECURITY.md](../SECURITY.md).

**What it protects:** your API tokens, the integrity of `~/.ssh/config` and `authorized_keys`,
and the guarantee that only the key you meant gets authorized. It runs as you, on your machine,
with your permissions. It treats everything that comes from a server, an API or the YubiKey as
untrusted.

## Consent

- Nothing contacts another machine without a prompt that names it and defaults to **no**. That
  covers adding a key to a server, test logins, host checks and code-host API calls.
- Dry runs never write files and never contact anything.

## Tokens

- With a `gh` (GitHub), `glab` (GitLab) or `tea` (Gitea/Forgejo) login for the server, that tool
  makes the API calls itself, and the token never passes through ssh-key-rotator. The login is
  found from the tool's local config, without touching the token or the network.
- The three tools report failures differently (`gh` and `glab` exit 1, `tea` exits 0), so they
  run with `-i` and the HTTP status they print decides success, not the exit code.
- Otherwise tokens come from an environment variable or from a prompt with terminal echo off.
  Echo is restored even on Ctrl-C, SIGTERM or end of input.
- Tokens are never written to disk, printed, logged or passed on a command line.
- A token from an environment variable is only offered by default to the service the variable is
  meant for. For example, `GITEA_TOKEN` isn't sent to codeberg.org unless you say yes.
- API calls never follow redirects, so a token can't be bounced to another host. Bitbucket's
  pagination links must keep the same scheme and host.
- Base URLs must be `https://` (`http://` only after a warning), and can't contain credentials, a
  query or a fragment.

## Commands and files

- Every ssh destination is validated (no leading `-`, no shell metacharacters) and passed after
  `--`, so a host name can't become an ssh option such as `-oProxyCommand`.
- Arguments to `gh`, `glab` and `tea` are passed without a shell. Key titles and keys go as
  plain string fields (`gh`, `tea`) or as a JSON body on stdin (`glab`), so they're never read as
  `@file` or expanded as placeholders.
- Adding a key to a server runs a fixed POSIX `sh -s` script:
  - The key is in a quoted heredoc, so the remote shell never interprets it. The key line must be
    a single printable line with a base64 blob.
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

## YubiKey

- Keys are generated on the device, and the private key never leaves it.
- Reusing a key already in a slot runs `ykman piv keys export --verify`: the slot signs a
  challenge, proving the public key belongs to the private key on the device. ykman otherwise
  takes the public key from the slot's certificate, which anyone with the management key could
  replace to get their own key authorized.
- An occupied slot is never overwritten unless you type `overwrite <slot>`.

## Terminal

- Text from servers, APIs and the YubiKey (including certificate subjects, which anyone with the
  management key can write) is cleaned before it's printed. ANSI/OSC escape sequences, carriage
  returns and bidirectional-override characters show up as visible `\xNN` escapes and can't
  manipulate your terminal.

## Your SSH agent

- The tool never runs `ssh-add` and never talks to a password manager.
- Its own test logins use `-F /dev/null` and `IdentityAgent=none`, so only the new key is tried.
- The one step that logs in your normal way (with your agent) is adding the key to a server's
  `authorized_keys`, and its prompt says so.

## Supply chain

- No third-party Go modules.
- Releases are reproducible and carry signed build-provenance attestations (see
  [RELEASING.md](../RELEASING.md)).
- CI pins GitHub Actions to commit SHAs, runs with a read-only token, and doesn't persist
  checkout credentials.

## Known gaps

- **The optional host check is a hint.** It reads the server's announced `server-sig-algs`
  without verifying the host key, so a network attacker could change the list. That can only
  change a recommendation: no credentials are sent.
- **Test logins ignore your ssh_config.** They resolve the host with `ssh -G`, then run without
  your config, so `ProxyCommand`, `HostKeyAlias` and similar settings aren't applied (`ProxyJump`
  is).
