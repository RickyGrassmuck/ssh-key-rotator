# Contributing

ssh-key-rotator is plain Go (1.26+) with no third-party modules.

```sh
make build   # static binary ./ssh-key-rotator
make test    # gofmt check, go vet, go test -race
make fuzz    # fuzz the public-key parser and the ssh_config editor
make dist    # release archives in dist/ (Linux, GNU tar)
```

Changes go through pull requests, and CI's `ci-ok` check must pass before merging.

Before changing how the tool handles tokens, runs commands, edits files or contacts hosts, read
[docs/security-model.md](docs/security-model.md) and keep its guarantees. Every step that contacts
another machine must name it and default to no.

Releases are cut by pushing a version tag; see [RELEASING.md](RELEASING.md).
