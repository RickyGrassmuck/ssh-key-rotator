BIN := ssh-key-rotator
# Release builds pass VERSION=vX.Y.Z; otherwise it comes from git.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# Unix-only: the tool relies on stty, /dev/stdin and OpenSSH.
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
# Static, stripped and reproducible: no cgo, no local paths, no build ID.
GOFLAGS_BUILD := -trimpath -ldflags='-s -w -buildid= -X main.version=$(VERSION)'

.PHONY: build test fuzz dist install clean

build:
	CGO_ENABLED=0 go build $(GOFLAGS_BUILD) -o $(BIN) .

test:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go test -race ./...

fuzz:
	go test -run '^$$' -fuzz FuzzParsePublicKey -fuzztime 30s .
	go test -run '^$$' -fuzz FuzzInsertBlock -fuzztime 30s .

# Release archives and checksums in dist/. Tarballs get fixed names, owners and timestamps, so
# the same commit and Go version build byte-identical archives. Needs GNU tar and sha256sum
# (Linux, as in CI).
dist:
	rm -rf dist
	mkdir -p dist
	set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; name=$(BIN)_$(VERSION)_$${os}_$${arch}; \
		mkdir -p dist/$$name; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build $(GOFLAGS_BUILD) -o dist/$$name/$(BIN) .; \
		cp LICENSE README.md dist/$$name/; \
		tar -C dist --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - $$name \
			| gzip -9n > dist/$$name.tar.gz; \
		rm -rf dist/$$name; \
	done
	cd dist && sha256sum *.tar.gz > SHA256SUMS

install: build
	mkdir -p $(HOME)/.local/bin
	install -m 755 $(BIN) $(HOME)/.local/bin/$(BIN)

clean:
	rm -rf $(BIN) dist
