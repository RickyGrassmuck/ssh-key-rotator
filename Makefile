BIN := ssh-key-rotator

.PHONY: build test fuzz install clean

# Static, dependency-free binary (pure Go, no cgo).
build:
	CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o $(BIN) .

test:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go test -race ./...

fuzz:
	go test -run '^$$' -fuzz FuzzParsePublicKey -fuzztime 30s .
	go test -run '^$$' -fuzz FuzzInsertBlock -fuzztime 30s .

install: build
	mkdir -p $(HOME)/.local/bin
	install -m 755 $(BIN) $(HOME)/.local/bin/$(BIN)

clean:
	rm -f $(BIN)
