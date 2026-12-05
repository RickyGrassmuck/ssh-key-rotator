BIN := ssh-key-rotator

.PHONY: build test install clean

# Static, dependency-free binary (pure Go, no cgo).
build:
	CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o $(BIN) .

test:
	go vet ./...
	go test ./...

install: build
	install -D -m 755 $(BIN) $(HOME)/.local/bin/$(BIN)

clean:
	rm -f $(BIN)
