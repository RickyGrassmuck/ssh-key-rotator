package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTeaLoginFor(t *testing.T) {
	logins := []byte(`[{"default":true,"name":"home","ssh_host":"git.example.net","url":"https://git.example.net","user":"me"},
		{"name":"cb","url":"https://codeberg.org","user":"me"}]`)
	for base, want := range map[string]string{
		"https://git.example.net":   "home",
		"git.example.net/":          "home",
		"https://codeberg.org":      "cb",
		"https://git.example.net:8": "",
		"http://git.example.net":    "",
		"https://evil.example":      "",
	} {
		l, ok := teaLoginFor(logins, base)
		if (want == "") == ok || l.Name != want {
			t.Errorf("teaLoginFor(%q) = %q, %v; want %q", base, l.Name, ok, want)
		}
	}
	if _, ok := teaLoginFor([]byte("not json"), "https://codeberg.org"); ok {
		t.Error("bad JSON should match nothing")
	}
}

func TestSplitCLIResponse(t *testing.T) {
	// gh -i: status and headers on stdout, then a blank line, then the body.
	gh := "HTTP/2.0 404 Not Found\r\nContent-Type: application/json\r\n\r\n{\"message\":\"Not Found\"}"
	if s, body, ok := splitCLIResponse(gh, "gh: Not Found (HTTP 404)"); !ok || s != 404 || body != `{"message":"Not Found"}` {
		t.Errorf("gh: %d %q %v", s, body, ok)
	}
	// tea -i: status and headers on stderr, stdout is the body.
	if s, body, ok := splitCLIResponse(`[]`, "HTTP/1.1 200 OK\nContent-Type: application/json\n"); !ok || s != 200 || body != "[]" {
		t.Errorf("tea: %d %q %v", s, body, ok)
	}
	if _, _, ok := splitCLIResponse("", "Error: login not found"); ok {
		t.Error("no status expected")
	}
}

// fakeCLI writes a stand-in for gh or tea that records its arguments and answers like
// "<tool> api -i". ghStyle puts the status line and headers on stdout and exits 1 on errors
// (as gh does); otherwise they go to stderr and it always exits 0 (as tea does).
func fakeCLI(t *testing.T, ghStyle bool, status, body string) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	bin = filepath.Join(dir, "tool")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '" + argsFile + "'\n"
	if ghStyle {
		script += "printf 'HTTP/2.0 " + status + "\\r\\nContent-Type: application/json\\r\\n\\r\\n%s' '" + body + "'\n"
		if !strings.HasPrefix(status, "2") {
			script += "echo 'gh: request failed' >&2\nexit 1\n"
		}
	} else {
		script += "printf 'HTTP/1.1 " + status + "\\n' >&2\nprintf '%s' '" + body + "'\n"
	}
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile
}

func readArgs(t *testing.T, f string) string {
	t.Helper()
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const trickyTitle = "YubiKey 1 slot 82; $(touch pwned) @/etc/passwd"

func TestTeaForgeAdd(t *testing.T) {
	f := newTeaForge("home", "https://git.example.net")
	var argsFile string
	f.bin, argsFile = fakeCLI(t, false, "201 Created", `{"id":1}`)
	if err := f.Add(context.Background(), trickyTitle, testKey); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{"api", "--login=home", "-i", "-X", "POST", "/user/keys",
		"-f", "title=" + trickyTitle, "-f", "key=" + testKey, "-F", "read_only=false"}, "\n") + "\n"
	if got := readArgs(t, argsFile); got != want {
		t.Errorf("tea args =\n%s\nwant\n%s", got, want)
	}
}

func TestTeaForgeErrorDespiteExitZero(t *testing.T) {
	f := newTeaForge("home", "https://git.example.net")
	f.bin, _ = fakeCLI(t, false, "403 Forbidden", `{"message":"token does not have at least one of required scope(s): [write:user]"}`)
	err := f.Add(context.Background(), "t", testKey)
	if statusOf(err) != 403 || !strings.Contains(f.Hint(err), "write:user") {
		t.Errorf("err %v, hint %q", err, f.Hint(err))
	}
}

func TestTeaForgeKeys(t *testing.T) {
	f := newTeaForge("home", "https://git.example.net")
	var argsFile string
	f.bin, argsFile = fakeCLI(t, false, "200 OK", `[{"key":"ssh-ed25519 AAAA one"},{"key":"ssh-rsa BBBB two"}]`)
	keys, err := f.Keys(context.Background())
	if err != nil || len(keys) != 2 || !containsKey(keys, "ssh-rsa BBBB other-comment") {
		t.Fatalf("keys %v, err %v", keys, err)
	}
	if got := readArgs(t, argsFile); !strings.Contains(got, "/user/keys?limit=50&page=1") {
		t.Errorf("args: %s", got)
	}
}

func TestGhForgeAdd(t *testing.T) {
	f := newGhForge("github.com")
	var argsFile string
	f.bin, argsFile = fakeCLI(t, true, "201 Created", `{"id":1}`)
	if err := f.Add(context.Background(), trickyTitle, testKey); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{"api", "--hostname", "github.com", "-i", "-X", "POST", "/user/keys",
		"-f", "title=" + trickyTitle, "-f", "key=" + testKey}, "\n") + "\n"
	if got := readArgs(t, argsFile); got != want {
		t.Errorf("gh args =\n%s\nwant\n%s", got, want)
	}
}

func TestGhForgeErrorWithExitOne(t *testing.T) {
	f := newGhForge("github.com")
	f.bin, _ = fakeCLI(t, true, "404 Not Found", `{"message":"Not Found"}`)
	_, err := f.Keys(context.Background())
	if statusOf(err) != 404 || !strings.Contains(f.Hint(err), "admin:public_key") {
		t.Errorf("err %v, hint %q", err, f.Hint(err))
	}
}

func TestGhForgeKeys(t *testing.T) {
	f := newGhForge("ghe.example.com")
	var argsFile string
	f.bin, argsFile = fakeCLI(t, true, "200 OK", `[{"id":1,"key":"ecdsa-sha2-nistp384 AAAA"}]`)
	keys, err := f.Keys(context.Background())
	if err != nil || len(keys) != 1 || f.GitSSH() != "git@ghe.example.com" {
		t.Fatalf("keys %v, err %v", keys, err)
	}
	if got := readArgs(t, argsFile); !strings.Contains(got, "--hostname\nghe.example.com\n") || !strings.Contains(got, "per_page=100&page=1") {
		t.Errorf("args: %s", got)
	}
}

// fakeCLIStdin is fakeCLI (gh style) that also saves what it reads on stdin.
func fakeCLIStdin(t *testing.T, status, body string) (bin, argsFile, stdinFile string) {
	t.Helper()
	bin, argsFile = fakeCLI(t, true, status, body)
	stdinFile = argsFile + ".stdin"
	script, _ := os.ReadFile(bin)
	script = []byte(strings.Replace(string(script), "#!/bin/sh\n", "#!/bin/sh\ncat > '"+stdinFile+"'\n", 1))
	if err := os.WriteFile(bin, script, 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile, stdinFile
}

func TestGlabForgeAdd(t *testing.T) {
	f := newGlabForge("gitlab.com")
	var argsFile, stdinFile string
	f.bin, argsFile, stdinFile = fakeCLIStdin(t, "201 Created", `{"id":1}`)
	title := trickyTitle + " :namespace :repo"
	if err := f.Add(context.Background(), title, testKey); err != nil {
		t.Fatal(err)
	}
	wantArgs := strings.Join([]string{"api", "--hostname", "gitlab.com", "-i", "-X", "POST", "--input", "-", "user/keys"}, "\n") + "\n"
	if got := readArgs(t, argsFile); got != wantArgs {
		t.Errorf("glab args =\n%s\nwant\n%s", got, wantArgs)
	}
	var sent map[string]string
	if err := json.Unmarshal([]byte(readArgs(t, stdinFile)), &sent); err != nil {
		t.Fatal(err)
	}
	if sent["title"] != title || sent["key"] != testKey || sent["usage_type"] != "auth" {
		t.Errorf("body sent: %v", sent)
	}
}

func TestGlabForgeKeysAndErrors(t *testing.T) {
	f := newGlabForge("gitlab.com")
	var argsFile string
	f.bin, argsFile = fakeCLI(t, true, "200 OK", `[{"id":1,"key":"ssh-ed25519 AAAA x"}]`)
	if keys, err := f.Keys(context.Background()); err != nil || len(keys) != 1 {
		t.Fatalf("keys %v, err %v", keys, err)
	}
	if got := readArgs(t, argsFile); !strings.Contains(got, "user/keys?per_page=100&page=1") {
		t.Errorf("args: %s", got)
	}
	f.bin, _ = fakeCLI(t, true, "403 Forbidden", `{"message":"403 Forbidden"}`)
	err := f.Add(context.Background(), "t", testKey)
	if statusOf(err) != 403 || !strings.Contains(f.Hint(err), "'api' scope") {
		t.Errorf("err %v, hint %q", err, f.Hint(err))
	}
}
