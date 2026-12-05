package main

import (
	"context"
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

func TestTeaStatus(t *testing.T) {
	// Real stderr from "tea api -i": tea exits 0 on a 404.
	if s, ok := teaStatus("HTTP/1.1 404 Not Found\nContent-Type: application/json\n"); !ok || s != 404 {
		t.Errorf("got %d %v", s, ok)
	}
	if _, ok := teaStatus("Error: login not found"); ok {
		t.Error("no status expected")
	}
}

// fakeTea writes a stand-in for tea that records its arguments and answers like "tea api -i".
func fakeTea(t *testing.T, status, body string) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	bin = filepath.Join(dir, "tea")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '" + argsFile + "'\n" +
		"printf 'HTTP/1.1 " + status + "\\n' >&2\nprintf '%s' '" + body + "'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile
}

func TestTeaGiteaAdd(t *testing.T) {
	bin, argsFile := fakeTea(t, "201 Created", `{"id":1}`)
	tg := &teaGitea{login: "home", base: "https://git.example.net", bin: bin}
	title := "YubiKey 1 slot 82; $(touch pwned) @/etc/passwd"
	if err := tg.Add(context.Background(), title, testKey); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(argsFile)
	want := strings.Join([]string{"api", "--login=home", "-i", "-X", "POST", "/user/keys",
		"-f", "title=" + title, "-f", "key=" + testKey, "-F", "read_only=false"}, "\n") + "\n"
	if string(got) != want {
		t.Errorf("tea args =\n%s\nwant\n%s", got, want)
	}
}

func TestTeaGiteaErrorsDespiteExitZero(t *testing.T) {
	bin, _ := fakeTea(t, "403 Forbidden", `{"message":"token does not have at least one of required scope(s): [write:user]"}`)
	tg := &teaGitea{login: "home", base: "https://git.example.net", bin: bin}
	err := tg.Add(context.Background(), "t", testKey)
	if statusOf(err) != 403 || !strings.Contains(tg.Hint(err), "write:user") {
		t.Errorf("err %v, hint %q", err, tg.Hint(err))
	}
}

func TestTeaGiteaKeys(t *testing.T) {
	bin, argsFile := fakeTea(t, "200 OK", `[{"key":"ssh-ed25519 AAAA one"},{"key":"ssh-rsa BBBB two"}]`)
	tg := &teaGitea{login: "home", base: "https://git.example.net", bin: bin}
	keys, err := tg.Keys(context.Background())
	if err != nil || len(keys) != 2 || !containsKey(keys, "ssh-rsa BBBB other-comment") {
		t.Fatalf("keys %v, err %v", keys, err)
	}
	if got, _ := os.ReadFile(argsFile); !strings.Contains(string(got), "/user/keys?limit=50&page=1") {
		t.Errorf("args: %s", got)
	}
}
