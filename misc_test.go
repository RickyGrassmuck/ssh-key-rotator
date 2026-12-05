package main

import (
	"strings"
	"testing"
)

func TestInsertBlockAboveHostStar(t *testing.T) {
	cfg := "Host a\n\tHostName 1.2.3.4\n\nHost *\n\tForwardAgent yes\n\nHost myserver\n    HostName 5.6.7.8\n"
	got := insertBlock(cfg, "BLOCK")
	want := "Host a\n\tHostName 1.2.3.4\n\nBLOCK\n\nHost *\n\tForwardAgent yes\n\nHost myserver\n    HostName 5.6.7.8\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestInsertBlockLowercaseHostStar(t *testing.T) {
	if got := insertBlock("host *\n  User x\n", "B"); got != "B\n\nhost *\n  User x\n" {
		t.Errorf("got %q", got)
	}
}

func TestInsertBlockAppendsWithoutHostStar(t *testing.T) {
	if got := insertBlock("Host a\n  User x", "B"); got != "Host a\n  User x\n\nB\n" {
		t.Errorf("got %q", got)
	}
	if got := insertBlock("", "B"); got != "B\n" {
		t.Errorf("empty config: got %q", got)
	}
	// "Host *.lan" isn't the catch-all.
	if got := insertBlock("Host *.lan\n  User x\n", "B"); !strings.HasSuffix(got, "\nB\n") {
		t.Errorf("got %q", got)
	}
}

func TestConfigBlock(t *testing.T) {
	b := configBlock("YubiKey 123 PIV slot 82", "myserver box", "/lib/yk.so", "~/.ssh/yubikey/k.pub", true, "2026-12-05")
	for _, want := range []string{"# YubiKey 123 PIV slot 82, added", "Host myserver box", "PKCS11Provider /lib/yk.so",
		"IdentityFile ~/.ssh/yubikey/k.pub", "IdentitiesOnly yes", "IdentityAgent none"} {
		if !strings.Contains(b, want) {
			t.Errorf("block lacks %q:\n%s", want, b)
		}
	}
	file := configBlock("RSA 4096 key", "h", "", "~/.ssh/id_rsa4096", false, "d")
	if strings.Contains(file, "IdentityAgent") || strings.Contains(file, "PKCS11Provider") {
		t.Errorf("file-key block has PKCS11Provider or IdentityAgent:\n%s", file)
	}
	if !strings.Contains(file, "IdentityFile ~/.ssh/id_rsa4096") {
		t.Errorf("file-key block lacks IdentityFile:\n%s", file)
	}
}

const pivInfoSample = `PIV version:              5.4.3
PIN tries remaining:      3/3
Slot 9A (AUTHENTICATION):
  Private key type: ECCP256
  Subject DN:       CN=Yubico PIV Authentication

Slot 9D (KEY_MANAGEMENT):
  Private key type: ECCP256
Slot 82 (RETIRED1):
  Private key type: ECCP384
`

func TestSlotDetails(t *testing.T) {
	if d := slotDetails(pivInfoSample, "9a"); len(d) != 3 || !strings.Contains(d[1], "ECCP256") {
		t.Errorf("9a: %q", d)
	}
	if d := slotDetails(pivInfoSample, "82"); len(d) != 2 || !strings.Contains(d[1], "ECCP384") {
		t.Errorf("82: %q", d)
	}
	if d := slotDetails(pivInfoSample, "83"); d != nil {
		t.Errorf("83 should be empty, got %q", d)
	}
	if d := slotDetails(pivInfoSample, "9c"); d != nil {
		t.Errorf("9c should be empty, got %q", d)
	}
}

func TestValidSlot(t *testing.T) {
	for _, s := range []string{"9a", "9c", "9d", "9e", "82", "8f", "90", "95"} {
		if !validSlot(s) {
			t.Errorf("%s should be valid", s)
		}
	}
	for _, s := range []string{"81", "96", "9b", "f9", "9A", "", "82 "} {
		if validSlot(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
}

func TestSplitTarget(t *testing.T) {
	cases := map[string][2]string{
		"git@github.com":         {"git@github.com", ""},
		"git@gitea.lan:2222":     {"git@gitea.lan", "2222"},
		"gitea.lan:22":           {"gitea.lan", "22"},
		"git@[fd7a::1]":          {"git@[fd7a::1]", ""},
		"git@codeberg.org":       {"git@codeberg.org", ""},
		"user@host.example.com:": {"user@host.example.com:", ""},
	}
	for in, want := range cases {
		h, p := splitTarget(in)
		if h != want[0] || p != want[1] {
			t.Errorf("splitTarget(%q) = %q, %q; want %q, %q", in, h, p, want[0], want[1])
		}
	}
}

func TestParsePublicKey(t *testing.T) {
	// A real-format ed25519 public key (type string matches the blob).
	ok := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@host"
	if got, err := parsePublicKey("# comment\n\n" + ok + "\n"); err != nil || got != ok {
		t.Errorf("got %q, %v", got, err)
	}
	bad := []string{
		"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n",
		"ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl", // type mismatch
		"ssh-ed25519 not-base64!!",
		"justoneword",
		"",
	}
	for _, b := range bad {
		if _, err := parsePublicKey(b); err == nil {
			t.Errorf("parsePublicKey(%q) should fail", b)
		}
	}
}

func TestKeyIDIgnoresComment(t *testing.T) {
	if !containsKey([]string{"ecdsa-sha2-nistp384 AAAA"}, "ecdsa-sha2-nistp384 AAAA yk-1-slot82") {
		t.Error("comment should be ignored")
	}
	if containsKey([]string{"ecdsa-sha2-nistp384 AAAB"}, "ecdsa-sha2-nistp384 AAAA") {
		t.Error("different keys matched")
	}
}

func TestParseSSHG(t *testing.T) {
	r := parseSSHG("user joy\nhostname 192.0.2.20\nport 22\nproxyjump none\nidentityfile ~/.ssh/x\n")
	if r.User != "joy" || r.HostName != "192.0.2.20" || r.Port != "22" || r.ProxyJump != "none" {
		t.Errorf("got %+v", r)
	}
}

func TestTildePath(t *testing.T) {
	if got := tildePath("/home/j", "/home/j/.ssh/yubikey/a.pub"); got != "~/.ssh/yubikey/a.pub" {
		t.Errorf("got %q", got)
	}
	if got := tildePath("/home/j", "/etc/x"); got != "/etc/x" {
		t.Errorf("got %q", got)
	}
}

func TestShellQuote(t *testing.T) {
	if shellQuote("CN=SSH yk") != "'CN=SSH yk'" || shellQuote("plain-arg") != "plain-arg" || shellQuote("it's") != `'it'\''s'` {
		t.Error("shellQuote mismatch")
	}
}

func TestInsertBlockBeforeMatchAll(t *testing.T) {
	got := insertBlock("Host a\n  User x\n\nMatch all\n  IdentityAgent ~/agent.sock\n", "B")
	if !strings.Contains(got, "B\n\nMatch all") {
		t.Errorf("block should precede 'Match all':\n%s", got)
	}
}

func TestBlockBodyDetectsExistingBlock(t *testing.T) {
	block := configBlock("label", "h1 h2", "/lib.so", "~/.ssh/k.pub", false, "2026-01-01")
	cfg := insertBlock("Host *\n  User x\n", block)
	if !strings.Contains(cfg, blockBody("h1 h2", "/lib.so", "~/.ssh/k.pub", false)) {
		t.Error("an inserted block should be recognized on the next run, whatever its date")
	}
}

func FuzzParsePublicKey(f *testing.F) {
	f.Add("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl c")
	f.Add("ssh-rsa AAAA")
	f.Add("x AAAA/////w==")
	f.Fuzz(func(t *testing.T, s string) {
		if line, err := parsePublicKey(s); err == nil && len(strings.Fields(line)) < 2 {
			t.Errorf("accepted %q as %q", s, line)
		}
	})
}

func FuzzInsertBlock(f *testing.F) {
	f.Add("Host *\n  User x\n")
	f.Add("Host a\r\nMatch all\r\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, cfg string) {
		const block = "# BLOCK-MARKER\nHost z\n    IdentitiesOnly yes"
		got := insertBlock(cfg, block)
		if strings.Count(got, "# BLOCK-MARKER")-strings.Count(cfg, "# BLOCK-MARKER") != 1 {
			t.Errorf("block not inserted exactly once into %q", cfg)
		}
	})
}

func TestVersionString(t *testing.T) {
	cases := []struct{ ldflags, module, want string }{
		{"v1.2.3", "v0.0.1", "v1.2.3"},
		{"", "v1.4.0", "v1.4.0"},
		{"", "(devel)", "dev"},
		{"", "", "dev"},
	}
	for _, c := range cases {
		if got := versionString(c.ldflags, c.module); got != c.want {
			t.Errorf("versionString(%q, %q) = %q, want %q", c.ldflags, c.module, got, c.want)
		}
	}
}
