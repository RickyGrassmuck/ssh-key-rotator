package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCleanNeutralizesTerminalEscapes(t *testing.T) {
	evil := "ok\x1b]52;c;ZXZpbA==\x07\x1b[2J\rhidden‮evil\x9b31m"
	got := clean(evil)
	for _, bad := range []string{"\x1b", "\x07", "\r", "‮", "\x9b"} {
		if strings.Contains(got, bad) {
			t.Errorf("clean left %q in %q", bad, got)
		}
	}
	if !strings.HasPrefix(got, "ok\\x1b]52") {
		t.Errorf("escapes should become visible: %q", got)
	}
	if clean("a\nb\tc") != "a\nb\tc" || cleanLine("a\nb") != "a b" {
		t.Error("newline/tab handling")
	}
}

func TestCheckDest(t *testing.T) {
	for _, ok := range []string{"myserver", "git@github.com", "admin@192.0.2.10", "host.example.com", "fd7a::1"} {
		if err := checkDest(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"-oProxyCommand=touch /tmp/x", "-p", "a b", "host;rm", "$(id)", "", "user@-x@host"} {
		if checkDest(bad) == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestCheckHostPattern(t *testing.T) {
	for _, ok := range []string{"myserver", "*.lan", "192.0.2.*", "!jump", "host-1"} {
		if err := checkHostPattern(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"git@github.com", "-x", "!-x", "a\"b", "a,b", "a\x1bb"} {
		if checkHostPattern(bad) == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestSSHConfigPath(t *testing.T) {
	cases := map[string]string{
		"~/.ssh/id_rsa4096":       "~/.ssh/id_rsa4096",
		"~/my keys/id":            `"~/my keys/id"`,
		"/home/u/100%/id":         "/home/u/100%%/id",
		"~/.ssh/yubikey/yk-1.pub": "~/.ssh/yubikey/yk-1.pub",
	}
	for in, want := range cases {
		if got, err := sshConfigPath(in); err != nil || got != want {
			t.Errorf("sshConfigPath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{`~/a"b`, "~/${HOME}/k", "~/a\nIdentityAgent none", `~/a\b`} {
		if _, err := sshConfigPath(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestParseBaseURL(t *testing.T) {
	good := map[string]string{
		"gitea.example.com":          "https://gitea.example.com",
		"https://codeberg.org/":      "https://codeberg.org",
		"https://example.com/gitea/": "https://example.com/gitea",
		"https://host:3000":          "https://host:3000",
		"  https://gitlab.com  ":     "https://gitlab.com",
		"http://gitea.lan":           "http://gitea.lan",
	}
	for in, want := range good {
		got, insecure, err := parseBaseURL(in)
		if err != nil || got != want || insecure != strings.HasPrefix(want, "http://") {
			t.Errorf("parseBaseURL(%q) = %q, %v, %v; want %q", in, got, insecure, err, want)
		}
	}
	for _, bad := range []string{"ftp://host", "file:///etc", "https://user:pw@host", "https://host/?x=1",
		"https://host/#frag", "https://", "javascript:alert(1)"} {
		if _, _, err := parseBaseURL(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestSameOrigin(t *testing.T) {
	base := "https://api.bitbucket.org/2.0"
	if !sameOrigin(base, "https://api.bitbucket.org/2.0/users/x/ssh-keys?page=2") {
		t.Error("same host should pass")
	}
	for _, bad := range []string{"https://api.bitbucket.org.evil.com/2.0/x", "http://api.bitbucket.org/2.0/x",
		"https://evil@api.bitbucket.org/2.0/x", "https://api.bitbucket.org:444/2.0/x", "//evil.com/x"} {
		if sameOrigin(base, bad) {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestWeakSlotKey(t *testing.T) {
	if !weakSlotKey([]string{"  Private key type: ECCP256"}) || !weakSlotKey([]string{"  Private key type: ED25519"}) {
		t.Error("P-256 / Ed25519 should be weak")
	}
	if weakSlotKey([]string{"  Private key type: ECCP384"}) {
		t.Error("P-384 isn't weak")
	}
}

// runAuthorize runs the authorize script with sh against a temporary $HOME.
func runAuthorize(t *testing.T, home, pub string) string {
	t.Helper()
	script, err := authorizeScript(pub)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-s")
	cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	return string(out)
}

func TestAuthorizeScript(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	home := t.TempDir()
	ak := filepath.Join(home, ".ssh", "authorized_keys")
	// An existing file without a trailing newline must not have its last key corrupted.
	if err := os.MkdirAll(filepath.Dir(ak), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ak, []byte("ssh-rsa AAAAold old@host"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A comment full of shell syntax must land verbatim and run nothing.
	pub := "ecdsa-sha2-nistp384 AAAAE2VjZHNh+/= $(touch pwned) `id` ';rm -rf ~' SSH_KEY_ROTATOR_EOF"
	runAuthorize(t, home, pub)
	got, _ := os.ReadFile(ak)
	want := "ssh-rsa AAAAold old@host\n" + pub + "\n"
	if string(got) != want {
		t.Fatalf("authorized_keys =\n%q\nwant\n%q", got, want)
	}
	if _, err := os.Stat(filepath.Join(home, "pwned")); err == nil {
		t.Fatal("the key comment was executed")
	}
	// Same key, different comment and with options in the file: not added twice.
	if out := runAuthorize(t, home, "ecdsa-sha2-nistp384 AAAAE2VjZHNh+/= other comment"); !strings.Contains(out, "already") {
		t.Errorf("expected 'already', got %q", out)
	}
	if got2, _ := os.ReadFile(ak); string(got2) != want {
		t.Errorf("file changed on the second run:\n%q", got2)
	}
	if fi, _ := os.Stat(filepath.Join(home, ".ssh")); fi.Mode().Perm()&0o077 != 0 {
		t.Errorf(".ssh is %v", fi.Mode().Perm())
	}
}

func TestAuthorizeScriptRefusesMultiline(t *testing.T) {
	for _, bad := range []string{"ssh-rsa AAAA\nssh-rsa BBBB", "ssh-rsa AAAA\x1b[2J", "ssh-rsa not;base64"} {
		if _, err := authorizeScript(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestPemToSSHExtractsFromNoisyOutput(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	k := filepath.Join(dir, "k")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ecdsa", "-b", "384", "-N", "", "-C", "", "-f", k).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	pemOut, err := exec.Command("ssh-keygen", "-e", "-m", "PKCS8", "-f", k+".pub").Output()
	if err != nil {
		t.Fatal(err)
	}
	pubLine, _ := os.ReadFile(k + ".pub")
	noisy := "Enter PIN: \nTouch your YubiKey...\n" + string(pemOut) + "trailing junk\n"
	pem, line, err := pemToSSH(noisy)
	if err != nil {
		t.Fatal(err)
	}
	if keyID(line) != keyID(string(pubLine)) || !strings.HasPrefix(pem, "-----BEGIN PUBLIC KEY-----") || strings.Contains(pem, "junk") {
		t.Errorf("got line %q pem %q", line, pem)
	}
	if _, _, err := pemToSSH("no key here"); err == nil {
		t.Error("expected an error without a PEM block")
	}
}

func TestFailureHint(t *testing.T) {
	// From a real failed git test: PIN entered, YubiKey not touched in time.
	sample := "C_Sign failed: 257\r\nsign_and_send_pubkey: signing failed for ECDSA \"pkcs11:?module-path=/usr/lib64/libykcs11.so.2\": unexpected internal error\r\n" +
		"Load key \"/home/u/.ssh/yubikey/yk-1-slot82.pub\": bad permissions\r\ngit@github.com: Permission denied (publickey)."
	if h := failureHint(sample); !strings.Contains(h, "touched") || !strings.Contains(h, "harmless") {
		t.Errorf("hint for an untouched YubiKey: %q", h)
	}
	if h := failureHint("C_Login failed: 160"); !strings.Contains(h, "PIN") {
		t.Errorf("hint for a wrong PIN: %q", h)
	}
	if h := failureHint("git@github.com: Permission denied (publickey)."); !strings.Contains(h, "didn't accept") {
		t.Errorf("hint for an unknown key: %q", h)
	}
	if failureHint("Hi user! You've successfully authenticated") != "" {
		t.Error("no hint expected on success")
	}
}
