package main

import (
	"slices"
	"strings"
	"testing"
)

func TestParseOpenSSHVersion(t *testing.T) {
	text, major, minor, ok := parseOpenSSHVersion("OpenSSH_10.2p1, OpenSSL 3.5.9 29 Sep 2026")
	if !ok || text != "10.2p1" || major != 10 || minor != 2 {
		t.Errorf("got %q %d.%d %v", text, major, minor, ok)
	}
	if _, _, _, ok := parseOpenSSHVersion("Dropbear v2024.86"); ok {
		t.Error("Dropbear isn't OpenSSH")
	}
}

func TestAcceptedFromSSHG(t *testing.T) {
	set := acceptedFromSSHG("user joy\npubkeyacceptedalgorithms ecdsa-sha2-nistp384,rsa-sha2-512,ssh-ed25519\nport 22\n")
	if !set["rsa-sha2-512"] || !set["ecdsa-sha2-nistp384"] || set["ecdsa-sha2-nistp521"] {
		t.Errorf("got %v", set)
	}
}

// From a real probe of a Tailscale SSH (Go x/crypto/ssh) server.
const probeSample = `debug1: SSH2_MSG_SERVICE_ACCEPT received
debug1: kex_ext_info_client_parse: server-sig-algs=<ssh-ed25519,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-256,rsa-sha2-512,ssh-rsa,ssh-mldsa-44,ssh-mldsa-65,ssh-mldsa-87>
debug1: Authentications that can continue: publickey`

func TestParseServerSigAlgs(t *testing.T) {
	algs := parseServerSigAlgs(probeSample)
	if len(algs) != 12 || !slices.Contains(algs, "ecdsa-sha2-nistp384") || !slices.Contains(algs, "ssh-mldsa-65") {
		t.Errorf("got %v", algs)
	}
	if parseServerSigAlgs("debug1: Connection timed out") != nil {
		t.Error("expected nil without server-sig-algs")
	}
}

func TestProbeArgsNeverAuthenticate(t *testing.T) {
	args := strings.Join(probeArgs(sshResolved{HostName: "h", User: "u", Port: "22"}), " ")
	for _, want := range []string{"-F /dev/null", "IdentityAgent=none", "PubkeyAuthentication=no",
		"PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "BatchMode=yes",
		"UserKnownHostsFile=/dev/null", "GlobalKnownHostsFile=/dev/null"} {
		if !strings.Contains(args, want) {
			t.Errorf("probe args lack %q: %s", want, args)
		}
	}
}

// This PC (OpenSSH 10.2p1, Fedora DEFAULT policy) as inventoried.
var fedora44Types = toSet(strings.Fields("ssh-ed25519 ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 ssh-rsa"))
var fedora44Accepted = toSet(strings.Split("ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,ssh-ed25519,rsa-sha2-256,rsa-sha2-512", ","))

func TestAssessLocalWithoutMLDSA(t *testing.T) {
	list := assessLocal("10.2p1", 10, 2, fedora44Types, fedora44Accepted)
	if list[0].Local || !strings.Contains(list[0].LocalWhy, "10.6") {
		t.Errorf("ML-DSA should be unavailable with a 10.6 note: %+v", list[0])
	}
	if got := list[recommend(list)].Name; got != "RSA 4096" {
		t.Errorf("recommended %q, want RSA 4096", got)
	}
}

func TestAssessLocalWithMLDSA(t *testing.T) {
	types := toSet(append(strings.Fields("ssh-mldsa44-ed25519"), "ssh-rsa", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"))
	accepted := toSet([]string{"ssh-mldsa44-ed25519", "rsa-sha2-512", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"})
	list := assessLocal("10.6p2", 10, 6, types, accepted)
	if got := list[recommend(list)].Name; !strings.HasPrefix(got, "ML-DSA") {
		t.Errorf("recommended %q, want the ML-DSA hybrid", got)
	}
}

func TestPolicyBlocksType(t *testing.T) {
	accepted := toSet([]string{"ecdsa-sha2-nistp384"}) // e.g. a strict crypto policy without RSA
	list := assessLocal("10.2p1", 10, 2, fedora44Types, accepted)
	if list[1].Local || !strings.Contains(list[1].LocalWhy, "PubkeyAcceptedAlgorithms") {
		t.Errorf("RSA should be blocked by policy: %+v", list[1])
	}
	if got := list[recommend(list)].Name; got != "ECDSA P-384" {
		t.Errorf("recommended %q, want ECDSA P-384", got)
	}
}

func TestRecommendSkipsTypesAHostRejects(t *testing.T) {
	types := toSet([]string{"ssh-mldsa44-ed25519", "ssh-rsa", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"})
	accepted := toSet([]string{"ssh-mldsa44-ed25519", "rsa-sha2-512", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"})
	list := assessLocal("10.6p2", 10, 6, types, accepted)
	list[0].Rejecting = []string{"git@github.com"} // a host that doesn't take ML-DSA yet
	list[1].Accepting = []string{"git@github.com"}
	if got := list[recommend(list)].Name; got != "RSA 4096" {
		t.Errorf("recommended %q, want RSA 4096", got)
	}
	// If every type is rejected somewhere, fall back to the best local one.
	for i := range list {
		list[i].Rejecting = []string{"x"}
	}
	if got := recommend(list); got != 0 {
		t.Errorf("fallback = %d, want 0", got)
	}
}

func TestIdentityOnlyArgs(t *testing.T) {
	file := strings.Join(Identity{IdentityFile: "/k"}.onlyArgs(), " ")
	if strings.Contains(file, "PKCS11Provider") || !strings.Contains(file, "IdentityFile=/k") || !strings.Contains(file, "IdentityAgent=none") {
		t.Errorf("file identity args: %s", file)
	}
	tok := strings.Join(Identity{IdentityFile: "/k.pub", PKCS11: "/lib.so"}.onlyArgs(), " ")
	if !strings.Contains(tok, "PKCS11Provider=/lib.so") {
		t.Errorf("token identity args: %s", tok)
	}
}
