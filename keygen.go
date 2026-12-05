package main

// keygen: create a standard (file) SSH key of the best type this system, and optionally the
// hosts you log in to, support as an alternative to Ed25519.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// keyChoice is one candidate key type, best first in candidateChoices.
type keyChoice struct {
	Name    string   // what the user sees
	KeyType string   // key type as "ssh -Q key" names it
	SigAlgs []string // signature algorithms; a host must accept at least one
	Keygen  []string // ssh-keygen -t/-b arguments ("" -t value = discovered by probing)
	File    string   // default file name under ~/.ssh
	Why     string
	PQ      bool
}

func candidateChoices() []keyChoice {
	return []keyChoice{
		{Name: "ML-DSA-44 + Ed25519 hybrid", KeyType: "ssh-mldsa44-ed25519", SigAlgs: []string{"ssh-mldsa44-ed25519"},
			File: "id_mldsa44_ed25519", PQ: true,
			Why: "post-quantum hybrid: holds as long as either ML-DSA or Ed25519 does. Needs OpenSSH 10.6+ at both ends."},
		{Name: "RSA 4096", KeyType: "ssh-rsa", SigAlgs: []string{"rsa-sha2-512", "rsa-sha2-256"},
			Keygen: []string{"-t", "rsa", "-b", "4096"}, File: "id_rsa4096",
			Why: "no elliptic curves at all, so the 256-bit-curve result doesn't touch it; accepted almost everywhere."},
		{Name: "ECDSA P-384", KeyType: "ecdsa-sha2-nistp384", SigAlgs: []string{"ecdsa-sha2-nistp384"},
			Keygen: []string{"-t", "ecdsa", "-b", "384"}, File: "id_ecdsa384",
			Why: "the CNSA 1.0 curve, which NSA still approves; small and fast, but still elliptic-curve."},
		{Name: "ECDSA P-521", KeyType: "ecdsa-sha2-nistp521", SigAlgs: []string{"ecdsa-sha2-nistp521"},
			Keygen: []string{"-t", "ecdsa", "-b", "521"}, File: "id_ecdsa521",
			Why: "the largest NIST curve; fine where accepted, but some services refuse it."},
	}
}

// assessed is a keyChoice with what we learned about it.
type assessed struct {
	keyChoice
	Local     bool
	LocalWhy  string   // why not, when !Local
	Accepting []string // checked hosts that accept it
	Rejecting []string // checked hosts that don't
}

// recommend returns the index of the best choice: the first one this PC supports that every
// checked host accepts, else the first one this PC supports, else -1.
func recommend(list []assessed) int {
	for i, a := range list {
		if a.Local && len(a.Rejecting) == 0 {
			return i
		}
	}
	for i, a := range list {
		if a.Local {
			return i
		}
	}
	return -1
}

var opensshVerRe = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)(p\d+)?`)

// parseOpenSSHVersion pulls "10.2p1" and (10, 2) out of "ssh -V" output.
func parseOpenSSHVersion(s string) (text string, major, minor int, ok bool) {
	m := opensshVerRe.FindStringSubmatch(s)
	if m == nil {
		return "", 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	return strings.TrimPrefix(m[0], "OpenSSH_"), major, minor, true
}

func toSet(items []string) map[string]bool {
	s := map[string]bool{}
	for _, i := range items {
		if i = strings.TrimSpace(i); i != "" {
			s[i] = true
		}
	}
	return s
}

// acceptedFromSSHG reads the client's PubkeyAcceptedAlgorithms out of "ssh -G" output.
func acceptedFromSSHG(out string) map[string]bool {
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, "pubkeyacceptedalgorithms "); ok {
			return toSet(strings.Split(v, ","))
		}
	}
	return map[string]bool{}
}

func anyIn(algs []string, set map[string]bool) bool {
	for _, a := range algs {
		if set[a] {
			return true
		}
	}
	return false
}

// keygenTypeArg finds the ssh-keygen -t value for keyType by generating a throwaway key in a
// temporary directory. ML-DSA keys are quick to make.
func keygenTypeArg(keyType string) (string, error) {
	dir, err := os.MkdirTemp("", "ssh-key-rotator-probe-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	for _, cand := range []string{strings.TrimPrefix(keyType, "ssh-"), keyType} {
		f := filepath.Join(dir, "k")
		os.Remove(f)
		os.Remove(f + ".pub")
		if exec.Command("ssh-keygen", "-q", "-t", cand, "-N", "", "-C", "", "-f", f).Run() == nil {
			if b, err := os.ReadFile(f + ".pub"); err == nil && strings.HasPrefix(string(b), keyType+" ") {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("ssh-keygen can't create %s keys", keyType)
}

// assessLocal fills in what this PC's OpenSSH can make and will use.
func assessLocal(sshVersion string, keyTypes, accepted map[string]bool) []assessed {
	var out []assessed
	for _, c := range candidateChoices() {
		a := assessed{keyChoice: c}
		switch {
		case !keyTypes[c.KeyType] && c.PQ:
			a.LocalWhy = fmt.Sprintf("needs OpenSSH 10.6+ (this PC has %s)", sshVersion)
		case !keyTypes[c.KeyType]:
			a.LocalWhy = "this OpenSSH doesn't know the key type"
		case !anyIn(c.SigAlgs, accepted):
			a.LocalWhy = "your SSH config or system crypto policy doesn't allow it (PubkeyAcceptedAlgorithms)"
		default:
			a.Local = true
		}
		out = append(out, a)
	}
	return out
}

var serverSigAlgsRe = regexp.MustCompile(`server-sig-algs=<([^>]*)>`)

// parseServerSigAlgs reads the server-sig-algs list out of "ssh -v" output, or nil if absent.
func parseServerSigAlgs(debug string) []string {
	m := serverSigAlgsRe.FindStringSubmatch(debug)
	if m == nil {
		return nil
	}
	return strings.Split(m[1], ",")
}

// probeArgs are the ssh arguments for a handshake that learns which key types the server
// accepts: no keys, no agent, no passwords, no login, and nothing written to known_hosts.
func probeArgs(r sshResolved) []string {
	return []string{"-v", "-F", "/dev/null",
		"-o", "BatchMode=yes", "-o", "IdentityAgent=none",
		"-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no", "-o", "GSSAPIAuthentication=no",
		"-o", "HostbasedAuthentication=no",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=10", "-o", "ControlPath=none",
		"-p", r.Port, "-l", r.User, "--", r.HostName, "true"}
}

func probeHost(u *UI, target string) ([]string, error) {
	if err := checkDest(target); err != nil {
		return nil, err
	}
	g, err := output("ssh", "-G", "--", target)
	if err != nil {
		return nil, err
	}
	r := parseSSHG(g)
	if r.ProxyJump != "" && r.ProxyJump != "none" {
		return nil, errors.New("reached through ProxyJump; not checked")
	}
	if err := checkDest(r.HostName); err != nil {
		return nil, fmt.Errorf("its HostName: %w", err)
	}
	args := probeArgs(r)
	if u.dryRun {
		u.ShowCmd("ssh", args...)
		return nil, errors.New("dry run: not contacted")
	}
	// ConnectTimeout covers connecting, not a server that stalls mid-handshake.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Stderr = &stderr
	_ = cmd.Run() // fails at authentication, by design
	if algs := parseServerSigAlgs(stderr.String()); algs != nil {
		return algs, nil
	}
	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	last := lines[len(lines)-1]
	if ctx.Err() != nil {
		return nil, errors.New("timed out")
	}
	return nil, fmt.Errorf("no server-sig-algs announced (%s)", cleanLine(strings.TrimPrefix(last, "debug1: ")))
}

func runKeygen(u *UI) {
	if u.dryRun {
		u.Warn("Dry run: nothing is generated, written or contacted; commands are shown instead.")
	}
	riskNotice(u)
	home := homeDir(u)
	for _, c := range []string{"ssh", "ssh-keygen"} {
		if _, err := exec.LookPath(c); err != nil {
			u.Die("Missing %q.", c)
		}
	}

	u.Step("1/7  What this PC supports")
	verOut, _ := exec.Command("ssh", "-V").CombinedOutput()
	ver, major, minor, ok := parseOpenSSHVersion(string(verOut))
	if !ok {
		u.Die("Couldn't read the OpenSSH version from %q.", strings.TrimSpace(string(verOut)))
	}
	typesOut, err := output("ssh", "-Q", "key")
	if err != nil {
		u.Die("ssh -Q key failed: %v", err)
	}
	gOut, _ := output("ssh", "-G", "localhost") // reads your config; doesn't connect
	list := assessLocal(ver, toSet(strings.Fields(typesOut)), acceptedFromSSHG(gOut))
	for i := range list {
		if list[i].Local && list[i].Keygen == nil {
			t, err := keygenTypeArg(list[i].KeyType)
			if err != nil {
				list[i].Local, list[i].LocalWhy = false, err.Error()
				continue
			}
			list[i].Keygen = []string{"-t", t}
		}
	}
	u.OK("OpenSSH %s", ver)
	if major < 10 || (major == 10 && minor < 6) {
		u.Info("Post-quantum ML-DSA hybrid keys arrive with OpenSSH 10.6 (Fedora 45 has it; Fedora 44 doesn't).")
	}

	u.Step("2/7  Hosts you log in to (optional)")
	u.Info("This tool can check which key types your servers and code hosts accept. For each host it would")
	u.Info("open an SSH connection, read the 'server-sig-algs' list the server announces, and disconnect")
	u.Info("without logging in: no keys, no agent, no passwords, nothing written to known_hosts.")
	u.Info("It contacts only the hosts you name here, and only if you say yes. Empty = skip.")
	targets := strings.Fields(u.Ask("Hosts to check (e.g. myserver git@github.com git@gitlab.com)", ""))
	if len(targets) > 0 && u.Confirm(fmt.Sprintf("Contact these %d host(s) now: %s?", len(targets), strings.Join(targets, ", ")), false) {
		for _, t := range targets {
			algs, err := probeHost(u, t)
			if err != nil {
				u.Warn("%s: %v", cleanLine(t), err)
				continue
			}
			set := toSet(algs)
			var pqOther []string
			for _, a := range algs {
				if strings.Contains(a, "mldsa") && !strings.Contains(a, "ed25519") {
					pqOther = append(pqOther, a)
				}
			}
			for i := range list {
				if anyIn(list[i].SigAlgs, set) {
					list[i].Accepting = append(list[i].Accepting, t)
				} else {
					list[i].Rejecting = append(list[i].Rejecting, t)
				}
			}
			u.OK("%s announces %d signature types", t, len(algs))
			if len(pqOther) > 0 {
				u.Info("  It also accepts post-quantum %s, which OpenSSH can't create.", cleanLine(strings.Join(pqOther, ", ")))
			}
		}
		u.Info("Note: a server's announced list is a strong hint, not a guarantee (code hosts may filter further).")
	} else if len(targets) > 0 {
		u.Info("Not contacted.")
	}

	u.Step("3/7  Choosing a key type")
	rec := recommend(list)
	if rec < 0 {
		u.Die("This PC can't create any of the candidate key types.")
	}
	for i, a := range list {
		mark := "  "
		if i == rec {
			mark = "→ "
		}
		status := "this PC: yes"
		if !a.Local {
			status = "this PC: no, " + a.LocalWhy
		}
		hosts := ""
		if n := len(a.Accepting) + len(a.Rejecting); n > 0 {
			hosts = fmt.Sprintf("; hosts: %d/%d accept", len(a.Accepting), n)
			if len(a.Rejecting) > 0 {
				hosts += " (not " + strings.Join(a.Rejecting, ", ") + ")"
			}
		}
		u.Info("%s%d) %-28s %s%s", mark, i+1, a.Name, status, hosts)
	}
	u.Info("\nRecommended: %s. %s", list[rec].Name, list[rec].Why)
	if list[rec].Name == "RSA 4096" {
		u.Info("ECDSA P-384 is a fine alternative if you prefer smaller keys; RSA is first because it avoids elliptic curves entirely.")
	}
	n, err := strconv.Atoi(u.Ask("Key type", strconv.Itoa(rec+1)))
	if err != nil || n < 1 || n > len(list) || !list[n-1].Local {
		u.Die("Pick one of the numbers this PC supports.")
	}
	choice := list[n-1]
	if len(choice.Rejecting) > 0 {
		u.Warn("%s won't work with: %s. Keep another key for those.", choice.Name, strings.Join(choice.Rejecting, ", "))
	}

	u.Step("4/7  Generating the key")
	path := u.Ask("Key file", filepath.Join(home, ".ssh", choice.File))
	if strings.HasPrefix(path, "~/") {
		path = filepath.Join(home, path[2:])
	}
	if _, err := os.Stat(path); err == nil {
		u.Warn("%s already exists; ssh-keygen will ask before overwriting it.", path)
	}
	userName := "user"
	if cu, err := user.Current(); err == nil {
		userName = cu.Username
	}
	hn, _ := os.Hostname()
	comment := u.Ask("Comment", fmt.Sprintf("%s@%s %s", userName, hn, time.Now().Format("2006-01-02")))
	u.Info("ssh-keygen will ask for a passphrase. Use one: it encrypts the key file at rest.")
	// -a 64: more bcrypt KDF rounds than the default 16, so a stolen key file resists passphrase
	// guessing longer (about half a second per unlock).
	if err := u.Run("ssh-keygen", append(append([]string{}, choice.Keygen...), "-a", "64", "-C", comment, "-f", path)...); err != nil {
		u.Die("ssh-keygen failed: %v", err)
	}
	pub := choice.KeyType + " AAAAdryRunPlaceholder " + comment
	if !u.dryRun {
		b, err := os.ReadFile(path + ".pub")
		if err != nil {
			u.Die("Reading %s.pub: %v", path, err)
		}
		if pub, err = parsePublicKey(string(b)); err != nil {
			u.Die("%s.pub: %v", path, err)
		}
		u.OK("Created %s and %s.pub", path, path)
	}

	id := Identity{
		Label:        choice.Name + " key " + tildePath(home, path),
		Pub:          pub,
		PubPath:      path + ".pub",
		IdentityFile: path,
	}
	hosts := configureSSH(u, home, id, "5/7  SSH config")
	setupServers(u, hosts, id, "6/7  Servers")
	uploadKeys(u, id, fmt.Sprintf("%s (%s, %s)", choice.Name, hn, time.Now().Format("2006-01-02")), "7/7  Code hosts")

	u.Step("Done")
	if u.dryRun {
		u.Info("Dry run: nothing was changed or contacted.")
	}
	u.Info("Private key: %s (keep it secret; it's passphrase-protected)", path)
	u.Info("Public key:  %s.pub", path)
	u.Info("\nKeep a second way in (another key or a YubiKey) on each server before removing old Ed25519 keys.")
}
