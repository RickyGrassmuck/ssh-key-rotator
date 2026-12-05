package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

// Identity says how ssh uses a key: from a YubiKey through PKCS#11, or from a private-key file.
type Identity struct {
	Label        string // for config comments, e.g. "YubiKey 12345678 PIV slot 82"
	Pub          string // OpenSSH public key line
	PubPath      string
	IdentityFile string // the .pub for a PKCS#11 key, the private key file otherwise; "" = can't log in with it
	PKCS11       string // PKCS#11 module, or "" for a file key
}

// onlyArgs are ssh options that use this key and nothing else: no config file, no agent, no
// passwords.
func (id Identity) onlyArgs() []string {
	a := []string{"-F", "/dev/null", "-o", "IdentityAgent=none"}
	if id.PKCS11 != "" {
		a = append(a, "-o", "PKCS11Provider="+id.PKCS11)
	}
	return append(a,
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityFile="+id.IdentityFile,
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "ControlPath=none",
	)
}

// remoteAdd appends the key read from stdin to ~/.ssh/authorized_keys unless it's already there.
const remoteAdd = `umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && k=$(cat) && { grep -qxF "$k" ~/.ssh/authorized_keys || printf "%s\n" "$k" >> ~/.ssh/authorized_keys; }`

// sshResolved holds what "ssh -G" says about a host.
type sshResolved struct{ HostName, User, Port, ProxyJump string }

func parseSSHG(out string) sshResolved {
	var r sshResolved
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.SplitN(sc.Text(), " ", 2)
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "hostname":
			r.HostName = f[1]
		case "user":
			r.User = f[1]
		case "port":
			r.Port = f[1]
		case "proxyjump":
			r.ProxyJump = f[1]
		}
	}
	return r
}

func setupServers(u *UI, hosts []string, id Identity, step string) {
	u.Step("%s", step)
	u.Info("Your public key:\n\n%s\n", id.Pub)
	if len(hosts) == 0 {
		u.Info("No hosts were named for the SSH config. To use the key on a server, append that line to its ~/.ssh/authorized_keys.")
		return
	}
	for _, h := range hosts {
		if strings.ContainsAny(h, "*?!") {
			u.Info("Skipping pattern %q (not a single host).", h)
			continue
		}
		if u.Confirm("Connect to "+h+" now and add the key to its ~/.ssh/authorized_keys? (logs in with your NORMAL SSH setup, i.e. your current agent)", false) {
			u.ShowCmd("ssh", h, remoteAdd)
			if !u.dryRun {
				cmd := exec.Command("ssh", h, remoteAdd)
				cmd.Stdin = strings.NewReader(id.Pub + "\n")
				cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
				if err := cmd.Run(); err != nil {
					u.Warn("Couldn't add the key on %s: %v", h, err)
				} else {
					u.OK("Key added on %s", h)
				}
			}
		} else {
			u.Info("To do it yourself, append the public-key line to ~/.ssh/authorized_keys on %s.", h)
		}
		if u.Confirm("Connect to "+h+" now to test logging in with ONLY this key (no agent, no passwords)?", false) {
			g, err := output("ssh", "-G", h)
			if err != nil {
				u.Warn("ssh -G %s failed: %v", h, err)
				continue
			}
			r := parseSSHG(g)
			args := append([]string{"-n"}, id.onlyArgs()...)
			args = append(args, "-p", r.Port, "-l", r.User)
			if r.ProxyJump != "" && r.ProxyJump != "none" {
				args = append(args, "-J", r.ProxyJump)
			}
			args = append(args, r.HostName, `echo "Logged in to $(hostname) as $(whoami) with the new key."`)
			if err := u.Run("ssh", args...); err != nil {
				u.Warn("Login to %s with the new key failed. Is the key in its authorized_keys?", h)
			} else if !u.dryRun {
				u.OK("Login to %s with the new key works.", h)
			}
		}
	}
}

// gitSSHSuccess matches the greetings code hosts print after a successful key login. They exit
// non-zero because they don't give shells.
var gitSSHSuccess = regexp.MustCompile(`(?i)successfully authenticated|welcome to gitlab|authenticated via ssh key|logged in as`)

// splitTarget turns "user@host:port" into its parts; port is "" when absent.
func splitTarget(t string) (userHost, port string) {
	at := strings.LastIndex(t, "@")
	if i := strings.LastIndex(t, ":"); i > at && i < len(t)-1 && !strings.Contains(t[at+1:i], ":") {
		return t[:i], t[i+1:]
	}
	return t, ""
}

// testGitSSH logs in to a code host's git SSH service with only this key.
func testGitSSH(u *UI, id Identity, target string) {
	userHost, port := splitTarget(target)
	args := append([]string{"-T", "-n"}, id.onlyArgs()...)
	if port != "" {
		args = append(args, "-p", port)
	}
	args = append(args, userHost)
	u.ShowCmd("ssh", args...)
	if u.dryRun {
		return
	}
	var buf bytes.Buffer
	cmd := exec.Command("ssh", args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = io.MultiWriter(os.Stdout, &buf)
	cmd.Stderr = io.MultiWriter(os.Stderr, &buf)
	_ = cmd.Run()
	if gitSSHSuccess.Match(buf.Bytes()) {
		u.OK("%s accepted the key.", userHost)
	} else {
		u.Warn("%s didn't confirm a login. Check the output above.", userHost)
	}
}
