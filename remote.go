package main

import (
	"bufio"
	"bytes"
	"io"
	"os/exec"
	"regexp"
	"strconv"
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

// authorizeScript builds the POSIX sh script that adds pub to ~/.ssh/authorized_keys. It runs as
// "sh -s" so it works whatever the remote login shell is. The key goes in a quoted heredoc, so
// the shell never interprets it, and the script:
//   - skips a key that's already there, matching the base64 blob, whatever the comment or options
//   - adds a newline first if the file doesn't end with one, so the last key isn't corrupted
//   - restores SELinux labels, as ssh-copy-id does
func authorizeScript(pub string) (string, error) {
	line, blob, err := keyLineForShell(pub)
	if err != nil {
		return "", err
	}
	return `set -e
umask 077
mkdir -p "$HOME/.ssh"
f="$HOME/.ssh/authorized_keys"
touch "$f"
if grep -qF '` + blob + `' "$f"; then
  echo "The key is already in $f."
  exit 0
fi
if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then printf '\n' >> "$f"; fi
cat >> "$f" <<'SSH_KEY_ROTATOR_EOF'
` + line + `
SSH_KEY_ROTATOR_EOF
if command -v restorecon >/dev/null 2>&1; then restorecon -F "$HOME/.ssh" "$f" 2>/dev/null || true; fi
echo "Added the key to $f."
`, nil
}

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
	u.Info("Your public key:\n\n%s\n", cleanLine(id.Pub))
	if len(hosts) == 0 {
		u.Info("Servers to add the key to, as you'd type them after 'ssh' (e.g. myserver admin@192.0.2.10).")
		hosts = strings.Fields(u.Ask("Servers (empty to skip)", ""))
	}
	script, err := authorizeScript(id.Pub)
	if err != nil {
		u.Warn("Can't install this key automatically: %v", err)
		return
	}
	for _, h := range hosts {
		if strings.ContainsAny(h, "*?!") {
			u.Info("Skipping pattern %q (not a single host).", h)
			continue
		}
		if err := checkDest(h); err != nil {
			u.Warn("Skipping %v.", err)
			continue
		}
		if u.Confirm("Connect to "+h+" now and add the key to its ~/.ssh/authorized_keys? (logs in with your NORMAL SSH setup, i.e. your current agent)", false) {
			u.ShowCmd("ssh", "--", h, "sh", "-s")
			u.Info("  (with a script on stdin that appends the key unless it's already there)")
			if !u.dryRun {
				if _, err := remoteRun(u, strings.NewReader(script), "--", h, "sh", "-s"); err != nil {
					u.Warn("Couldn't add the key on %s: %v", h, err)
				}
			}
		} else {
			u.Info("To do it yourself, append the public-key line to ~/.ssh/authorized_keys on %s.", h)
		}
		if u.Confirm("Connect to "+h+" now to test logging in with ONLY this key (no agent, no passwords)?", false) {
			testLogin(u, id, h)
		}
	}
}

// testLogin logs in to host with only this key. It resolves the host through your config, then
// connects without it, so nothing else (agent, other keys, ProxyCommand) is used.
func testLogin(u *UI, id Identity, host string) {
	g, err := output("ssh", "-G", "--", host)
	if err != nil {
		u.Warn("ssh -G %s failed: %v", host, err)
		return
	}
	r := parseSSHG(g)
	if err := checkDest(r.HostName); err != nil {
		u.Warn("Not testing: the config's HostName %v.", err)
		return
	}
	args := append([]string{"-n"}, id.onlyArgs()...)
	args = append(args, "-p", r.Port, "-l", r.User)
	if r.ProxyJump != "" && r.ProxyJump != "none" {
		args = append(args, "-J", r.ProxyJump)
	}
	args = append(args, "--", r.HostName, `echo "Logged in to $(hostname) as $(whoami) with the new key."`)
	u.ShowCmd("ssh", args...)
	if u.dryRun {
		return
	}
	if _, err := keyTestRun(u, id, args); err != nil {
		u.Warn("Login to %s with the new key failed.", host)
	} else {
		u.OK("Login to %s with the new key works.", host)
	}
}

// remoteRun runs ssh and prints its output after cleaning, since it comes from the remote end.
// ssh's own prompts (PIN, host key) go to /dev/tty and are unaffected.
func remoteRun(u *UI, stdin io.Reader, args ...string) (string, error) {
	var buf bytes.Buffer
	cmd := exec.Command("ssh", args...)
	cmd.Stdin = stdin
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	out := strings.ReplaceAll(buf.String(), "\r\n", "\n") // ssh ends its messages with CRLF
	if trimmed := strings.TrimSpace(out); trimmed != "" {
		u.Info("%s", clean(trimmed))
	}
	return out, err
}

// keyTestRun runs a login test with only this key: it says what the YubiKey will need before
// connecting, and explains a failure ssh reports cryptically.
func keyTestRun(u *UI, id Identity, args []string) (string, error) {
	if id.PKCS11 != "" {
		u.Info("ssh will ask for your PIV PIN. Then the YubiKey blinks: touch it within about 15 seconds.")
	}
	out, err := remoteRun(u, nil, args...)
	if hint := failureHint(out); hint != "" {
		u.Warn("%s", hint)
	}
	return out, err
}

// failureHint explains the ssh errors a key test commonly hits, or returns "".
func failureHint(out string) string {
	switch {
	case strings.Contains(out, "C_Login failed"):
		return "The YubiKey rejected the PIN. Check the tries left with 'ykman piv info'; after 3 wrong PINs, only the PUK unblocks it."
	case strings.Contains(out, "C_Sign failed"):
		return "The YubiKey didn't sign: it wasn't touched within about 15 seconds of blinking (or the PIN wasn't entered). " +
			"ssh then tried the .pub file as a private key, which is why it warned about an \"unprotected private key file\"; that warning is harmless. Run the test again and touch the key when it blinks."
	case strings.Contains(out, "Permission denied (publickey"):
		return "The server didn't accept this key. Make sure it's in the account's authorized keys (or uploaded to the code host)."
	}
	return ""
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
	if err := checkDest(userHost); err != nil {
		u.Warn("Not testing: %v.", err)
		return
	}
	args := append([]string{"-T", "-n"}, id.onlyArgs()...)
	if port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			u.Warn("Not testing: %q isn't a port.", port)
			return
		}
		args = append(args, "-p", port)
	}
	args = append(args, "--", userHost)
	u.ShowCmd("ssh", args...)
	if u.dryRun {
		return
	}
	out, _ := keyTestRun(u, id, args) // code hosts exit non-zero even on success
	if gitSSHSuccess.MatchString(out) {
		u.OK("%s accepted the key.", userHost)
	} else {
		u.Warn("%s didn't confirm a login.", userHost)
	}
}
