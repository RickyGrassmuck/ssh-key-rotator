// ssh-key-rotator replaces 256-bit elliptic-curve SSH keys (Ed25519, P-256). It puts an ECDSA
// P-384 key on a YubiKey (PIV), or makes a standard key file of the best type the system
// supports, then registers the key on servers and code hosts.
//
// Why PIV P-384 and not FIDO2 (ed25519-sk / ecdsa-sk): FIDO2 SSH keys only come on 256-bit
// curves, the ones implicated by the December 2026 NSA advisory. PIV can hold P-384, which
// CNSA 1.0 still accepts. The private key is generated on the YubiKey and never leaves it.
//
// It drives ykman, ssh-keygen and ssh, and talks to code-host APIs with Go's standard library.
// It never runs ssh-add or a password manager's CLI. Its own logins set IdentityAgent=none; the
// one step that may reach your usual agent is adding the key to a server's authorized_keys,
// which asks first.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
)

// version is set by release builds: go build -ldflags "-X main.version=v1.2.3".
var version = ""

// buildInfoVersion is the module version Go records for "go install ...@v1.2.3" builds.
func buildInfoVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		return bi.Main.Version
	}
	return ""
}

// versionString prefers the release-build version, then the module version, then "dev".
func versionString(ldflagsVersion, moduleVersion string) string {
	switch {
	case ldflagsVersion != "":
		return ldflagsVersion
	case moduleVersion != "" && moduleVersion != "(devel)":
		return moduleVersion
	}
	return "dev"
}

const usage = `ssh-key-rotator: replace Ed25519/P-256 SSH keys and register the new key where you log in.

Usage:
  ssh-key-rotator [setup] [-dry-run]          YubiKey walkthrough: generate an ECDSA P-384 key in a PIV
                                              slot (or reuse one), update ~/.ssh/config, add it to
                                              servers, upload it to code hosts.
  ssh-key-rotator keygen [-dry-run]           Make a standard SSH key file of the best type this PC (and,
                                              if you allow it, your hosts) support instead of Ed25519:
                                              ML-DSA hybrid > RSA 4096 > ECDSA P-384 > P-521.
  ssh-key-rotator upload [-dry-run] [-key F]  Only upload an existing public key to code hosts
                                              (GitHub, GitLab, Gitea/Forgejo/Codeberg, Bitbucket, SourceHut).
  ssh-key-rotator version                     Print the version.

Nothing contacts another machine without asking first: every such step names the host and
defaults to no.

Use at your own risk: provided as is, without warranty (see LICENSE). The author isn't
responsible for lost SSH access, locked or reset YubiKeys, or other problems from its use.

With a gh (GitHub), glab (GitLab) or tea (Gitea/Forgejo) login for the server, that tool makes
the API calls and the token never passes through this one. Otherwise tokens come from
environment variables (GH_TOKEN, GITHUB_TOKEN, GITLAB_TOKEN, GITEA_TOKEN, FORGEJO_TOKEN,
CODEBERG_TOKEN, BITBUCKET_API_TOKEN with BITBUCKET_USER, SRHT_TOKEN) or a hidden prompt.
They're never saved.

Flags:
`

func main() {
	args := os.Args[1:]
	cmd := "setup"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("ssh-key-rotator "+cmd, flag.ExitOnError)
	dry := fs.Bool("dry-run", false, "show what would change, without changing anything (reading the YubiKey's status still happens)")
	keyPath := fs.String("key", "", "upload: public key file (default: pick from ~/.ssh/yubikey/*.pub)")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, usage)
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		fs.Usage()
		os.Exit(2)
	}
	if *keyPath != "" && cmd != "upload" {
		fmt.Fprintln(os.Stderr, "-key only applies to the upload command.")
		os.Exit(2)
	}

	u := newUI(*dry)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		if isTerminal(os.Stdin) {
			_ = setEcho(true) // in case a token prompt was interrupted
		}
		fmt.Fprintln(os.Stderr, "\nInterrupted.")
		os.Exit(130)
	}()

	switch cmd {
	case "version":
		fmt.Println("ssh-key-rotator", versionString(version, buildInfoVersion()), runtime.Version())
	case "setup":
		runSetup(u)
	case "upload":
		runUpload(u, *keyPath)
	case "keygen":
		runKeygen(u)
	case "help":
		fs.Usage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command %q.\n\n", cmd)
		fs.Usage()
		os.Exit(2)
	}
}

func homeDir(u *UI) string {
	h, err := os.UserHomeDir()
	if err != nil {
		u.Die("Can't find your home directory: %v", err)
	}
	return h
}

// riskNotice reminds the user, before anything changes, that the tool is used at their own risk.
func riskNotice(u *UI) {
	if u.dryRun {
		return
	}
	u.Warn("Use at your own risk: this changes your SSH setup (and, with a YubiKey, the key). It comes without warranty (see LICENSE).")
	u.Warn("Keep a working way into every server and know your PIV PIN and PUK. Try -dry-run first if you haven't.")
}

func runSetup(u *UI) {
	if u.dryRun {
		u.Warn("Dry run: commands that change things are shown, not run.")
	}
	riskNotice(u)
	home := homeDir(u)
	lib := checkTools(u)
	yk := selectYubiKey(u)
	piv := pivStatus(u, yk)
	slot, reuse := chooseSlot(u, piv)
	k := keyFilesFor(home, yk.Serial, slot)
	var pub string
	if reuse {
		pub = useExistingKey(u, yk, slot, k, lib)
	} else {
		touch, pin := choosePolicies(u)
		pub = generateKey(u, yk, slot, touch, pin, k, lib)
	}
	id := Identity{
		Label:        fmt.Sprintf("YubiKey %s PIV slot %s", yk.Serial, strings.ToUpper(slot)),
		Pub:          pub,
		PubPath:      k.Pub,
		IdentityFile: k.Pub,
		PKCS11:       lib,
	}
	hosts := configureSSH(u, home, id, "7/9  SSH config")
	setupServers(u, hosts, id, "8/9  Servers")
	hn, _ := os.Hostname()
	title := fmt.Sprintf("YubiKey %s slot %s, P-384 (%s)", yk.Serial, strings.ToUpper(slot), hn)
	uploadKeys(u, id, title, "9/9  Code hosts")

	u.Step("Done")
	if u.dryRun {
		u.Info("Dry run: nothing was changed.")
	}
	u.Info("Files:   %s (public key; the private key never leaves the YubiKey)", k.PEM)
	u.Info("         %s (OpenSSH public key)", k.Pub)
	u.Info("Ad hoc:  ssh -o PKCS11Provider=%s -o IdentitiesOnly=yes -i %s <host>", lib, tildePath(home, k.Pub))
	u.Info("\nBefore you remove your old keys from servers and code hosts:")
	u.Info("  * A YubiKey can't be backed up. Keep one other authorized key (a second YubiKey or an RSA key)")
	u.Info("    everywhere, or losing this YubiKey locks you out.")
	u.Info("  * If your SSH config has 'ForwardAgent yes' under 'Host *', every server gets your agent.")
	u.Info("    Consider turning it on only for hosts that need it.")
}

func runUpload(u *UI, keyPath string) {
	home := homeDir(u)
	if keyPath == "" {
		matches, _ := filepath.Glob(filepath.Join(home, ".ssh", "yubikey", "*.pub"))
		switch len(matches) {
		case 0:
			keyPath = u.Ask("Public key file to upload", "")
		case 1:
			keyPath = matches[0]
		default:
			for i, m := range matches {
				u.Info("  %d) %s", i+1, m)
			}
			n, err := strconv.Atoi(u.Ask("Which key", "1"))
			if err != nil || n < 1 || n > len(matches) {
				u.Die("Pick a number from 1 to %d.", len(matches))
			}
			keyPath = matches[n-1]
		}
	}
	if strings.HasPrefix(keyPath, "~/") {
		keyPath = filepath.Join(home, keyPath[2:])
	}
	data, err := os.ReadFile(keyPath)
	if err != nil {
		u.Die("Reading %s: %v", keyPath, err)
	}
	pub, err := parsePublicKey(string(data))
	if err != nil {
		u.Die("%s: %v", keyPath, err)
	}
	f := strings.Fields(pub)
	u.Info("Key: %s ...%s %s", cleanLine(f[0]), f[1][max(0, len(f[1])-12):], cleanLine(strings.Join(f[2:], " ")))
	if weakCurveTypes[f[0]] {
		u.Warn("%s is on a 256-bit curve, the kind the NSA advisory implicates. Consider a P-384 or RSA key instead.", cleanLine(f[0]))
		if !u.Confirm("Upload it anyway?", false) {
			return
		}
	}
	// How ssh can use this key for the optional git test: from a token, or from the private key
	// file next to the .pub.
	id := Identity{Pub: pub, PubPath: keyPath}
	if lib := findPKCS11(); lib != "" {
		if listed, _ := output("ssh-keygen", "-D", lib); strings.Contains(listed, f[1]) {
			id.PKCS11, id.IdentityFile = lib, keyPath
		}
	}
	if priv := strings.TrimSuffix(keyPath, ".pub"); id.IdentityFile == "" && priv != keyPath {
		if _, err := os.Stat(priv); err == nil {
			id.IdentityFile = priv
		}
	}
	hn, _ := os.Hostname()
	title := strings.TrimSuffix(filepath.Base(keyPath), ".pub")
	if len(f) > 2 {
		title = strings.Join(f[2:], " ")
	}
	uploadKeys(u, id, fmt.Sprintf("%s (%s)", title, hn), "Upload to code hosts")
}
