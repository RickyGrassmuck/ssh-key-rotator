package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var pkcs11Candidates = []string{
	"/usr/lib64/libykcs11.so.2", "/usr/lib64/libykcs11.so",
	"/usr/lib/x86_64-linux-gnu/libykcs11.so.2", "/usr/lib/aarch64-linux-gnu/libykcs11.so.2",
	"/usr/lib/libykcs11.so.2", "/usr/local/lib/libykcs11.dylib", "/opt/homebrew/lib/libykcs11.dylib",
}

// findPKCS11 returns the path of Yubico's PKCS#11 module, or "" if none is installed.
func findPKCS11() string {
	for _, p := range pkcs11Candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// YubiKey selects one device for ykman.
type YubiKey struct {
	Serial string
	global []string // e.g. --device 12345
}

func (y YubiKey) args(a ...string) []string {
	return append(append([]string{}, y.global...), a...)
}

var slotRe = regexp.MustCompile(`^(9a|9c|9d|9e|8[2-9a-f]|9[0-5])$`)

// validSlot reports whether s (lower case) names a PIV key slot.
func validSlot(s string) bool { return slotRe.MatchString(s) }

// slotDetails returns the "ykman piv info" lines describing slot, or nil if the slot is empty.
func slotDetails(pivInfo, slot string) []string {
	header := regexp.MustCompile(`(?i)^Slot ` + regexp.QuoteMeta(slot) + `\b`)
	var out []string
	in := false
	for _, line := range strings.Split(pivInfo, "\n") {
		switch {
		case header.MatchString(line):
			in = true
			out = append(out, line)
		case strings.HasPrefix(line, "Slot "):
			in = false
		case in && strings.HasPrefix(line, "  "):
			out = append(out, line)
		}
	}
	return out
}

// filterLines keeps the lines that start with one of the prefixes.
func filterLines(text string, prefixes ...string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		for _, p := range prefixes {
			if strings.HasPrefix(line, p) {
				out = append(out, line)
				break
			}
		}
	}
	return out
}

func checkTools(u *UI) string {
	u.Step("1/9  Checking tools")
	for _, c := range []string{"ykman", "ssh", "ssh-keygen"} {
		if _, err := exec.LookPath(c); err != nil {
			u.Die("Missing %q. On Fedora: sudo dnf install yubikey-manager openssh-clients", c)
		}
	}
	lib := findPKCS11()
	if lib == "" {
		u.Die("Yubico's PKCS#11 module (libykcs11) isn't installed. On Fedora: sudo dnf install yubico-piv-tool")
	}
	ver, _ := output("ykman", "--version")
	sshVer, _ := exec.Command("ssh", "-V").CombinedOutput()
	u.OK("%s, %s", strings.TrimSpace(ver), strings.SplitN(strings.TrimSpace(string(sshVer)), ",", 2)[0])
	u.OK("PKCS#11 module: %s", lib)
	if _, err := exec.LookPath("systemctl"); err == nil {
		sock := exec.Command("systemctl", "is-active", "--quiet", "pcscd.socket").Run()
		svc := exec.Command("systemctl", "is-active", "--quiet", "pcscd").Run()
		if sock != nil && svc != nil {
			u.Warn("pcscd isn't running, and PIV needs it. Start it with: sudo systemctl enable --now pcscd.socket")
			if !u.Confirm("Continue anyway?", false) {
				os.Exit(1)
			}
		}
	}
	return lib
}

func selectYubiKey(u *UI) YubiKey {
	u.Step("2/9  Finding your YubiKey")
	out, _ := output("ykman", "list", "--serials")
	var serials []string
	for _, f := range strings.Fields(out) {
		if serialRe.MatchString(f) { // serials end up in file names and ykman arguments
			serials = append(serials, f)
		}
	}
	var yk YubiKey
	switch len(serials) {
	case 0:
		all, _ := output("ykman", "list")
		if strings.TrimSpace(all) == "" {
			u.Die("No YubiKey found. Plug it in and run this again.")
		}
		u.Warn("Couldn't read the serial number; using the only connected YubiKey.")
		yk = YubiKey{Serial: "unknown"}
	case 1:
		yk = YubiKey{Serial: serials[0], global: []string{"--device", serials[0]}}
	default:
		u.Info("Several YubiKeys are connected: %s", strings.Join(serials, " "))
		s := u.Ask("Serial number of the one to use", serials[0])
		found := false
		for _, x := range serials {
			found = found || x == s
		}
		if !found {
			u.Die("No connected YubiKey has serial %s.", s)
		}
		yk = YubiKey{Serial: s, global: []string{"--device", s}}
	}
	info, err := output("ykman", yk.args("info")...)
	if err != nil {
		u.Die("ykman info failed: %v", err)
	}
	for _, l := range filterLines(info, "Device type:", "Serial number:", "Firmware version:") {
		u.Info("%s", cleanLine(l))
	}
	if !regexp.MustCompile(`(?m)^PIV\s+Enabled`).MatchString(info) {
		u.Warn("PIV doesn't show as enabled over USB on this key (ykman config usb --enable PIV).")
	}
	u.Info("P-384 works on any YubiKey 4/5. The firmware can't be upgraded, and PIV before firmware 5.7 tops out at P-384 and RSA-2048.")
	return yk
}

func pivStatus(u *UI, yk YubiKey) string {
	u.Step("3/9  PIV status")
	info, err := output("ykman", yk.args("piv", "info")...)
	if err != nil {
		u.Die("ykman piv info failed: %v", err)
	}
	for _, l := range filterLines(info, "PIN tries", "PUK tries", "Management key", "WARNING", "Slot ",
		"  Private key type:", "  Subject DN:") {
		u.Info("%s", cleanLine(l)) // certificate subjects are attacker-writable with the management key
	}
	defPIN := strings.Contains(strings.ToLower(info), "default pin")
	if defPIN {
		u.Warn("This YubiKey still uses the default PIV PIN (123456). Change it before storing an SSH key.")
	} else {
		u.Info("If you never changed the PIV PIN from 123456 (or the PUK from 12345678), change them now.")
	}
	if u.Confirm("Change the PIV PIN now?", defPIN) {
		if err := u.Run("ykman", yk.args("piv", "access", "change-pin")...); err != nil {
			u.Die("Changing the PIN failed: %v", err)
		}
	}
	if u.Confirm("Change the PIV PUK (PIN unblock code) now?", false) {
		if err := u.Run("ykman", yk.args("piv", "access", "change-puk")...); err != nil {
			u.Die("Changing the PUK failed: %v", err)
		}
	}
	return info
}

// chooseSlot picks the slot. reuse is true when the user wants the key already in it.
func chooseSlot(u *UI, pivInfo string) (slot string, reuse bool) {
	u.Step("4/9  Choosing a slot")
	u.Info("9A/9C/9D/9E are the standard PIV slots; 82-95 are 'retired' slots, free for extra keys.")
	u.Info("A retired slot avoids clobbering anything that uses 9A (smart-card login, VPN and so on).")
	slot = strings.ToLower(u.Ask("Slot for the SSH key", "82"))
	if !validSlot(slot) {
		u.Die("%q isn't a PIV key slot (use 9a, 9c, 9d, 9e or 82-95).", slot)
	}
	d := slotDetails(pivInfo, slot)
	if d == nil {
		u.OK("Slot %s is empty.", strings.ToUpper(slot))
		return slot, false
	}
	u.Warn("Slot %s already holds a key or certificate:", strings.ToUpper(slot))
	for _, l := range d {
		u.Warn("%s", cleanLine(l))
	}
	u.Info("You can use that key as it is (skip to the SSH config, servers and code hosts), or replace it.")
	u.Info("Replacing destroys it for good, along with anything that relies on it.")
	switch u.Ask("Type 'use' to keep it, 'overwrite "+slot+"' to replace it, or press Enter to stop", "") {
	case "use":
		if weakSlotKey(d) {
			u.Warn("That key is a 256-bit curve or a small RSA key (P-256, Ed25519 or RSA-1024), the kind this tool replaces.")
			if !u.Confirm("Use it anyway?", false) {
				os.Exit(0)
			}
		}
		return slot, true
	case "overwrite " + slot:
		return slot, false
	}
	u.Die("Left slot %s alone. Run again and pick a free slot, or type 'use'.", strings.ToUpper(slot))
	return "", false
}

// weakSlotKey reports whether "ykman piv info" lines describe a key this tool means to replace.
func weakSlotKey(details []string) bool {
	j := strings.Join(details, "\n")
	for _, t := range []string{"ECCP256", "ED25519", "X25519", "RSA1024"} {
		if strings.Contains(j, t) {
			return true
		}
	}
	return false
}

var pemPublicKeyRe = regexp.MustCompile(`(?s)-----BEGIN PUBLIC KEY-----\n.*?\n-----END PUBLIC KEY-----`)

// pemToSSH converts the first PEM public key in text to an OpenSSH public key line (no comment).
func pemToSSH(text string) (pem, line string, err error) {
	pem = pemPublicKeyRe.FindString(text)
	if pem == "" {
		return "", "", errors.New("no PEM public key in ykman's output")
	}
	cmd := exec.Command("ssh-keygen", "-i", "-m", "PKCS8", "-f", "/dev/stdin")
	cmd.Stdin = strings.NewReader(pem + "\n")
	out, err := cmd.Output()
	if err != nil {
		return "", "", fmt.Errorf("ssh-keygen couldn't convert it: %w", err)
	}
	return pem + "\n", strings.TrimSpace(string(out)), nil
}

// savePub writes the PEM and OpenSSH public keys and checks that OpenSSH sees the key through
// PKCS#11.
func savePub(u *UI, k KeyFiles, pem, pub, lib string) {
	if err := os.MkdirAll(k.Dir, 0o700); err != nil {
		u.Die("Creating %s: %v", k.Dir, err)
	}
	if err := os.WriteFile(k.PEM, []byte(pem), 0o644); err != nil {
		u.Die("Writing %s: %v", k.PEM, err)
	}
	if err := os.WriteFile(k.Pub, []byte(pub+"\n"), 0o644); err != nil {
		u.Die("Writing %s: %v", k.Pub, err)
	}
	u.OK("Public key saved to %s", k.Pub)
	if listed, _ := output("ssh-keygen", "-D", lib); strings.Contains(listed, strings.Fields(pub)[1]) {
		u.OK("OpenSSH sees the key through %s", lib)
	} else {
		u.Warn("OpenSSH can't see the key through %s yet. Unplug and replug the YubiKey, then check with: ssh-keygen -D %s", lib, lib)
	}
}

// useExistingKey reads the public key of the key already in slot and makes sure k.Pub holds it.
//
// ykman takes a slot's public key from its certificate when there is one, and anyone holding the
// management key can write a certificate carrying a different public key. --verify makes the
// slot sign a challenge, proving the exported key matches the private key on the device, so a
// planted certificate can't get someone else's key authorized on your servers.
func useExistingKey(u *UI, yk YubiKey, slot string, k KeyFiles, lib string) string {
	u.Step("5-6/9  Using the key already in slot %s", strings.ToUpper(slot))
	var text string
	var err error
	if u.dryRun {
		u.Info("(dry run) A real run proves the key matches the slot's private key (ykman --verify asks for the PIN, maybe a touch).")
		text, err = output("ykman", yk.args("piv", "keys", "export", slot, "-")...)
	} else {
		u.Info("Checking that slot %s's public key matches its private key: ykman asks for your PIN, and the YubiKey may blink for a touch.", strings.ToUpper(slot))
		text, err = interactiveStdout("ykman", yk.args("piv", "keys", "export", "--verify", slot, "-")...)
	}
	if err != nil {
		u.Die("Reading and verifying the public key in slot %s failed: %v. If ykman reported a mismatch, don't use this slot.", strings.ToUpper(slot), err)
	}
	pem, conv, err := pemToSSH(text)
	if err != nil {
		u.Die("Reading the public key from slot %s: %v", strings.ToUpper(slot), err)
	}
	pub := conv + " " + k.Comment
	if existing, err := os.ReadFile(k.Pub); err == nil {
		if p, perr := parsePublicKey(string(existing)); perr == nil && keyID(p) == keyID(pub) {
			u.OK("%s already holds this key.", k.Pub)
			return p
		}
		u.Warn("%s holds a different key; it will be replaced with the one in slot %s.", k.Pub, strings.ToUpper(slot))
	}
	if u.dryRun {
		u.Info("(dry run) Would write %s and %s", k.PEM, k.Pub)
		return pub
	}
	savePub(u, k, pem, pub, lib)
	return pub
}

func choosePolicies(u *UI) (touch, pin string) {
	u.Step("5/9  PIN and touch policy")
	u.Info("Touch: CACHED = touch once, then free for 15 s.  ALWAYS = touch for every login.  NEVER = no touch.")
	touch = strings.ToUpper(u.Ask("Touch policy", "CACHED"))
	if touch != "CACHED" && touch != "ALWAYS" && touch != "NEVER" {
		u.Die("Touch policy must be CACHED, ALWAYS or NEVER.")
	}
	if touch == "NEVER" {
		u.Warn("With NEVER, malware on this PC can use the key without you noticing whenever the PIN is cached.")
		if !u.Confirm("Use NEVER anyway?", false) {
			touch = "CACHED"
			u.Info("Using CACHED.")
		}
	}
	u.Info("PIN: ONCE = once per session (each ssh connection is its own session).  ALWAYS = before every signature.")
	pin = strings.ToUpper(u.Ask("PIN policy", "ONCE"))
	if pin != "ONCE" && pin != "ALWAYS" {
		u.Die("PIN policy must be ONCE or ALWAYS.")
	}
	return touch, pin
}

// KeyFiles names the files for one YubiKey slot.
type KeyFiles struct {
	Dir, PEM, Pub, Comment string
}

func keyFilesFor(home, serial, slot string) KeyFiles {
	dir := filepath.Join(home, ".ssh", "yubikey")
	base := filepath.Join(dir, "yk-"+serial+"-slot"+slot)
	return KeyFiles{Dir: dir, PEM: base + ".pem", Pub: base + ".pub", Comment: "yk-" + serial + "-slot" + slot}
}

// tildePath writes p relative to ~ when it is under home.
func tildePath(home, p string) string {
	if rel, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(rel, "..") {
		return "~/" + filepath.ToSlash(rel)
	}
	return p
}

func generateKey(u *UI, yk YubiKey, slot, touch, pin string, k KeyFiles, lib string) string {
	u.Step("6/9  Generating the key on the YubiKey")
	_, e1 := os.Stat(k.Pub)
	_, e2 := os.Stat(k.PEM)
	if e1 == nil || e2 == nil {
		u.Warn("%s or %s already exists and will be replaced.", k.Pub, k.PEM)
		if !u.Confirm("Continue?", false) {
			os.Exit(0)
		}
	}
	u.Info("Plan: ECDSA P-384 in slot %s of YubiKey %s, touch %s, PIN %s.", strings.ToUpper(slot), yk.Serial, touch, pin)
	u.Info("Each ykman step asks for your PIV PIN. When the YubiKey blinks, touch it.")
	if !u.Confirm("Go ahead?", false) {
		u.Info("Stopped; nothing was changed on the YubiKey.")
		os.Exit(0)
	}
	if !u.dryRun {
		if err := os.MkdirAll(k.Dir, 0o700); err != nil {
			u.Die("Creating %s: %v", k.Dir, err)
		}
	} else {
		u.ShowCmd("mkdir", "-p", "-m", "700", k.Dir)
	}
	if err := u.Run("ykman", yk.args("piv", "keys", "generate", "--algorithm", "ECCP384",
		"--pin-policy", pin, "--touch-policy", touch, slot, k.PEM)...); err != nil {
		u.Die("Key generation failed: %v", err)
	}
	// Without a certificate in the slot, PKCS#11 (and so OpenSSH) won't show the key.
	if err := u.Run("ykman", yk.args("piv", "certificates", "generate", "--subject", "CN=SSH "+k.Comment,
		"--valid-days", "3650", slot, k.PEM)...); err != nil {
		u.Die("Certificate generation failed: %v", err)
	}
	if u.dryRun {
		u.Info("(dry run) The public key would be written to %s", k.Pub)
		return "ecdsa-sha2-nistp384 AAAAdryRunPlaceholder " + k.Comment
	}
	written, err := os.ReadFile(k.PEM)
	if err != nil {
		u.Die("Reading %s: %v", k.PEM, err)
	}
	pem, conv, err := pemToSSH(string(written))
	if err != nil {
		u.Die("Converting the public key: %v", err)
	}
	pub := conv + " " + k.Comment
	if !strings.HasPrefix(pub, "ecdsa-sha2-nistp384 ") {
		u.Die("Expected an ecdsa-sha2-nistp384 key, got %q.", cleanLine(strings.Fields(pub)[0]))
	}
	savePub(u, k, pem, pub, lib)
	return pub
}
