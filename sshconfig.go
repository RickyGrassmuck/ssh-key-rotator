package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var hostStarRe = regexp.MustCompile(`(?i)^\s*Host\s+\*\s*$`)

// configBlock builds the ssh_config stanza for a key. identityFile is written as given (use ~).
func configBlock(label, hosts, pkcs11, identityFile string, noAgent bool, date string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s, added by ssh-key-rotator on %s\nHost %s\n", label, date, hosts)
	if pkcs11 != "" {
		fmt.Fprintf(&b, "    PKCS11Provider %s\n", pkcs11)
	}
	fmt.Fprintf(&b, "    IdentityFile %s\n    IdentitiesOnly yes", identityFile)
	if noAgent {
		b.WriteString("\n    IdentityAgent none")
	}
	return b.String()
}

// insertBlock puts block before the first "Host *" line, because ssh uses the first value it finds
// for each setting. With no "Host *", it appends block at the end.
func insertBlock(config, block string) string {
	var b strings.Builder
	done := false
	for _, line := range strings.SplitAfter(config, "\n") {
		if line == "" {
			continue
		}
		if !done && hostStarRe.MatchString(strings.TrimRight(line, "\r\n")) {
			b.WriteString(block + "\n\n")
			done = true
		}
		b.WriteString(line)
	}
	if !done {
		if config != "" {
			if !strings.HasSuffix(config, "\n") {
				b.WriteString("\n")
			}
			b.WriteString("\n")
		}
		b.WriteString(block + "\n")
	}
	return b.String()
}

func configureSSH(u *UI, home string, id Identity, step string) []string {
	u.Step("%s", step)
	cfgPath := filepath.Join(home, ".ssh", "config")
	u.Info("Which hosts should use this key? Give names as you type them after 'ssh' (e.g. 'myserver 192.0.2.10').")
	u.Info("Leave it empty to skip editing %s.", cfgPath)
	hosts := strings.Fields(u.Ask("Hosts", ""))
	if len(hosts) == 0 {
		return nil
	}
	u.Info("Without 'IdentityAgent none', ssh still opens your usual agent (e.g. 1Password's, from 'Host *')")
	u.Info("for these hosts, though IdentitiesOnly stops it offering the agent's other keys. With it, these hosts")
	u.Info("never touch the agent: no fallback to the agent's keys, and no agent forwarding.")
	if id.PKCS11 == "" {
		u.Info("For a key file, 'IdentityAgent none' also means typing its passphrase on every connection.")
	}
	noAgent := u.Confirm("Add 'IdentityAgent none' for these hosts?", false)
	block := configBlock(id.Label, strings.Join(hosts, " "), id.PKCS11, tildePath(home, id.IdentityFile), noAgent,
		time.Now().Format("2006-01-02"))
	u.Info("This block goes above the first 'Host *' line, because ssh uses the first value it finds for each setting:")
	u.Info("\n%s\n", block)
	u.Info("IdentitiesOnly + IdentityFile make ssh offer only this key to these hosts (not your other keys).")
	if !u.Confirm("Add it to "+cfgPath+"?", true) {
		return hosts
	}
	if u.dryRun {
		u.Info("(dry run) Would back up %s and insert the block.", cfgPath)
		return hosts
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		u.Die("Creating %s: %v", filepath.Dir(cfgPath), err)
	}
	old, err := os.ReadFile(cfgPath)
	if err != nil && !os.IsNotExist(err) {
		u.Die("Reading %s: %v", cfgPath, err)
	}
	backup := ""
	if err == nil {
		backup = cfgPath + ".bak." + time.Now().Format("20060102-150405")
		if err := os.WriteFile(backup, old, 0o600); err != nil {
			u.Die("Writing backup %s: %v", backup, err)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(cfgPath), ".config.*")
	if err != nil {
		u.Die("Creating a temporary file: %v", err)
	}
	if _, err := tmp.WriteString(insertBlock(string(old), block)); err != nil {
		u.Die("Writing %s: %v", tmp.Name(), err)
	}
	tmp.Close()
	_ = os.Chmod(tmp.Name(), 0o600)
	if err := os.Rename(tmp.Name(), cfgPath); err != nil {
		u.Die("Replacing %s: %v", cfgPath, err)
	}
	if err := exec.Command("ssh", "-G", hosts[0]).Run(); err != nil {
		if backup != "" {
			_ = os.WriteFile(cfgPath, old, 0o600)
		} else {
			_ = os.Remove(cfgPath)
		}
		u.Die("ssh couldn't parse the new config, so the old one was put back. Nothing changed.")
	}
	if backup != "" {
		u.OK("Updated %s (backup: %s)", cfgPath, backup)
	} else {
		u.OK("Created %s", cfgPath)
	}
	return hosts
}
