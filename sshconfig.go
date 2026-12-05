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

// catchAllRe matches the first catch-all block: "Host *" or "Match all".
var catchAllRe = regexp.MustCompile(`(?i)^\s*(Host\s+\*|Match\s+all)\s*$`)

// configBlock builds the ssh_config stanza for a key. identityFile must already be an
// ssh_config value (see sshConfigPath).
func configBlock(label, hosts, pkcs11, identityFile string, noAgent bool, date string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s, added by ssh-key-rotator on %s\n", cleanLine(label), date)
	b.WriteString(blockBody(hosts, pkcs11, identityFile, noAgent))
	return b.String()
}

// blockBody is configBlock without its comment line, used to spot a block that's already there.
func blockBody(hosts, pkcs11, identityFile string, noAgent bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Host %s\n", hosts)
	if pkcs11 != "" {
		fmt.Fprintf(&b, "    PKCS11Provider %s\n", pkcs11)
	}
	fmt.Fprintf(&b, "    IdentityFile %s\n    IdentitiesOnly yes", identityFile)
	if noAgent {
		b.WriteString("\n    IdentityAgent none")
	}
	return b.String()
}

// insertBlock puts block before the first catch-all ("Host *" or "Match all"), because ssh
// uses the first value it finds for each setting. Without one, it appends block at the end.
func insertBlock(config, block string) string {
	var b strings.Builder
	done := false
	for _, line := range strings.SplitAfter(config, "\n") {
		if line == "" {
			continue
		}
		if !done && catchAllRe.MatchString(strings.TrimRight(line, "\r\n")) {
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

// askHostPatterns asks for ssh_config Host patterns until they're all valid (or empty).
func askHostPatterns(u *UI, prompt string) []string {
	for {
		hosts := strings.Fields(u.Ask(prompt, ""))
		var bad []string
		for _, h := range hosts {
			if err := checkHostPattern(h); err != nil {
				bad = append(bad, err.Error())
			}
		}
		if len(bad) == 0 {
			return hosts
		}
		for _, b := range bad {
			u.Warn("%s", b)
		}
	}
}

func configureSSH(u *UI, home string, id Identity, step string) []string {
	u.Step("%s", step)
	cfgPath := filepath.Join(home, ".ssh", "config")
	u.Info("Which hosts should use this key? Give names as you type them after 'ssh' (e.g. 'myserver 192.0.2.10').")
	u.Info("Leave it empty to skip editing %s.", cfgPath)
	hosts := askHostPatterns(u, "Hosts")
	if len(hosts) == 0 {
		return nil
	}
	idFile, err := sshConfigPath(tildePath(home, id.IdentityFile))
	if err != nil {
		u.Warn("Not editing %s: %v", cfgPath, err)
		return hosts
	}
	u.Info("Without 'IdentityAgent none', ssh still opens your usual agent (e.g. 1Password's, from 'Host *')")
	u.Info("for these hosts, though IdentitiesOnly stops it offering the agent's other keys. With it, these hosts")
	u.Info("never touch the agent: no fallback to the agent's keys, and no agent forwarding.")
	if id.PKCS11 == "" {
		u.Info("For a key file, 'IdentityAgent none' also means typing its passphrase on every connection.")
	}
	noAgent := u.Confirm("Add 'IdentityAgent none' for these hosts?", false)
	joined := strings.Join(hosts, " ")
	block := configBlock(id.Label, joined, id.PKCS11, idFile, noAgent, time.Now().Format("2006-01-02"))

	// Edit the real file when ~/.ssh/config is a symlink (e.g. into a dotfiles repo), so the
	// link survives.
	target := cfgPath
	if t, err := filepath.EvalSymlinks(cfgPath); err == nil {
		target = t
	}
	old, err := os.ReadFile(target)
	if err != nil && !os.IsNotExist(err) {
		u.Die("Reading %s: %v", target, err)
	}
	exists := err == nil
	if exists && strings.Contains(string(old), blockBody(joined, id.PKCS11, idFile, noAgent)) {
		u.OK("%s already has this block; nothing to change.", cfgPath)
		return hosts
	}
	if exists && exec.Command("ssh", "-G", "--", hosts[0]).Run() != nil {
		u.Warn("ssh can't parse your current %s, so it won't be edited. Fix it (check with: ssh -G %s), then add this block yourself:", cfgPath, hosts[0])
		u.Info("\n%s\n", block)
		return hosts
	}
	u.Info("This block goes above the first 'Host *' (or 'Match all'), because ssh uses the first value it finds for each setting:")
	u.Info("\n%s\n", block)
	u.Info("IdentitiesOnly + IdentityFile make ssh offer only this key to these hosts (not your other keys).")
	if !u.Confirm("Add it to "+cfgPath+"?", true) {
		return hosts
	}
	if u.dryRun {
		u.Info("(dry run) Would back up %s and insert the block.", target)
		return hosts
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		u.Die("Creating %s: %v", filepath.Dir(target), err)
	}
	backup := ""
	if exists {
		backup = target + ".bak." + time.Now().Format("20060102-150405")
		if err := os.WriteFile(backup, old, 0o600); err != nil {
			u.Die("Writing backup %s: %v", backup, err)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".config.*")
	if err != nil {
		u.Die("Creating a temporary file: %v", err)
	}
	_, werr := tmp.WriteString(insertBlock(string(old), block))
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmp.Name(), 0o600)
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), target)
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
		u.Die("Writing %s: %v (nothing changed)", target, werr)
	}
	if err := exec.Command("ssh", "-G", "--", hosts[0]).Run(); err != nil {
		if exists {
			_ = os.WriteFile(target, old, 0o600)
		} else {
			_ = os.Remove(target)
		}
		u.Die("ssh couldn't parse the edited config, so the old one was put back. Nothing changed.")
	}
	if exists {
		u.OK("Updated %s (backup: %s)", target, backup)
	} else {
		u.OK("Created %s", target)
	}
	return hosts
}
