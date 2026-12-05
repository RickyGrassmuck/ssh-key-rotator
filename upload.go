package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

// parsePublicKey returns the first OpenSSH public key line in s, checked for well-formedness.
func parsePublicKey(s string) (string, error) {
	if strings.Contains(s, "PRIVATE KEY") {
		return "", errors.New("that's a private key file; give the .pub file")
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			return "", errors.New("not an OpenSSH public key line (expected 'type base64 [comment]')")
		}
		blob, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil || len(blob) < 4 {
			return "", errors.New("the key data isn't valid base64")
		}
		n := binary.BigEndian.Uint32(blob[:4])
		if uint64(n) > uint64(len(blob)-4) || string(blob[4:4+n]) != f[0] {
			return "", fmt.Errorf("the key data doesn't match its type %q", f[0])
		}
		return strings.Join(f, " "), nil
	}
	return "", errors.New("no public key found")
}

// weakCurveTypes are key types on the 256-bit curves the December 2026 NSA advisory implicates.
var weakCurveTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"ecdsa-sha2-nistp256":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

func askBase(u *UI, prompt, def string) string {
	b := strings.TrimRight(u.Ask(prompt, def), "/")
	if b == "" {
		return ""
	}
	if !strings.Contains(b, "://") {
		b = "https://" + b
	}
	p, err := url.Parse(b)
	if err != nil || p.Host == "" {
		u.Warn("%q isn't a URL.", b)
		return ""
	}
	if p.Scheme != "https" && !u.Confirm("That isn't HTTPS, so your token would cross the network unencrypted. Continue?", false) {
		return ""
	}
	return b
}

// getToken looks in environment variables, then alt (e.g. a CLI login), then asks.
func getToken(u *UI, envVars []string, help string, alt func() string) string {
	for _, e := range envVars {
		if v := strings.TrimSpace(os.Getenv(e)); v != "" && u.Confirm("Use the token in $"+e+"?", true) {
			return v
		}
	}
	if alt != nil {
		if t := alt(); t != "" {
			return t
		}
	}
	u.Info("%s", help)
	return u.Secret("Paste the token (input hidden; empty to skip)")
}

func buildGitHub(u *UI) keyHost {
	host := u.Ask("GitHub host", "github.com")
	host = strings.TrimRight(strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://"), "/")
	if u.dryRun {
		return newGitHub(host, "")
	}
	help := fmt.Sprintf("Create a token at https://%s/settings/tokens/new?scopes=write:public_key&description=ssh-key-rotator\n"+
		"(classic token, scope write:public_key), or a fine-grained token with the account permission \"Git SSH keys: read and write\".", host)
	envs := []string{"GH_TOKEN", "GITHUB_TOKEN"}
	if host != "github.com" {
		envs = []string{"GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"}
	}
	tok := getToken(u, envs, help, func() string {
		if _, err := exec.LookPath("gh"); err != nil {
			return ""
		}
		if !u.Confirm("Use your GitHub CLI login (gh auth token)? It needs the write:public_key or admin:public_key scope.", true) {
			return ""
		}
		out, err := output("gh", "auth", "token", "--hostname", host)
		if err != nil || strings.TrimSpace(out) == "" {
			u.Warn("gh has no login for %s.", host)
			return ""
		}
		return strings.TrimSpace(out)
	})
	if tok == "" {
		return nil
	}
	return newGitHub(host, tok)
}

func buildGitLab(u *UI) keyHost {
	base := askBase(u, "GitLab URL", "https://gitlab.com")
	if base == "" {
		return nil
	}
	if u.dryRun {
		return newGitLab(base, "")
	}
	help := fmt.Sprintf("Create a personal access token with the 'api' scope at\n%s/-/user_settings/personal_access_tokens?name=ssh-key-rotator&scopes=api", base)
	tok := getToken(u, []string{"GITLAB_TOKEN"}, help, nil)
	if tok == "" {
		return nil
	}
	return newGitLab(base, tok)
}

func buildGitea(u *UI) keyHost {
	base := askBase(u, "Gitea/Forgejo URL (e.g. https://codeberg.org, or your own server)", "")
	if base == "" {
		return nil
	}
	if u.dryRun {
		return newGitea(base, "")
	}
	help := fmt.Sprintf("Create an access token with the write:user scope at %s/user/settings/applications", base)
	tok := getToken(u, []string{"GITEA_TOKEN", "FORGEJO_TOKEN", "CODEBERG_TOKEN"}, help, nil)
	if tok == "" {
		return nil
	}
	return newGitea(base, tok)
}

func buildBitbucket(u *UI) keyHost {
	if u.dryRun {
		return newBitbucket("", "")
	}
	user := u.Ask("Atlassian account email (or Bitbucket username, with an app password)", os.Getenv("BITBUCKET_USER"))
	if user == "" {
		return nil
	}
	help := "Create an API token at https://id.atlassian.com/manage-profile/security/api-tokens\n" +
		"with permission to read your account and to read and write SSH keys."
	tok := getToken(u, []string{"BITBUCKET_API_TOKEN", "BITBUCKET_APP_PASSWORD"}, help, nil)
	if tok == "" {
		return nil
	}
	return newBitbucket(user, tok)
}

func buildSourceHut(u *UI) keyHost {
	if u.dryRun {
		return newSourceHut("")
	}
	help := "Create a personal access token at https://meta.sr.ht/oauth2/personal-token\n" +
		"with read/write access to meta.sr.ht SSH keys (and read access to your profile)."
	tok := getToken(u, []string{"SRHT_TOKEN"}, help, nil)
	if tok == "" {
		return nil
	}
	return newSourceHut(tok)
}

// uploadKeys lets the user add the key to any number of code hosts, then optionally test git
// over SSH with it (when id.IdentityFile is set).
func uploadKeys(u *UI, id Identity, title, stepTitle string) {
	pub := id.Pub
	u.Step("%s", stepTitle)
	u.Info("Register the public key with code hosts so git over SSH can use it.")
	u.Info("Tokens are used only for this upload: never saved or printed, and sent only to the host you pick.")
	for {
		u.Info("\n  1) GitHub (github.com or Enterprise Server)\n  2) GitLab (gitlab.com or self-managed)\n" +
			"  3) Gitea / Forgejo (incl. Codeberg)\n  4) Bitbucket Cloud\n  5) SourceHut\n  0) Done\n")
		var h keyHost
		switch u.Ask("Where to", "0") {
		case "0":
			return
		case "1":
			h = buildGitHub(u)
		case "2":
			h = buildGitLab(u)
		case "3":
			h = buildGitea(u)
		case "4":
			h = buildBitbucket(u)
		case "5":
			h = buildSourceHut(u)
		default:
			u.Warn("Pick a number from 0 to 5.")
			continue
		}
		if h == nil {
			u.Info("Skipped.")
			continue
		}
		uploadOne(u, h, pub, title)
		if id.IdentityFile != "" && u.Confirm("Connect to "+h.GitSSH()+" now to test git over SSH with only this key?", false) {
			target := u.Ask("SSH address (user@host or user@host:port)", h.GitSSH())
			testGitSSH(u, id, target)
		}
	}
}

func uploadOne(u *UI, h keyHost, pub, title string) {
	t := title
	if _, ok := h.(*sourceHut); ok {
		u.Info("SourceHut names keys by their comment (%q).", strings.Join(strings.Fields(pub)[2:], " "))
	} else {
		t = u.Ask("Key title on "+h.Name(), title)
	}
	if u.dryRun {
		u.Info("(dry run) Would list your existing keys, then send: %s", h.Preview(t, pub))
		return
	}
	u.Info("This will contact %s: list your SSH keys, then add this one if it's missing.", h.Name())
	if !u.Confirm("Contact "+h.Name()+" now?", false) {
		u.Info("Not contacted.")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	keys, err := h.Keys(ctx)
	if err != nil {
		u.Warn("Couldn't list your SSH keys on %s: %v", h.Name(), err)
		if hint := h.Hint(err); hint != "" {
			u.Warn("%s", hint)
		}
		return
	}
	if containsKey(keys, pub) {
		u.OK("%s already has this key.", h.Name())
		return
	}
	if err := h.Add(ctx, t, pub); err != nil {
		u.Warn("Adding the key to %s failed: %v", h.Name(), err)
		if hint := h.Hint(err); hint != "" {
			u.Warn("%s", hint)
		}
		return
	}
	u.OK("Added the key to %s as %q.", h.Name(), t)
}
