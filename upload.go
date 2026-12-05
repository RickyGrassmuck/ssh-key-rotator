package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// parsePublicKey returns the first OpenSSH public key line in s, checked for well-formedness.
func parsePublicKey(s string) (string, error) {
	if strings.Contains(s, "-----BEGIN") || strings.Contains(s, "PuTTY-User-Key-File") {
		return "", errors.New("that's a private key (or PEM) file; give the OpenSSH .pub file")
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
	in := u.Ask(prompt, def)
	if in == "" {
		return ""
	}
	base, insecure, err := parseBaseURL(in)
	if err != nil {
		u.Warn("%v", err)
		return ""
	}
	if insecure && !u.Confirm("That isn't HTTPS, so your token would cross the network unencrypted. Continue?", false) {
		return ""
	}
	return base
}

// tokenSource is an environment variable a token may come from. Expected says whether this
// destination is the one the variable is meant for; the prompt defaults to yes only then, so a
// token for one server isn't sent to another with a single Enter.
type tokenSource struct {
	Env      string
	Expected bool
}

// getToken looks in environment variables, then alt (e.g. a CLI login), then asks.
func getToken(u *UI, dest string, sources []tokenSource, help string, alt func() string) string {
	for _, src := range sources {
		if v := strings.TrimSpace(os.Getenv(src.Env)); v != "" && u.Confirm("Send the token in $"+src.Env+" to "+dest+"?", src.Expected) {
			return v
		}
	}
	if alt != nil {
		if t := alt(); t != "" {
			return t
		}
	}
	u.Info("%s", help)
	return u.Secret("Paste the token for " + dest + " (input hidden; empty to skip)")
}

func buildGitHub(u *UI) keyHost {
	host := u.Ask("GitHub host", "github.com")
	host = strings.ToLower(strings.TrimRight(strings.TrimPrefix(host, "https://"), "/"))
	if !hostPortRe.MatchString(host) {
		u.Warn("%q isn't a host name (e.g. github.com or ghe.example.com).", cleanLine(host))
		return nil
	}
	if user, err := ghUserFor(host); err == nil {
		if u.Confirm(fmt.Sprintf("Use your gh login (%s) for %s? (gh makes the API calls; the token never passes through this tool)", cleanLine(user), host), true) {
			return newGhForge(host)
		}
	}
	if u.dryRun {
		return newGitHub(host, "")
	}
	help := fmt.Sprintf("Create a token at https://%s/settings/tokens/new?scopes=write:public_key&description=ssh-key-rotator\n"+
		"(classic token, scope write:public_key), or a fine-grained token with the account permission \"Git SSH keys: read and write\".", host)
	dotcom := host == "github.com"
	sources := []tokenSource{{"GH_TOKEN", dotcom}, {"GITHUB_TOKEN", dotcom}}
	if !dotcom {
		sources = []tokenSource{{"GH_ENTERPRISE_TOKEN", true}, {"GITHUB_ENTERPRISE_TOKEN", true}}
	}
	tok := getToken(u, host, sources, help, nil)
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
	if host := hostOf(base); base == "https://"+host { // glab addresses a host, not a sub-path or port
		if user, err := glabUserFor(host); err == nil {
			if u.Confirm(fmt.Sprintf("Use your glab login (%s) for %s? (glab makes the API calls; the token never passes through this tool)", cleanLine(user), host), true) {
				return newGlabForge(host)
			}
		}
	}
	if u.dryRun {
		return newGitLab(base, "")
	}
	help := fmt.Sprintf("Create a personal access token with the 'api' scope at\n%s/-/user_settings/personal_access_tokens?name=ssh-key-rotator&scopes=api", base)
	tok := getToken(u, hostOf(base), []tokenSource{{"GITLAB_TOKEN", hostOf(base) == "gitlab.com"}}, help, nil)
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
	if l, ok := teaLoginForBase(base); ok {
		if u.Confirm(fmt.Sprintf("Use your tea login %q for %s? (tea makes the API calls; the token never passes through this tool)", cleanLine(l.Name), hostOf(base)), true) {
			return newTeaForge(l.Name, base)
		}
	}
	if u.dryRun {
		return newGitea(base, "")
	}
	help := fmt.Sprintf("Create an access token with the write:user scope at %s/user/settings/applications", base)
	sources := []tokenSource{{"GITEA_TOKEN", false}, {"FORGEJO_TOKEN", false}}
	if hostOf(base) == "codeberg.org" {
		sources = []tokenSource{{"CODEBERG_TOKEN", true}, {"FORGEJO_TOKEN", false}}
	}
	tok := getToken(u, hostOf(base), sources, help, nil)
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
	tok := getToken(u, "api.bitbucket.org", []tokenSource{{"BITBUCKET_API_TOKEN", true}, {"BITBUCKET_APP_PASSWORD", true}}, help, nil)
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
	tok := getToken(u, "meta.sr.ht", []tokenSource{{"SRHT_TOKEN", true}}, help, nil)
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
		u.Info("SourceHut names keys by their comment (%q).", cleanLine(strings.Join(strings.Fields(pub)[2:], " ")))
	} else {
		t = u.Ask("Key title on "+h.Name(), title)
	}
	if u.dryRun {
		u.Info("(dry run) Would list your existing keys, then send: %s", cleanLine(h.Preview(t, pub)))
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
	u.OK("Added the key to %s as %q.", h.Name(), cleanLine(t))
}
