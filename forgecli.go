package main

// Code hosts through their own command-line tools (gh for GitHub, glab for GitLab, tea for
// Gitea/Forgejo). The
// tool makes the API calls with its saved login, so the token never passes through this
// program.
//
// The tools differ in how they report HTTP errors: gh and glab exit 1, tea exits 0. So every
// call runs with -i, and the HTTP status line, not the exit code, decides success. gh and glab
// print that line and the headers on stdout before the body; tea prints them on stderr.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// forgeCLI is one code-host account reached through its command-line tool.
type forgeCLI struct {
	label    string   // e.g. `GitHub (github.com, via gh)`
	bin      string   // "gh" or "tea"; tests substitute a fake
	pre      []string // arguments before the endpoint, ending in -i
	gitSSH   string
	listPath func(page int) string
	pageSize int
	addArgs  func(title, key string) []string
	addBody  func(title, key string) []byte // JSON sent on stdin with the add call, or nil
	hint     func(status int) string
}

func (f *forgeCLI) Name() string   { return f.label }
func (f *forgeCLI) GitSSH() string { return f.gitSSH }

func (f *forgeCLI) Preview(title, key string) string {
	parts := append([]string{f.bin}, f.pre...)
	for _, a := range f.addArgs(title, keyID(key)) {
		parts = append(parts, shellQuote(a))
	}
	if f.addBody != nil {
		parts = append(parts, "<<<", shellQuote(string(f.addBody(title, keyID(key)))))
	}
	return strings.Join(parts, " ")
}

func (f *forgeCLI) Hint(err error) string {
	if s := statusOf(err); s != 0 && f.hint != nil {
		return f.hint(s)
	}
	return ""
}

// statusLineRe matches an HTTP status line as gh and tea print it with -i.
var statusLineRe = regexp.MustCompile(`(?m)^HTTP/[0-9.]+ ([0-9]{3})\b`)

// splitCLIResponse finds the HTTP status in a tool's output and returns the response body.
// With the status line on stdout (gh), the body follows the first blank line; with it on
// stderr (tea), stdout is the body.
func splitCLIResponse(stdout, stderr string) (status int, body string, ok bool) {
	if strings.HasPrefix(stdout, "HTTP/") {
		m := statusLineRe.FindStringSubmatch(stdout)
		if m == nil {
			return 0, "", false
		}
		status, _ = strconv.Atoi(m[1])
		norm := strings.ReplaceAll(stdout, "\r\n", "\n")
		if i := strings.Index(norm, "\n\n"); i >= 0 {
			return status, norm[i+2:], true
		}
		return status, "", true
	}
	if m := statusLineRe.FindStringSubmatch(stderr); m != nil {
		status, _ = strconv.Atoi(m[1])
		return status, stdout, true
	}
	return 0, "", false
}

// call runs the tool, with stdin as the request body if it isn't nil, and returns the response
// body, or an apiError for a non-2xx status.
func (f *forgeCLI) call(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, f.bin, append(append([]string{}, f.pre...), args...)...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	status, body, ok := splitCLIResponse(stdout.String(), stderr.String())
	if !ok {
		msg := cleanLine(strings.TrimSpace(stderr.String()))
		if runErr != nil {
			return nil, fmt.Errorf("%s failed: %v: %s", f.bin, runErr, msg)
		}
		return nil, fmt.Errorf("%s gave no HTTP status", f.bin)
	}
	if status < 200 || status > 299 {
		msg := []rune(cleanLine(strings.TrimSpace(body)))
		if len(msg) > 400 {
			msg = append(msg[:400], []rune("...")...)
		}
		return nil, &apiError{Status: status, Body: string(msg)}
	}
	return []byte(body), nil
}

func (f *forgeCLI) Keys(ctx context.Context) ([]string, error) {
	return pagedKeys(ctx, f.pageSize, func(page int) ([]string, error) {
		body, err := f.call(ctx, nil, f.listPath(page))
		if err != nil {
			return nil, err
		}
		var ks []keyJSON
		if err := json.Unmarshal(body, &ks); err != nil {
			return nil, fmt.Errorf("unexpected response from %s: %w", f.bin, err)
		}
		return keysOf(ks), nil
	})
}

func (f *forgeCLI) Add(ctx context.Context, title, key string) error {
	var body []byte
	if f.addBody != nil {
		body = f.addBody(title, key)
	}
	_, err := f.call(ctx, body, f.addArgs(title, key)...)
	return err
}

// ---------- tea (Gitea / Forgejo) ----------

// newTeaForge uses a tea login. Title and key go as -f string fields, which tea never reads as
// @file.
func newTeaForge(login, base string) *forgeCLI {
	return &forgeCLI{
		label:    fmt.Sprintf("Gitea/Forgejo (%s, tea login %q)", hostOf(base), login),
		bin:      "tea",
		pre:      []string{"api", "--login=" + login, "-i"},
		gitSSH:   "git@" + hostOf(base),
		pageSize: 50,
		listPath: func(page int) string { return fmt.Sprintf("/user/keys?limit=50&page=%d", page) },
		addArgs: func(title, key string) []string {
			return []string{"-X", "POST", "/user/keys", "-f", "title=" + title, "-f", "key=" + key, "-F", "read_only=false"}
		},
		hint: func(status int) string {
			switch status {
			case 401:
				return fmt.Sprintf("The server rejected tea login %q's token. Refresh it with 'tea logins edit' (or 'tea logins oauth-refresh').", login)
			case 403:
				return fmt.Sprintf("Tea login %q's token can't manage SSH keys: it needs the write:user scope. Create a token with it at %s/user/settings/applications and update the login with 'tea logins edit'.", login, base)
			case 422:
				return "The server refused the key. It may already be in use, or the admin may restrict key types or sizes."
			}
			return ""
		},
	}
}

// teaLogin is one entry of "tea logins list --output json".
type teaLogin struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// teaLoginFor returns the tea login whose URL has the same scheme, host and port as base.
func teaLoginFor(loginsJSON []byte, base string) (teaLogin, bool) {
	var logins []teaLogin
	if json.Unmarshal(loginsJSON, &logins) != nil {
		return teaLogin{}, false
	}
	want, _, err := parseBaseURL(base)
	if err != nil {
		return teaLogin{}, false
	}
	for _, l := range logins {
		if got, _, err := parseBaseURL(l.URL); err == nil && sameOrigin(want, got) && l.Name != "" {
			return l, true
		}
	}
	return teaLogin{}, false
}

// teaLoginForBase looks for a tea login for base, reading tea's local config only.
func teaLoginForBase(base string) (teaLogin, bool) {
	if _, err := exec.LookPath("tea"); err != nil {
		return teaLogin{}, false
	}
	out, err := output("tea", "logins", "list", "--output", "json")
	if err != nil {
		return teaLogin{}, false
	}
	return teaLoginFor([]byte(out), base)
}

// ---------- gh (GitHub, GitHub Enterprise) ----------

// newGhForge uses gh's login for host. gh's -f is a raw string field, never read as @file.
func newGhForge(host string) *forgeCLI {
	return &forgeCLI{
		label:    fmt.Sprintf("GitHub (%s, via gh)", host),
		bin:      "gh",
		pre:      []string{"api", "--hostname", host, "-i"},
		gitSSH:   "git@" + host,
		pageSize: 100,
		listPath: func(page int) string { return fmt.Sprintf("/user/keys?per_page=100&page=%d", page) },
		addArgs: func(title, key string) []string {
			return []string{"-X", "POST", "/user/keys", "-f", "title=" + title, "-f", "key=" + key}
		},
		hint: func(status int) string {
			switch status {
			case 401:
				return "GitHub rejected gh's token. Log in again with: gh auth login -h " + host
			case 403, 404:
				return "gh's token can't manage SSH keys. Add the scope with: gh auth refresh -h " + host + " -s admin:public_key"
			case 422:
				return "GitHub refused the key. It may already be on this or another account."
			}
			return ""
		},
	}
}

// ghUserFor returns the account gh is logged in as on host, from gh's local config. It doesn't
// touch the token or the network.
func ghUserFor(host string) (string, error) {
	if _, err := exec.LookPath("gh"); err != nil {
		return "", err
	}
	out, err := output("gh", "config", "get", "-h", host, "user")
	if err != nil || strings.TrimSpace(out) == "" {
		return "", errors.New("no gh login for " + host)
	}
	return strings.TrimSpace(out), nil
}

// ---------- glab (GitLab, self-managed GitLab) ----------

// newGlabForge uses glab's login for host. The new key goes as a JSON body on stdin
// (--input -), not as fields: glab's --field reads @file and expands :placeholders, and the
// body sidesteps any such parsing of the title.
func newGlabForge(host string) *forgeCLI {
	return &forgeCLI{
		label:    fmt.Sprintf("GitLab (%s, via glab)", host),
		bin:      "glab",
		pre:      []string{"api", "--hostname", host, "-i"},
		gitSSH:   "git@" + host,
		pageSize: 100,
		listPath: func(page int) string { return fmt.Sprintf("user/keys?per_page=100&page=%d", page) },
		addArgs:  func(string, string) []string { return []string{"-X", "POST", "--input", "-", "user/keys"} },
		addBody: func(title, key string) []byte {
			b, _ := json.Marshal(map[string]string{"title": title, "key": key, "usage_type": "auth"})
			return b
		},
		hint: func(status int) string {
			switch status {
			case 401:
				return "GitLab rejected glab's token. Log in again with: glab auth login --hostname " + host
			case 403:
				return "glab's token can't manage SSH keys: it needs the 'api' scope. Log in again with a token that has it: glab auth login --hostname " + host
			case 400:
				return "GitLab refused the key. It may already be on this or another account, or an admin may restrict key types."
			}
			return ""
		},
	}
}

// glabUserFor returns the account glab is logged in as on host, from glab's local config. It
// doesn't touch the token or the network.
func glabUserFor(host string) (string, error) {
	if _, err := exec.LookPath("glab"); err != nil {
		return "", err
	}
	out, err := output("glab", "config", "get", "user", "--host", host)
	if err != nil || strings.TrimSpace(out) == "" {
		return "", errors.New("no glab login for " + host)
	}
	return strings.TrimSpace(out), nil
}
