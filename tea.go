package main

// Gitea/Forgejo through the tea CLI's saved login: tea makes the API calls itself, so the token
// never passes through this tool.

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

// teaLogin is one entry of "tea logins list --output json".
type teaLogin struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// teaLoginFor returns the tea login whose URL has the same host (and port) as base.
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

// teaStatusRe matches the status line "tea api -i" writes to stderr. tea exits 0 even for
// HTTP errors, so this line is the only reliable signal.
var teaStatusRe = regexp.MustCompile(`(?m)^HTTP/[0-9.]+ ([0-9]{3})\b`)

func teaStatus(stderr string) (int, bool) {
	m := teaStatusRe.FindStringSubmatch(stderr)
	if m == nil {
		return 0, false
	}
	n, _ := strconv.Atoi(m[1])
	return n, true
}

type teaGitea struct {
	login, base string
	bin         string // "tea"; tests substitute a fake
}

func newTeaGitea(login, base string) *teaGitea {
	return &teaGitea{login: login, base: base, bin: "tea"}
}

func (t *teaGitea) Name() string {
	return fmt.Sprintf("Gitea/Forgejo (%s, tea login %q)", hostOf(t.base), t.login)
}
func (t *teaGitea) GitSSH() string { return "git@" + hostOf(t.base) }

// call runs "tea api" and returns the response body, or an apiError for a non-2xx status.
func (t *teaGitea) call(ctx context.Context, args ...string) ([]byte, error) {
	full := append([]string{"api", "--login=" + t.login, "-i"}, args...)
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, t.bin, full...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	status, ok := teaStatus(stderr.String())
	if !ok {
		msg := cleanLine(strings.TrimSpace(stderr.String()))
		if runErr != nil {
			return nil, fmt.Errorf("tea api failed: %v: %s", runErr, msg)
		}
		return nil, errors.New("tea api gave no HTTP status")
	}
	if status < 200 || status > 299 {
		body := []rune(cleanLine(strings.TrimSpace(stdout.String())))
		if len(body) > 400 {
			body = append(body[:400], []rune("...")...)
		}
		return nil, &apiError{Status: status, Body: string(body)}
	}
	return stdout.Bytes(), nil
}

func (t *teaGitea) Keys(ctx context.Context) ([]string, error) {
	return pagedKeys(ctx, 50, func(page int) ([]string, error) {
		body, err := t.call(ctx, fmt.Sprintf("/user/keys?limit=50&page=%d", page))
		if err != nil {
			return nil, err
		}
		var ks []keyJSON
		if err := json.Unmarshal(body, &ks); err != nil {
			return nil, fmt.Errorf("unexpected response from tea api: %w", err)
		}
		return keysOf(ks), nil
	})
}

// Add sends title and key as -f string fields: tea reads @file only for -F, so neither can make
// it read a file.
func (t *teaGitea) Add(ctx context.Context, title, key string) error {
	_, err := t.call(ctx, "-X", "POST", "/user/keys", "-f", "title="+title, "-f", "key="+key, "-F", "read_only=false")
	return err
}

func (t *teaGitea) Preview(title, key string) string {
	return fmt.Sprintf("tea api --login=%s -X POST /user/keys -f title=%q -f key=%q -F read_only=false", t.login, title, keyID(key))
}

func (t *teaGitea) Hint(err error) string {
	switch statusOf(err) {
	case 401:
		return fmt.Sprintf("The server rejected tea login %q's token. Refresh it with 'tea logins edit' (or 'tea logins oauth-refresh').", t.login)
	case 403:
		return fmt.Sprintf("Tea login %q's token can't manage SSH keys: it needs the write:user scope. Create a token with it at %s/user/settings/applications and update the login with 'tea logins edit'.", t.login, t.base)
	case 422:
		return "The server refused the key. It may already be in use, or the admin may restrict key types or sizes."
	}
	return ""
}

// teaLoginForBase looks for a tea login for base. It reads tea's local config only.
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
