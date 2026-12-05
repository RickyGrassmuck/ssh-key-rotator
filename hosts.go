package main

// Code hosts the public key can be uploaded to, through each one's REST or GraphQL API.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// keyHost is one account on a code host.
type keyHost interface {
	Name() string
	// Keys returns the account's SSH keys as "type base64" strings.
	Keys(ctx context.Context) ([]string, error)
	Add(ctx context.Context, title, key string) error
	// Preview describes the upload request, for dry runs.
	Preview(title, key string) string
	// GitSSH is the default user@host[:port] of the git SSH service.
	GitSSH() string
	// Hint explains an API error in terms of tokens and scopes, or returns "".
	Hint(err error) string
}

// apiError is a non-2xx answer from an API.
type apiError struct {
	Status int
	Body   string
}

func (e *apiError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Body) }

func statusOf(err error) int {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

// apiClient sends JSON requests with fixed auth headers. It refuses redirects so a token is
// never sent anywhere but the URL it was meant for.
type apiClient struct {
	http       *http.Client
	headers    map[string]string
	user, pass string // HTTP basic auth, when user != ""
}

func newAPIClient(headers map[string]string) *apiClient {
	return &apiClient{
		http: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		headers: headers,
	}
}

func (c *apiClient) do(ctx context.Context, method, u string, body, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, r)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ssh-key-rotator")
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	if c.user != "" {
		req.SetBasicAuth(c.user, c.pass)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := []rune(cleanLine(strings.TrimSpace(string(data))))
		if len(msg) > 400 {
			msg = append(msg[:400], []rune("...")...)
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			msg = []rune("redirected to " + cleanLine(resp.Header.Get("Location")) + " (not followed; check the base URL)")
		}
		return &apiError{Status: resp.StatusCode, Body: string(msg)}
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("unexpected response from %s: %w", cleanLine(u), err)
		}
	}
	return nil
}

// keyID reduces an OpenSSH public key line to "type base64", dropping the comment.
func keyID(line string) string {
	f := strings.Fields(line)
	if len(f) < 2 {
		return strings.TrimSpace(line)
	}
	return f[0] + " " + f[1]
}

func containsKey(keys []string, key string) bool {
	want := keyID(key)
	for _, k := range keys {
		if keyID(k) == want {
			return true
		}
	}
	return false
}

func hostOf(base string) string {
	if p, err := url.Parse(base); err == nil && p.Host != "" {
		return p.Hostname()
	}
	return base
}

// pagedKeys collects keys page by page until a page comes back short.
func pagedKeys(ctx context.Context, pageSize int, fetch func(page int) ([]string, error)) ([]string, error) {
	var all []string
	for page := 1; page <= 50; page++ {
		ks, err := fetch(page)
		if err != nil {
			return nil, err
		}
		all = append(all, ks...)
		if len(ks) < pageSize {
			break
		}
	}
	return all, nil
}

type keyJSON struct {
	Key string `json:"key"`
}

func keysOf(list []keyJSON) []string {
	out := make([]string, len(list))
	for i, k := range list {
		out[i] = k.Key
	}
	return out
}

// ---------- GitHub (github.com and GitHub Enterprise Server) ----------

type gitHub struct {
	host, api string
	c         *apiClient
}

func newGitHub(host, token string) *gitHub {
	api := "https://api.github.com"
	if host != "github.com" {
		api = "https://" + host + "/api/v3"
	}
	return &gitHub{host: host, api: api, c: newAPIClient(map[string]string{
		"Authorization": "Bearer " + token,
		"Accept":        "application/vnd.github+json",
	})}
}

func (g *gitHub) Name() string   { return "GitHub (" + g.host + ")" }
func (g *gitHub) GitSSH() string { return "git@" + g.host }

func (g *gitHub) Keys(ctx context.Context) ([]string, error) {
	return pagedKeys(ctx, 100, func(page int) ([]string, error) {
		var ks []keyJSON
		err := g.c.do(ctx, "GET", fmt.Sprintf("%s/user/keys?per_page=100&page=%d", g.api, page), nil, &ks)
		return keysOf(ks), err
	})
}

func (g *gitHub) Add(ctx context.Context, title, key string) error {
	return g.c.do(ctx, "POST", g.api+"/user/keys", map[string]string{"title": title, "key": key}, nil)
}

func (g *gitHub) Preview(title, key string) string {
	return fmt.Sprintf("POST %s/user/keys  {\"title\": %q, \"key\": %q}", g.api, title, keyID(key))
}

func (g *gitHub) Hint(err error) string {
	switch statusOf(err) {
	case 401:
		return "GitHub rejected the token."
	case 403, 404:
		return "The token can't manage SSH keys. A classic token needs the write:public_key scope; a fine-grained one needs the account permission \"Git SSH keys: read and write\". For the gh CLI: gh auth refresh -h " + g.host + " -s admin:public_key"
	case 422:
		return "GitHub refused the key. It may already be on this or another account."
	}
	return ""
}

// ---------- GitLab (gitlab.com and self-managed) ----------

type gitLab struct {
	base string
	c    *apiClient
}

func newGitLab(base, token string) *gitLab {
	return &gitLab{base: strings.TrimRight(base, "/"), c: newAPIClient(map[string]string{"PRIVATE-TOKEN": token})}
}

func (g *gitLab) Name() string   { return "GitLab (" + hostOf(g.base) + ")" }
func (g *gitLab) GitSSH() string { return "git@" + hostOf(g.base) }

func (g *gitLab) Keys(ctx context.Context) ([]string, error) {
	return pagedKeys(ctx, 100, func(page int) ([]string, error) {
		var ks []keyJSON
		err := g.c.do(ctx, "GET", fmt.Sprintf("%s/api/v4/user/keys?per_page=100&page=%d", g.base, page), nil, &ks)
		return keysOf(ks), err
	})
}

func (g *gitLab) Add(ctx context.Context, title, key string) error {
	return g.c.do(ctx, "POST", g.base+"/api/v4/user/keys",
		map[string]string{"title": title, "key": key, "usage_type": "auth"}, nil)
}

func (g *gitLab) Preview(title, key string) string {
	return fmt.Sprintf("POST %s/api/v4/user/keys  {\"title\": %q, \"key\": %q, \"usage_type\": \"auth\"}", g.base, title, keyID(key))
}

func (g *gitLab) Hint(err error) string {
	switch statusOf(err) {
	case 401:
		return "GitLab rejected the token (expired, revoked or mistyped)."
	case 403:
		return "The token needs the 'api' scope to add SSH keys."
	case 400:
		return "GitLab refused the key. It may already be on this or another account, or an admin may restrict key types."
	}
	return ""
}

// ---------- Gitea / Forgejo (incl. Codeberg) ----------

type gitea struct {
	base string
	c    *apiClient
}

func newGitea(base, token string) *gitea {
	return &gitea{base: strings.TrimRight(base, "/"), c: newAPIClient(map[string]string{"Authorization": "token " + token})}
}

func (g *gitea) Name() string   { return "Gitea/Forgejo (" + hostOf(g.base) + ")" }
func (g *gitea) GitSSH() string { return "git@" + hostOf(g.base) }

func (g *gitea) Keys(ctx context.Context) ([]string, error) {
	return pagedKeys(ctx, 50, func(page int) ([]string, error) {
		var ks []keyJSON
		err := g.c.do(ctx, "GET", fmt.Sprintf("%s/api/v1/user/keys?limit=50&page=%d", g.base, page), nil, &ks)
		return keysOf(ks), err
	})
}

func (g *gitea) Add(ctx context.Context, title, key string) error {
	return g.c.do(ctx, "POST", g.base+"/api/v1/user/keys",
		map[string]any{"title": title, "key": key, "read_only": false}, nil)
}

func (g *gitea) Preview(title, key string) string {
	return fmt.Sprintf("POST %s/api/v1/user/keys  {\"title\": %q, \"key\": %q, \"read_only\": false}", g.base, title, keyID(key))
}

func (g *gitea) Hint(err error) string {
	switch statusOf(err) {
	case 401:
		return "The server rejected the token."
	case 403:
		return "The token needs the write:user scope."
	case 422:
		return "The server refused the key. It may already be in use, or the admin may restrict key types or sizes."
	}
	return ""
}

// ---------- Bitbucket Cloud ----------

type bitbucket struct {
	api     string
	c       *apiClient
	keysURL string // cached /users/{uuid}/ssh-keys URL
}

func newBitbucket(user, token string) *bitbucket {
	c := newAPIClient(nil)
	c.user, c.pass = user, token
	return &bitbucket{api: "https://api.bitbucket.org/2.0", c: c}
}

func (b *bitbucket) Name() string   { return "Bitbucket Cloud" }
func (b *bitbucket) GitSSH() string { return "git@bitbucket.org" }

func (b *bitbucket) userPath(ctx context.Context) (string, error) {
	if b.keysURL != "" {
		return b.keysURL, nil
	}
	var me struct {
		UUID string `json:"uuid"`
	}
	if err := b.c.do(ctx, "GET", b.api+"/user", nil, &me); err != nil {
		return "", err
	}
	if me.UUID == "" {
		return "", errors.New("Bitbucket didn't return your account UUID")
	}
	b.keysURL = b.api + "/users/" + url.PathEscape(me.UUID) + "/ssh-keys"
	return b.keysURL, nil
}

// sameOrigin reports whether link has the same scheme and host as base, so credentials are
// never sent elsewhere by a pagination link.
func sameOrigin(base, link string) bool {
	b, err1 := url.Parse(base)
	l, err2 := url.Parse(link)
	return err1 == nil && err2 == nil && l.User == nil && b.Scheme == l.Scheme && b.Host == l.Host
}

func (b *bitbucket) Keys(ctx context.Context) ([]string, error) {
	next, err := b.userPath(ctx)
	if err != nil {
		return nil, err
	}
	next += "?pagelen=100"
	var all []string
	for i := 0; next != "" && i < 50; i++ {
		if !sameOrigin(b.api, next) {
			return nil, fmt.Errorf("refusing to follow a pagination link to another host (expected %s)", b.api)
		}
		var page struct {
			Values []keyJSON `json:"values"`
			Next   string    `json:"next"`
		}
		if err := b.c.do(ctx, "GET", next, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, keysOf(page.Values)...)
		next = page.Next
	}
	return all, nil
}

func (b *bitbucket) Add(ctx context.Context, title, key string) error {
	p, err := b.userPath(ctx)
	if err != nil {
		return err
	}
	return b.c.do(ctx, "POST", p, map[string]string{"key": key, "label": title}, nil)
}

func (b *bitbucket) Preview(title, key string) string {
	return fmt.Sprintf("GET %s/user, then POST %s/users/{your-uuid}/ssh-keys  {\"label\": %q, \"key\": %q}", b.api, b.api, title, keyID(key))
}

func (b *bitbucket) Hint(err error) string {
	switch statusOf(err) {
	case 401:
		return "Bitbucket rejected the login. Use your Atlassian account email with an API token (or your username with an app password)."
	case 403:
		return "The token can't manage SSH keys. Give it permission to read your account and to read and write SSH keys."
	case 400:
		return "Bitbucket refused the key. It may already be on this or another account."
	}
	return ""
}

// ---------- SourceHut (meta.sr.ht GraphQL) ----------

type sourceHut struct {
	endpoint string
	c        *apiClient
}

func newSourceHut(token string) *sourceHut {
	return &sourceHut{endpoint: "https://meta.sr.ht/query", c: newAPIClient(map[string]string{"Authorization": "Bearer " + token})}
}

func (s *sourceHut) Name() string   { return "SourceHut" }
func (s *sourceHut) GitSSH() string { return "git@git.sr.ht" }

type gqlError struct {
	Message string `json:"message"`
}

func (s *sourceHut) query(ctx context.Context, q string, vars map[string]any, data any) error {
	var resp struct {
		Data   json.RawMessage `json:"data"`
		Errors []gqlError      `json:"errors"`
	}
	if err := s.c.do(ctx, "POST", s.endpoint, map[string]any{"query": q, "variables": vars}, &resp); err != nil {
		return err
	}
	if len(resp.Errors) > 0 {
		msgs := make([]string, len(resp.Errors))
		for i, e := range resp.Errors {
			msgs[i] = cleanLine(e.Message)
		}
		return fmt.Errorf("SourceHut: %s", strings.Join(msgs, "; "))
	}
	if data != nil && len(resp.Data) > 0 {
		return json.Unmarshal(resp.Data, data)
	}
	return nil
}

func (s *sourceHut) Keys(ctx context.Context) ([]string, error) {
	const q = `query($cursor: Cursor) { me { sshKeys(cursor: $cursor) { results { key } cursor } } }`
	var all []string
	var cursor any
	for i := 0; i < 50; i++ {
		var d struct {
			Me struct {
				SSHKeys struct {
					Results []keyJSON `json:"results"`
					Cursor  *string   `json:"cursor"`
				} `json:"sshKeys"`
			} `json:"me"`
		}
		if err := s.query(ctx, q, map[string]any{"cursor": cursor}, &d); err != nil {
			return nil, err
		}
		all = append(all, keysOf(d.Me.SSHKeys.Results)...)
		if d.Me.SSHKeys.Cursor == nil || *d.Me.SSHKeys.Cursor == "" {
			break
		}
		cursor = *d.Me.SSHKeys.Cursor
	}
	return all, nil
}

// Add ignores title: SourceHut names keys by their comment.
func (s *sourceHut) Add(ctx context.Context, _, key string) error {
	const m = `mutation($key: String!) { createSSHKey(key: $key) { id fingerprint } }`
	return s.query(ctx, m, map[string]any{"key": key}, nil)
}

func (s *sourceHut) Preview(_, key string) string {
	return fmt.Sprintf("POST %s  GraphQL createSSHKey(key: %q)", s.endpoint, key)
}

func (s *sourceHut) Hint(err error) string {
	switch statusOf(err) {
	case 401, 403:
		return "SourceHut rejected the token. It needs read/write access to meta.sr.ht SSH keys."
	}
	return ""
}
