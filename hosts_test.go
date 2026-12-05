package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testKey = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBDATA yk-1-slot82"

type recorded struct {
	method, path, query string
	header              http.Header
	body                map[string]any
}

// fakeAPI records requests and answers each with respond.
func fakeAPI(t *testing.T, respond func(r *http.Request, w http.ResponseWriter)) (*httptest.Server, *[]recorded) {
	t.Helper()
	var reqs []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := recorded{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, header: r.Header.Clone()}
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			if err := json.Unmarshal(b, &rec.body); err != nil {
				t.Errorf("request body isn't JSON: %s", b)
			}
		}
		reqs = append(reqs, rec)
		respond(r, w)
	}))
	t.Cleanup(srv.Close)
	return srv, &reqs
}

func TestGitHub(t *testing.T) {
	srv, reqs := fakeAPI(t, func(r *http.Request, w http.ResponseWriter) {
		switch {
		case r.Method == "GET" && r.URL.Query().Get("page") == "1":
			keys := make([]map[string]string, 100)
			for i := range keys {
				keys[i] = map[string]string{"key": fmt.Sprintf("ssh-ed25519 KEY%d", i)}
			}
			json.NewEncoder(w).Encode(keys)
		case r.Method == "GET":
			fmt.Fprint(w, `[{"key":"ssh-rsa LAST"}]`)
		case r.Method == "POST":
			w.WriteHeader(201)
			fmt.Fprint(w, `{"id":1}`)
		}
	})
	g := newGitHub("github.com", "tok")
	g.api = srv.URL

	keys, err := g.Keys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 101 || !containsKey(keys, "ssh-rsa LAST comment") {
		t.Fatalf("got %d keys, want 101 across two pages", len(keys))
	}
	if err := g.Add(context.Background(), "my title", testKey); err != nil {
		t.Fatal(err)
	}
	post := (*reqs)[len(*reqs)-1]
	if post.path != "/user/keys" || post.body["title"] != "my title" || post.body["key"] != testKey {
		t.Errorf("unexpected POST: %+v", post)
	}
	if got := post.header.Get("Authorization"); got != "Bearer tok" {
		t.Errorf("Authorization = %q", got)
	}
	if got := post.header.Get("Accept"); got != "application/vnd.github+json" {
		t.Errorf("Accept = %q", got)
	}
}

func TestGitHubEnterpriseAPIBase(t *testing.T) {
	if g := newGitHub("ghe.example.com", "t"); g.api != "https://ghe.example.com/api/v3" || g.GitSSH() != "git@ghe.example.com" {
		t.Errorf("got api %q, ssh %q", g.api, g.GitSSH())
	}
}

func TestGitHubHint403(t *testing.T) {
	srv, _ := fakeAPI(t, func(r *http.Request, w http.ResponseWriter) {
		w.WriteHeader(404)
		fmt.Fprint(w, `{"message":"Not Found"}`)
	})
	g := newGitHub("github.com", "tok")
	g.api = srv.URL
	_, err := g.Keys(context.Background())
	if statusOf(err) != 404 || !strings.Contains(g.Hint(err), "write:public_key") {
		t.Errorf("err %v, hint %q", err, g.Hint(err))
	}
}

func TestGitLab(t *testing.T) {
	srv, reqs := fakeAPI(t, func(r *http.Request, w http.ResponseWriter) {
		if r.Method == "GET" {
			fmt.Fprint(w, `[{"id":1,"title":"x","key":"ssh-ed25519 AAAA old"}]`)
			return
		}
		w.WriteHeader(201)
		fmt.Fprint(w, `{"id":2}`)
	})
	g := newGitLab(srv.URL+"/", "tok")
	keys, err := g.Keys(context.Background())
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys %v, err %v", keys, err)
	}
	if err := g.Add(context.Background(), "t", testKey); err != nil {
		t.Fatal(err)
	}
	post := (*reqs)[1]
	if post.path != "/api/v4/user/keys" || post.body["usage_type"] != "auth" || post.body["key"] != testKey {
		t.Errorf("unexpected POST: %+v", post)
	}
	if post.header.Get("PRIVATE-TOKEN") != "tok" || post.header.Get("Authorization") != "" {
		t.Errorf("auth headers: %v", post.header)
	}
}

func TestGitea(t *testing.T) {
	srv, reqs := fakeAPI(t, func(r *http.Request, w http.ResponseWriter) {
		if r.Method == "GET" {
			fmt.Fprint(w, `[]`)
			return
		}
		w.WriteHeader(201)
		fmt.Fprint(w, `{"id":3}`)
	})
	g := newGitea(srv.URL, "tok")
	if _, err := g.Keys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if (*reqs)[0].path != "/api/v1/user/keys" || !strings.Contains((*reqs)[0].query, "limit=50") {
		t.Errorf("unexpected GET: %+v", (*reqs)[0])
	}
	if err := g.Add(context.Background(), "t", testKey); err != nil {
		t.Fatal(err)
	}
	post := (*reqs)[1]
	if post.header.Get("Authorization") != "token tok" || post.body["read_only"] != false || post.body["title"] != "t" {
		t.Errorf("unexpected POST: %+v", post)
	}
}

func TestBitbucket(t *testing.T) {
	var base string
	srv, reqs := fakeAPI(t, func(r *http.Request, w http.ResponseWriter) {
		switch {
		case r.URL.Path == "/user":
			fmt.Fprint(w, `{"uuid":"{abc-123}"}`)
		case r.Method == "GET" && r.URL.Query().Get("page") == "":
			fmt.Fprintf(w, `{"values":[{"key":"ssh-rsa ONE"}],"next":"%s/users/%%7Babc-123%%7D/ssh-keys?page=2"}`, base)
		case r.Method == "GET":
			fmt.Fprint(w, `{"values":[{"key":"ssh-rsa TWO"}]}`)
		case r.Method == "POST":
			w.WriteHeader(201)
			fmt.Fprint(w, `{"uuid":"{k}"}`)
		}
	})
	base = srv.URL
	b := newBitbucket("me@example.com", "tok")
	b.api = srv.URL
	keys, err := b.Keys(context.Background())
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys %v, err %v", keys, err)
	}
	if err := b.Add(context.Background(), "label", testKey); err != nil {
		t.Fatal(err)
	}
	post := (*reqs)[len(*reqs)-1]
	if post.path != "/users/{abc-123}/ssh-keys" || post.body["label"] != "label" || post.body["key"] != testKey {
		t.Errorf("unexpected POST: %+v", post)
	}
	if user, pass, ok := (&http.Request{Header: post.header}).BasicAuth(); !ok || user != "me@example.com" || pass != "tok" {
		t.Errorf("basic auth = %q %q %v", user, pass, ok)
	}
}

func TestBitbucketRefusesForeignNextLink(t *testing.T) {
	srv, _ := fakeAPI(t, func(r *http.Request, w http.ResponseWriter) {
		if r.URL.Path == "/user" {
			fmt.Fprint(w, `{"uuid":"{u}"}`)
			return
		}
		fmt.Fprint(w, `{"values":[],"next":"https://evil.example/steal"}`)
	})
	b := newBitbucket("u", "p")
	b.api = srv.URL
	if _, err := b.Keys(context.Background()); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("err = %v, want refusal", err)
	}
}

func TestSourceHut(t *testing.T) {
	srv, reqs := fakeAPI(t, func(r *http.Request, w http.ResponseWriter) {
		fmt.Fprint(w, `{"data":{"me":{"sshKeys":{"results":[{"key":"ssh-ed25519 X"}],"cursor":null}}}}`)
	})
	s := newSourceHut("tok")
	s.endpoint = srv.URL
	keys, err := s.Keys(context.Background())
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys %v, err %v", keys, err)
	}
	if err := s.Add(context.Background(), "ignored", testKey); err != nil {
		t.Fatal(err)
	}
	post := (*reqs)[1]
	vars, _ := post.body["variables"].(map[string]any)
	if !strings.Contains(post.body["query"].(string), "createSSHKey") || vars["key"] != testKey {
		t.Errorf("unexpected mutation: %+v", post.body)
	}
	if post.header.Get("Authorization") != "Bearer tok" {
		t.Errorf("Authorization = %q", post.header.Get("Authorization"))
	}
}

func TestSourceHutGraphQLError(t *testing.T) {
	srv, _ := fakeAPI(t, func(r *http.Request, w http.ResponseWriter) {
		fmt.Fprint(w, `{"data":null,"errors":[{"message":"key already registered"}]}`)
	})
	s := newSourceHut("tok")
	s.endpoint = srv.URL
	if err := s.Add(context.Background(), "", testKey); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Errorf("err = %v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	srv, reqs := fakeAPI(t, func(r *http.Request, w http.ResponseWriter) {
		http.Redirect(w, r, "https://elsewhere.example/api", http.StatusFound)
	})
	g := newGitea(srv.URL, "tok")
	_, err := g.Keys(context.Background())
	if statusOf(err) != 302 || len(*reqs) != 1 {
		t.Errorf("err %v after %d requests; want one request and a 302 error", err, len(*reqs))
	}
}

func TestErrorBodyHasNoToken(t *testing.T) {
	srv, _ := fakeAPI(t, func(r *http.Request, w http.ResponseWriter) {
		w.WriteHeader(401)
		fmt.Fprint(w, `{"message":"Bad credentials"}`)
	})
	g := newGitLab(srv.URL, "s3cret-token")
	_, err := g.Keys(context.Background())
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("err = %v", err)
	}
}
