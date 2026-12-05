package main

// Input validation and output cleaning. Everything that ends up on a command line, in
// ~/.ssh/config, in a remote shell script or in a URL passes through here first, and every
// string from a device, a server or an API is cleaned before it reaches the terminal.

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// clean makes text from devices, servers and APIs safe to print: control characters (ANSI
// escape sequences, OSC clipboard writes, carriage returns that overwrite a line) become
// visible \xNN escapes. Newlines and tabs are kept.
func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case unicode.IsControl(r) || r == ' ' || r == ' ' || unicode.Is(unicode.Bidi_Control, r):
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// cleanLine is clean for one-line output: newlines become spaces too.
func cleanLine(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(clean(s), "\n", " "), "\t", " ")
}

var (
	// An ssh destination as typed on a command line: [user@]host, no leading '-'.
	destRe = regexp.MustCompile(`^([A-Za-z0-9._+-]+@)?[A-Za-z0-9._:%\[\]-]+$`)
	// An ssh_config Host pattern: names, IPs, wildcards and negation; no user@.
	hostPatternRe = regexp.MustCompile(`^!?[A-Za-z0-9._:%*?\[\]-]+$`)
	// A host name with an optional port, for GitHub Enterprise.
	hostPortRe = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)
	serialRe   = regexp.MustCompile(`^[0-9]{1,12}$`)
	base64Re   = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// checkDest validates an ssh destination before it goes on a command line.
func checkDest(d string) error {
	if strings.HasPrefix(d, "-") || !destRe.MatchString(d) {
		return fmt.Errorf("%q isn't a host name or user@host", d)
	}
	return nil
}

// checkHostPattern validates one ssh_config Host pattern.
func checkHostPattern(p string) error {
	switch {
	case strings.Contains(p, "@"):
		return fmt.Errorf("%q: Host patterns match host names, not user@host; use the name alone", p)
	case strings.HasPrefix(strings.TrimPrefix(p, "!"), "-") || !hostPatternRe.MatchString(p):
		return fmt.Errorf("%q isn't a valid Host pattern", p)
	}
	return nil
}

// sshConfigPath writes a path as an ssh_config value. ssh expands %-tokens and ${VAR} in
// IdentityFile, so '%' is doubled; paths with quotes, ${ or control characters are refused.
func sshConfigPath(p string) (string, error) {
	if strings.ContainsAny(p, "\"'\\") || strings.Contains(p, "${") || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%q has characters that can't be written safely into ssh_config", p)
	}
	p = strings.ReplaceAll(p, "%", "%%")
	if strings.ContainsAny(p, " \t") {
		p = `"` + p + `"`
	}
	return p, nil
}

// parseBaseURL checks a code host's base URL: http(s) only, a host, and no credentials,
// query or fragment. insecure is true for http.
func parseBaseURL(s string) (base string, insecure bool, err error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	p, err := url.Parse(s)
	switch {
	case err != nil || p.Host == "":
		return "", false, fmt.Errorf("%q isn't a URL", s)
	case p.Scheme != "https" && p.Scheme != "http":
		return "", false, fmt.Errorf("%q: only https:// (or, if you must, http://) URLs work", s)
	case p.User != nil:
		return "", false, errors.New("leave credentials out of the URL; the token is asked for separately")
	case p.RawQuery != "" || p.Fragment != "" || strings.HasSuffix(s, "?") || strings.HasSuffix(s, "#"):
		return "", false, fmt.Errorf("%q: give the base URL only, without ?query or #fragment", s)
	}
	return strings.TrimRight(p.Scheme+"://"+p.Host+p.EscapedPath(), "/"), p.Scheme == "http", nil
}

// keyLineForShell checks that a public key line is safe to embed in the remote script: one
// line, printable, with a base64 blob.
func keyLineForShell(pub string) (line, blob string, err error) {
	if strings.ContainsAny(pub, "\r\n") || strings.IndexFunc(pub, unicode.IsControl) >= 0 {
		return "", "", errors.New("the key line has control characters")
	}
	f := strings.Fields(pub)
	if len(f) < 2 || !base64Re.MatchString(f[1]) {
		return "", "", errors.New("the key line isn't 'type base64 [comment]'")
	}
	return strings.Join(f, " "), f[1], nil
}
