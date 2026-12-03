// Package caddy finds curves lines in Caddyfiles that leave out the post-quantum group.
//
// The rule reads the curves subdirective of a tls block. Caddy names curves in
// lower case and separates them with spaces. The names come from SupportedCurves
// in caddy/modules/caddytls/values.go: x25519mlkem768, x25519, secp256r1,
// secp384r1 and secp521r1.
//
// Which files pqfix reads: Caddyfile, Caddyfile.*, *.Caddyfile, *.caddyfile, and
// *.caddy files under a directory named caddy. Caddy JSON configs are out of scope.
package caddy

import (
	"bytes"
	"path"
	"strings"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

// PQGroup is the Caddy name of the hybrid post-quantum group. Caddy uses
// lower case, unlike OpenSSL.
const PQGroup = "x25519mlkem768"

const requires = "Caddy 2.10 or later"

// Scan reports findings in the repo's files.
func Scan(r *repo.Repo) ([]finding.Finding, error) {
	var out []finding.Finding
	for _, rel := range r.Files {
		if !candidate(rel) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue // unreadable: skip it
		}
		if bytes.IndexByte(data, 0) >= 0 {
			continue // binary file
		}
		out = append(out, scanFile(rel, string(data))...)
	}
	finding.Sort(out)
	return out, nil
}

// candidate reports whether a file name looks like a Caddyfile.
func candidate(rel string) bool {
	name := strings.ToLower(path.Base(rel))
	if strings.HasSuffix(name, ".json") {
		return false
	}
	if name == "caddyfile" || strings.HasPrefix(name, "caddyfile.") || strings.HasSuffix(name, ".caddyfile") {
		return true
	}
	if strings.HasSuffix(name, ".caddy") {
		for _, dir := range strings.Split(path.Dir(rel), "/") {
			if strings.EqualFold(dir, "caddy") {
				return true
			}
		}
	}
	return false
}

func scanFile(rel, src string) []finding.Finding {
	var out []finding.Finding
	// stack holds the first word of each line that opened a block that is
	// still open: a site address, a snippet name, or a directive such as tls.
	var stack []string
	heredoc := ""
	for i, text := range strings.Split(src, "\n") {
		text = strings.TrimSuffix(text, "\r")
		if heredoc != "" {
			if strings.TrimSpace(text) == heredoc {
				heredoc = ""
			}
			continue
		}
		toks := tokenize(text)
		if len(toks) == 0 {
			continue
		}
		first := toks[0].raw(text)
		if first == "curves" && len(toks) > 1 && len(stack) > 0 && stack[len(stack)-1] == "tls" {
			if f, ok := curvesFinding(rel, i+1, text, toks[1:]); ok {
				out = append(out, f)
			}
		}
		for j, t := range toks {
			switch t.raw(text) {
			case "{":
				name := first
				if j == 0 {
					name = ""
				}
				stack = append(stack, name)
			case "}":
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
		}
		if last := toks[len(toks)-1].raw(text); strings.HasPrefix(last, "<<") && len(last) > 2 {
			heredoc = last[2:]
		}
	}
	return out
}

func placeholder(s string) bool {
	return strings.ContainsAny(s, "{}$") || strings.Contains(s, "<%")
}

func curvesFinding(rel string, no int, text string, args []token) (finding.Finding, bool) {
	start, end := args[0].start, args[len(args)-1].end
	cur := text[start:end]
	if strings.Contains(strings.ToLower(cur), PQGroup) {
		return finding.Finding{}, false
	}
	f := finding.Finding{
		File:    rel,
		Line:    no,
		Rule:    finding.RuleCaddyCurves,
		Current: cur,
	}
	if placeholder(cur) {
		f.Status = finding.Unresolved
		f.Reason = "This tls block's curves come from a placeholder or template, so pqfix cannot check or rewrite them."
		return f, true
	}
	f.Status = finding.Fixable
	f.Proposed = PQGroup + " " + cur
	f.Reason = "This tls block's curves leave out " + PQGroup + ", so clients cannot use post-quantum key exchange with this site."
	f.Requires = requires
	f.Fix = &finding.Fix{
		Old: text,
		New: text[:start] + PQGroup + " " + text[start:],
	}
	return f, true
}

// token is a word's byte range in its line, quotes included.
type token struct{ start, end int }

func (t token) raw(s string) string { return s[t.start:t.end] }

// tokenize splits a line the way the Caddyfile lexer does: spaces and tabs
// separate words, double quotes and backticks group them, a backslash escapes
// a quote inside double quotes, and a # at the start of a word starts a
// comment.
func tokenize(s string) []token {
	var toks []token
	i := 0
	for i < len(s) {
		c := s[i]
		if c == ' ' || c == '\t' {
			i++
			continue
		}
		if c == '#' {
			break
		}
		start := i
		var quote byte
		for i < len(s) {
			c = s[i]
			if quote == 0 && (c == ' ' || c == '\t') {
				break
			}
			switch {
			case quote == '"' && c == '\\' && i+1 < len(s):
				i += 2
				continue
			case quote == 0 && (c == '"' || c == '`'):
				quote = c
			case quote != 0 && c == quote:
				quote = 0
			}
			i++
		}
		toks = append(toks, token{start, i})
	}
	return toks
}
