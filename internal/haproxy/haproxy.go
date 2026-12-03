// Package haproxy finds curve lists in HAProxy configs that leave out the post-quantum
// group, and TLS version options that rule out TLS 1.3 (see version.go).
//
// HAProxy sets TLS groups in five places:
//
//   - ssl-default-bind-curves in the global section, the default for bind lines;
//   - ssl-default-server-curves in the global section, the default for server lines;
//   - the curves option on a bind line;
//   - the curves option on a server or default-server line;
//   - the ecdhe option on a bind line, which takes one curve.
//
// All five call OpenSSL's SSL_CTX_set1_curves_list, which also sets the TLS 1.3
// groups. A list without X25519MLKEM768 therefore turns post-quantum key exchange
// off. The server-side settings (bind) affect clients. The client-side settings
// (server, default-server, ssl-default-server-curves) affect HAProxy's own TLS
// connections to backends.
//
// When a bind line has curves, or the config sets ssl-default-bind-curves, HAProxy
// ignores ecdhe. pqfix reports ecdhe only when neither is present in the same file.
//
// Which files pqfix reads: *.cfg, haproxy*.conf, any file under a directory named
// haproxy, and the same names with a .j2, .tmpl or .template suffix. Many tools use
// .cfg, so a file counts as HAProxy config only if a line starts with bind,
// ssl-default-bind-curves, ssl-default-server-curves, ssl-default-bind-options,
// ssl-default-server-options, frontend, backend or listen.
package haproxy

import (
	"bytes"
	"path"
	"strings"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

// PQGroup is the OpenSSL name of the hybrid post-quantum group.
const PQGroup = "X25519MLKEM768"

const requires = "OpenSSL 3.5 or later"

// templateSuffixes are stripped from a file name before the name checks.
var templateSuffixes = []string{".j2", ".tmpl", ".template"}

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

// candidate reports whether a file name looks like HAProxy config.
func candidate(rel string) bool {
	name := strings.ToLower(path.Base(rel))
	for _, s := range templateSuffixes {
		if n, ok := strings.CutSuffix(name, s); ok {
			name = n
			break
		}
	}
	if strings.HasSuffix(name, ".cfg") {
		return true
	}
	if strings.HasPrefix(name, "haproxy") && strings.HasSuffix(name, ".conf") {
		return true
	}
	for _, dir := range strings.Split(path.Dir(rel), "/") {
		if strings.EqualFold(dir, "haproxy") {
			return true
		}
	}
	return false
}

// place says where a curve list sits and what it controls.
type place struct {
	// global is set for ssl-default-*-curves lines.
	global bool
	// subject names the list, starting with a capital letter.
	subject string
	// effect says what a list without the PQ group blocks.
	effect string
}

var (
	globalBind = place{
		true,
		"The ssl-default-bind-curves list",
		"bind lines without their own curves cannot offer post-quantum key exchange to clients",
	}
	globalServer = place{
		true,
		"The ssl-default-server-curves list for backend connections",
		"HAProxy cannot use post-quantum key exchange when it connects to backend servers over TLS",
	}
	bindLine = place{
		false,
		"The curves list on this bind line",
		"clients cannot use post-quantum key exchange with this frontend",
	}
	serverLine = place{
		false,
		"The curves list for this backend server",
		"HAProxy cannot use post-quantum key exchange when it connects to this server",
	}
	defaultServerLine = place{
		false,
		"The default-server curves list for backend connections",
		"HAProxy cannot use post-quantum key exchange when it connects to these servers",
	}
)

// line is one parsed config line.
type line struct {
	no   int    // 1-based
	text string // without line ending
	toks []token
}

func scanFile(rel, src string) []finding.Finding {
	var lines []line
	isHAProxy := false
	globalBindCurves := false
	// globalBindMinMax and globalServerMinMax say ssl-default-*-options set a
	// minimum or maximum version, so HAProxy ignores no-tlsv13 on the lines
	// that inherit them.
	globalBindMinMax, globalServerMinMax := false, false
	for i, text := range strings.Split(src, "\n") {
		text = strings.TrimSuffix(text, "\r")
		toks := tokenize(text)
		if len(toks) == 0 {
			continue
		}
		l := line{no: i + 1, text: text, toks: toks}
		lines = append(lines, l)
		switch toks[0].raw(text) {
		case "bind", "ssl-default-server-curves":
			isHAProxy = true
		case "ssl-default-bind-curves":
			isHAProxy = true
			globalBindCurves = true
		case "ssl-default-bind-options":
			isHAProxy = true
			globalBindMinMax = globalBindMinMax || setsMinMax(l)
		case "ssl-default-server-options":
			isHAProxy = true
			globalServerMinMax = globalServerMinMax || setsMinMax(l)
		case "frontend", "backend", "listen":
			if len(toks) >= 2 && toks[1].raw(text) != "=" {
				isHAProxy = true
			}
		}
	}
	if !isHAProxy {
		return nil
	}

	var out []finding.Finding
	for _, l := range lines {
		kw := l.toks[0].raw(l.text)
		switch kw {
		case "ssl-default-bind-curves", "ssl-default-server-curves":
			if len(l.toks) < 2 {
				continue
			}
			p := globalBind
			if kw == "ssl-default-server-curves" {
				p = globalServer
			}
			if f, ok := curvesFinding(rel, l, 1, p); ok {
				out = append(out, f)
			}
		case "ssl-default-bind-options":
			if f, ok := versionFinding(rel, l, globalBindVersion, false, true); ok {
				out = append(out, f)
			}
		case "ssl-default-server-options":
			if f, ok := versionFinding(rel, l, globalServerVersion, false, true); ok {
				out = append(out, f)
			}
		}
		switch kw {
		case "bind":
			if f, ok := versionFinding(rel, l, bindVersion, globalBindMinMax, false); ok {
				out = append(out, f)
			}
			if i := optionValue(l, "curves"); i > 0 {
				if f, ok := curvesFinding(rel, l, i, bindLine); ok {
					out = append(out, f)
				}
			} else if i := optionValue(l, "ecdhe"); i > 0 && !globalBindCurves {
				if f, ok := ecdheFinding(rel, l, i); ok {
					out = append(out, f)
				}
			}
		case "server", "default-server":
			p, vs := serverLine, serverVersion
			if kw == "default-server" {
				p, vs = defaultServerLine, defaultServerVersion
			}
			if f, ok := versionFinding(rel, l, vs, globalServerMinMax, false); ok {
				out = append(out, f)
			}
			if i := optionValue(l, "curves"); i > 0 {
				if f, ok := curvesFinding(rel, l, i, p); ok {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

// optionValue returns the index of the token after the last option named
// name, or 0 if the line has none. HAProxy keeps the last value it parses.
func optionValue(l line, name string) int {
	for j := len(l.toks) - 2; j >= 1; j-- {
		if l.toks[j].raw(l.text) == name {
			return j + 1
		}
	}
	return 0
}

// value is a curve list's position in its line.
type value struct {
	start, end int // the text HAProxy reads, inside any quotes
	odd        bool
}

// valueAt returns the value starting at token i. A value wrapped in one pair
// of quotes is read inside the quotes. A template expression such as
// "{{ curves }}" runs to its closing marker even across spaces.
func valueAt(l line, i int) value {
	t := l.toks[i]
	v := value{start: t.start, end: t.end}
	raw := t.raw(l.text)
	if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'') && raw[len(raw)-1] == raw[0] &&
		strings.Count(raw, raw[:1]) == 2 {
		v.start++
		v.end--
	}
	for _, pair := range [][2]string{{"{{", "}}"}, {"<%", "%>"}} {
		if !strings.Contains(raw, pair[0]) || strings.Contains(raw, pair[1]) {
			continue
		}
		for j := i + 1; j < len(l.toks); j++ {
			if strings.Contains(l.toks[j].raw(l.text), pair[1]) {
				v.end = l.toks[j].end
				break
			}
		}
	}
	inner := l.text[v.start:v.end]
	v.odd = strings.ContainsAny(inner, "\"'\\")
	return v
}

func placeholder(s string) bool {
	return strings.Contains(s, "$") || strings.Contains(s, "{{") || strings.Contains(s, "<%")
}

func hasPQ(s string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(PQGroup))
}

func curvesFinding(rel string, l line, i int, p place) (finding.Finding, bool) {
	v := valueAt(l, i)
	cur := l.text[v.start:v.end]
	if hasPQ(cur) {
		return finding.Finding{}, false
	}
	f := finding.Finding{
		File:    rel,
		Line:    l.no,
		Rule:    finding.RuleHAProxyCurves,
		Current: cur,
	}
	switch {
	case placeholder(cur):
		f.Status = finding.Unresolved
		f.Reason = p.subject + " comes from a variable or template, so pqfix cannot check or rewrite it."
	case v.odd:
		f.Status = finding.Unresolved
		f.Reason = p.subject + " uses quotes or escapes that pqfix cannot rewrite safely, and it leaves out " + PQGroup + "."
	default:
		f.Status = finding.Fixable
		f.Proposed = PQGroup + ":" + cur
		f.Reason = p.subject + " leaves out " + PQGroup + ", so " + p.effect + "."
		f.Requires = requires
		f.Fix = &finding.Fix{
			Old: l.text,
			New: l.text[:v.start] + PQGroup + ":" + l.text[v.start:],
		}
		f.Safe, f.SafeProposed = safeFix(l, p)
	}
	return f, true
}

// safeFix drops a curve list so OpenSSL's default groups apply. With no
// curves setting HAProxy never calls SSL_CTX_set1_curves_list, and OpenSSL
// 3.5 or later puts X25519MLKEM768 first while older versions keep working.
// (An AWS-LC build in FIPS mode is the exception: it sets P-256:P-384:P-521.)
//
// A global line is commented out, so the line count stays the same. On a
// bind, server or default-server line the curves option and its value are
// removed with the one space or tab before them. A bind line also loses its
// ecdhe option, because HAProxy would obey ecdhe once curves is gone.
//
// A line without its own curves inherits ssl-default-*-curves, and a server
// line inherits default-server. If those lists are old too, they carry their
// own findings.
func safeFix(l line, p place) (*finding.Fix, string) {
	if p.global {
		at := l.toks[0].start
		return &finding.Fix{Old: l.text, New: l.text[:at] + "# " + l.text[at:]}, "(commented out)"
	}
	drop := map[string]bool{"curves": true}
	if p == bindLine {
		drop["ecdhe"] = true
	}
	text := l.text
	// Walk right to left so earlier offsets stay valid.
	for j := len(l.toks) - 2; j >= 1; j-- {
		if drop[l.toks[j].raw(l.text)] {
			text = text[:l.toks[j].start-1] + text[l.toks[j+1].end:]
		}
	}
	return &finding.Fix{Old: l.text, New: text}, "(removed)"
}

// ecdheFinding reports a bind line's ecdhe option. ecdhe names one curve, so
// the fix changes the option name as well as the value. pqfix leaves that to
// the user.
func ecdheFinding(rel string, l line, i int) (finding.Finding, bool) {
	v := valueAt(l, i)
	cur := l.text[v.start:v.end]
	if hasPQ(cur) {
		return finding.Finding{}, false
	}
	return finding.Finding{
		File:     rel,
		Line:     l.no,
		Rule:     finding.RuleHAProxyCurves,
		Status:   finding.Unresolved,
		Current:  cur,
		Reason:   "The ecdhe option limits this bind line to one curve, so replace \"ecdhe " + cur + "\" with \"curves " + PQGroup + ":" + cur + "\".",
		Requires: requires,
	}, true
}

// token is a word's byte range in its line, quotes included.
type token struct{ start, end int }

func (t token) raw(s string) string { return s[t.start:t.end] }

// tokenize splits a line the way HAProxy does: spaces and tabs separate
// words, single and double quotes group them, a backslash escapes the next
// character, and an unquoted # starts a comment.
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
		var sq, dq bool
	word:
		for i < len(s) {
			c = s[i]
			switch {
			case !sq && !dq && (c == ' ' || c == '\t' || c == '#'):
				break word
			case c == '\\' && !sq && i+1 < len(s):
				i += 2
				continue
			case c == '\'' && !dq:
				sq = !sq
			case c == '"' && !sq:
				dq = !dq
			}
			i++
		}
		toks = append(toks, token{start, i})
	}
	return toks
}
