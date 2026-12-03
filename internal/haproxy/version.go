package haproxy

import (
	"sort"
	"strings"

	"github.com/sadiash/pqfix/internal/finding"
)

// TLS version options, from the HAProxy 3.2 manual and cfgparse-ssl.c.
//
//   - ssl-max-ver <v> sets the highest version. Below TLSv1.3 it blocks TLS 1.3.
//   - ssl-min-ver <v> sets the lowest version. It never blocks TLS 1.3.
//   - force-<v> sets both the lowest and the highest version to <v>.
//   - no-tlsv13 turns TLS 1.3 off. HAProxy ignores every no-* option, with a
//     warning, when the same bind or server also has ssl-min-ver, ssl-max-ver
//     or force-*, set on its own line or inherited from ssl-default-*-options.
//
// Later options on a line override earlier ones. These options appear on bind,
// server and default-server lines, and in ssl-default-bind-options and
// ssl-default-server-options in the global section.
//
// The fix sets ssl-max-ver to TLSv1.3, removes no-tlsv13, and turns force-<v>
// into ssl-min-ver <v>. That keeps the clients the line already served and adds
// TLS 1.3.

// versions maps HAProxy's version names to their order. Names are case-sensitive.
var versions = map[string]int{"SSLv3": 0, "TLSv1.0": 1, "TLSv1.1": 2, "TLSv1.2": 3, "TLSv1.3": 4}

const tls13 = 4

var forceVersions = map[string]string{
	"force-sslv3":  "SSLv3",
	"force-tlsv10": "TLSv1.0",
	"force-tlsv11": "TLSv1.1",
	"force-tlsv12": "TLSv1.2",
	"force-tlsv13": "TLSv1.3",
}

var (
	bindVersion          = "The TLS version options on this bind line"
	serverVersion        = "The TLS version options for this backend server"
	defaultServerVersion = "The default-server TLS version options for backend connections"
	globalBindVersion    = "The ssl-default-bind-options TLS versions"
	globalServerVersion  = "The ssl-default-server-options TLS versions for backend connections"
)

// setsMinMax reports whether a line sets ssl-min-ver, ssl-max-ver or force-*.
// Lines that inherit from it ignore their own no-* options.
func setsMinMax(l line) bool {
	for _, t := range l.toks[1:] {
		raw := t.raw(l.text)
		if raw == "ssl-min-ver" || raw == "ssl-max-ver" || forceVersions[raw] != "" {
			return true
		}
	}
	return false
}

// skipTo returns the index of the last token that starts before end, so a
// template expression that spans several words is read once.
func skipTo(l line, j, end int) int {
	for j+1 < len(l.toks) && l.toks[j+1].start < end {
		j++
	}
	return j
}

// edit replaces text[start:end] with repl.
type edit struct {
	start, end int
	repl       string
}

// versionFinding checks a line's TLS version options. inherits says the line
// gets a minimum or maximum version from ssl-default-*-options. allOptions
// says every word after the keyword is an option, as in ssl-default-*-options,
// so a template word there may hide a version option.
func versionFinding(rel string, l line, subject string, inherits, allOptions bool) (finding.Finding, bool) {
	var (
		edits      []edit
		cur, prop  []string
		unresolved []string
		noTLS13    []token
		minMaxSet  bool
		max        = -1
	)
	for j := 1; j < len(l.toks); j++ {
		t := l.toks[j]
		raw := t.raw(l.text)
		switch {
		case raw == "ssl-min-ver" || raw == "ssl-max-ver":
			if j+1 >= len(l.toks) {
				continue
			}
			j++
			v := valueAt(l, j)
			val := l.text[v.start:v.end]
			if placeholder(val) {
				if raw == "ssl-max-ver" {
					unresolved = append(unresolved, raw+" "+val)
				}
				j = skipTo(l, j, v.end)
				continue
			}
			n, ok := versions[val]
			if !ok {
				continue // HAProxy refuses to start
			}
			minMaxSet = true
			if raw == "ssl-min-ver" {
				continue
			}
			max = n
			if n < tls13 {
				edits = append(edits, edit{v.start, v.end, "TLSv1.3"})
				cur = append(cur, raw+" "+val)
				prop = append(prop, raw+" TLSv1.3")
			}
		case forceVersions[raw] != "":
			v := forceVersions[raw]
			minMaxSet = true
			max = versions[v]
			if max < tls13 {
				edits = append(edits, edit{t.start, t.end, "ssl-min-ver " + v})
				cur = append(cur, raw)
				prop = append(prop, "ssl-min-ver "+v)
			}
		case raw == "no-tlsv13":
			noTLS13 = append(noTLS13, t)
		case allOptions && placeholder(raw):
			v := valueAt(l, j)
			unresolved = append(unresolved, l.text[v.start:v.end])
			j = skipTo(l, j, v.end)
		}
	}

	f := finding.Finding{File: rel, Line: l.no, Rule: finding.RuleHAProxyTLSVersion}
	if len(unresolved) > 0 {
		f.Status = finding.Unresolved
		f.Current = strings.Join(unresolved, " ")
		f.Reason = subject + " come from a variable or template, so pqfix cannot tell whether they allow TLS 1.3."
		return f, true
	}
	capped := max >= 0 && max < tls13
	noTLS13Counts := len(noTLS13) > 0 && !minMaxSet && !inherits
	if !capped && !noTLS13Counts {
		return finding.Finding{}, false
	}
	// A capped line may also carry an ignored no-tlsv13. Remove it too, so the
	// line no longer reads as if TLS 1.3 were off.
	for _, t := range noTLS13 {
		// Remove the word and the one space or tab before it.
		edits = append(edits, edit{t.start - 1, t.end, ""})
		cur = append(cur, "no-tlsv13")
	}
	sort.Slice(edits, func(a, b int) bool { return edits[a].start > edits[b].start })
	text := l.text
	for _, e := range edits {
		text = text[:e.start] + e.repl + text[e.end:]
	}
	f.Status = finding.Fixable
	f.Current = strings.Join(cur, " ")
	f.Proposed = strings.Join(prop, " ")
	if f.Proposed == "" {
		f.Proposed = "(none)"
	}
	f.Reason = subject + " rule out TLS 1.3, which post-quantum key exchange needs."
	f.Requires = requires
	f.Fix = &finding.Fix{Old: l.text, New: text}
	return f, true
}
