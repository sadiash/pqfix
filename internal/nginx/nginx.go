// Package nginx finds settings in nginx configs that block post-quantum key
// exchange: ssl_ecdh_curve lines that leave out the post-quantum group, and
// ssl_protocols lines that leave out TLS 1.3, the only version that has it.
package nginx

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

// PQGroup is the OpenSSL name of the hybrid post-quantum group.
const PQGroup = "X25519MLKEM768"

// requires is the runtime a fix needs: OpenSSL knows X25519MLKEM768 from 3.5.
// Both rules use it. TLS 1.3 alone needs only OpenSSL 1.1.1, but adding it
// brings post-quantum key exchange only from OpenSSL 3.5, with or without an
// ssl_ecdh_curve line.
const requires = "OpenSSL 3.5 or later"

// tls13 is nginx's name for TLS 1.3 in ssl_protocols.
const tls13 = "TLSv1.3"

// templateExts are suffixes a template engine adds to a config file name.
// pqfix strips one of them before it checks the name. A literal value in a
// template is still fixable, because the literal is what gets rendered.
var templateExts = []string{".template", ".tmpl", ".tpl", ".j2", ".jinja", ".jinja2", ".erb", ".gotmpl"}

// configDirs are directory names that hold nginx config. Any file below one
// of them is a candidate, whatever its name, unless it is a document.
var configDirs = map[string]bool{
	"nginx":           true,
	"conf.d":          true,
	"sites-available": true,
	"sites-enabled":   true,
	"snippets":        true,
	"http.d":          true, // Alpine's nginx package
}

// docExts are documents that may quote a config but are not one.
var docExts = map[string]bool{
	".md": true, ".markdown": true, ".rst": true, ".adoc": true, ".txt": true, ".html": true, ".htm": true,
}

// looksLikeConfig reports whether a repo-relative path names an nginx config.
// It matches:
//   - names ending in .conf or .nginx, with or without one template suffix
//     from templateExts (site.conf, site.conf.template, site.conf.j2, ...);
//   - names starting with nginx.conf (nginx.conf, nginx.conf.default, ...);
//   - any file, except documents, below a directory named in configDirs.
//
// Files with other names are scanned only when an included line reaches them.
func looksLikeConfig(rel string) bool {
	base := path.Base(rel)
	if strings.HasPrefix(base, "nginx.conf") {
		return true
	}
	name := base
	for _, ext := range templateExts {
		if s, ok := strings.CutSuffix(name, ext); ok {
			name = s
			break
		}
	}
	if strings.HasSuffix(name, ".conf") || strings.HasSuffix(name, ".nginx") {
		return true
	}
	if docExts[strings.ToLower(path.Ext(base))] {
		return false
	}
	for _, dir := range strings.Split(path.Dir(rel), "/") {
		if configDirs[dir] {
			return true
		}
	}
	return false
}

// Scan reports each ssl_ecdh_curve directive that leaves out X25519MLKEM768
// and each ssl_protocols directive that leaves out TLSv1.3. It reads every file whose name looks like nginx config, then follows
// include lines to reach files with other names. It reads each file once.
func Scan(r *repo.Repo) ([]finding.Finding, error) {
	s := &scanner{r: r, files: map[string]bool{}, seen: map[string]bool{}}
	for _, f := range r.Files {
		s.files[f] = true
	}
	// Visit nginx.conf files first. Their directory is the conf prefix that
	// nginx resolves relative includes against, and the include chain they
	// start carries it along.
	for _, mainFirst := range []bool{true, false} {
		for _, f := range r.Files {
			if strings.HasPrefix(path.Base(f), "nginx.conf") != mainFirst || !looksLikeConfig(f) {
				continue
			}
			if err := s.visit(f, path.Dir(f)); err != nil {
				return nil, err
			}
		}
	}
	finding.Sort(s.out)
	return s.out, nil
}

type scanner struct {
	r     *repo.Repo
	files map[string]bool // r.Files as a set
	seen  map[string]bool // files already scanned; guards include loops
	out   []finding.Finding
}

// visit scans one file and then the files it includes. confDir is the
// directory of the nginx.conf (or other top file) that started the chain.
func (s *scanner) visit(rel, confDir string) error {
	if s.seen[rel] {
		return nil
	}
	s.seen[rel] = true
	data, err := s.r.Read(rel)
	if err != nil {
		return nil // unreadable: skip it, like the other rules
	}
	var includes []string
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		// nginx rejects a repeated directive in one block, and a Fix
		// replaces the whole line, so each rule reports once per line.
		reported := map[string]bool{}
		for _, st := range lexLine(line, i == 0) {
			switch st.name {
			case "ssl_ecdh_curve", "ssl_protocols":
				if reported[st.name] {
					continue
				}
				check := checkCurve
				if st.name == "ssl_protocols" {
					check = checkProtocols
				}
				if f, ok := check(rel, i+1, line, st); ok {
					s.out = append(s.out, f)
					reported[st.name] = true
				}
			case "include":
				includes = append(includes, s.resolve(st.value(line), path.Dir(rel), confDir)...)
			}
		}
	}
	for _, inc := range includes {
		if err := s.visit(inc, confDir); err != nil {
			return err
		}
	}
	return nil
}

// resolve returns the repo files an include argument names. It tries the
// including file's directory, then the conf prefix, then the repo root, and
// uses the first that matches anything. Absolute paths, templated paths and
// paths that leave the repo give nothing.
func (s *scanner) resolve(arg, fromDir, confDir string) []string {
	if arg == "" || strings.HasPrefix(arg, "/") || filepath.IsAbs(arg) || placeholder(arg) {
		return nil
	}
	tried := map[string]bool{}
	for _, base := range []string{fromDir, confDir, "."} {
		p := path.Join(base, arg)
		if tried[p] || !s.r.Inside(filepath.FromSlash(p)) {
			continue
		}
		tried[p] = true
		var got []string
		if strings.ContainsAny(p, "*?[") {
			matches, err := filepath.Glob(s.r.Abs(p))
			if err != nil {
				continue
			}
			for _, m := range matches {
				rel, err := filepath.Rel(s.r.Root, m)
				if err != nil {
					continue
				}
				if rel = filepath.ToSlash(rel); s.files[rel] {
					got = append(got, rel)
				}
			}
		} else if s.files[p] {
			got = append(got, p)
		}
		if len(got) > 0 {
			return got
		}
	}
	return nil
}

// checkCurve turns one ssl_ecdh_curve directive into a finding, if it
// needs one.
func checkCurve(rel string, lineNo int, line string, st stmt) (finding.Finding, bool) {
	cur := st.value(line)
	if strings.TrimSpace(cur) == "" || hasPQ(cur) {
		return finding.Finding{}, false
	}
	f := finding.Finding{
		File:    rel,
		Line:    lineNo,
		Rule:    finding.RuleNginxECDHCurve,
		Current: cur,
	}
	if placeholder(cur) {
		f.Status = finding.Unresolved
		f.Reason = fmt.Sprintf("ssl_ecdh_curve is set from %s, so pqfix cannot tell whether it includes %s.", cur, PQGroup)
		return f, true
	}
	f.Status = finding.Fixable
	f.Proposed = PQGroup + ":" + cur
	f.Reason = fmt.Sprintf("ssl_ecdh_curve sets %s, which leaves out %s.", cur, PQGroup)
	f.Requires = requires
	f.Fix = &finding.Fix{Old: line, New: line[:st.vs] + f.Proposed + line[st.ve:]}
	// OpenSSL before 3.5 rejects the name X25519MLKEM768, even with "?", and
	// nginx then refuses to start. "auto" is nginx's own default: it uses
	// OpenSSL's default groups, which put X25519MLKEM768 first from 3.5 and
	// still work before it. Quotes stay, since "auto" in quotes is valid.
	f.SafeProposed = "auto"
	f.Safe = &finding.Fix{Old: line, New: line[:st.vs] + f.SafeProposed + line[st.ve:]}
	return f, true
}

// checkProtocols turns one ssl_protocols directive into a finding if its
// list leaves out TLSv1.3. A list that has TLSv1.3 next to older versions
// gets no finding: dropping old versions is not pqfix's job.
func checkProtocols(rel string, lineNo int, line string, st stmt) (finding.Finding, bool) {
	if st.vs < 0 {
		return finding.Finding{}, false
	}
	cur := line[st.as:st.ae]
	for _, p := range strings.Fields(cur) {
		// nginx compares protocol names without regard to case.
		if strings.EqualFold(strings.Trim(p, `"'`), tls13) {
			return finding.Finding{}, false
		}
	}
	f := finding.Finding{
		File:    rel,
		Line:    lineNo,
		Rule:    finding.RuleNginxProtocols,
		Current: cur,
	}
	if placeholder(cur) {
		f.Status = finding.Unresolved
		f.Reason = fmt.Sprintf("ssl_protocols is set from %s, so pqfix cannot tell whether it allows %s.", cur, tls13)
		return f, true
	}
	f.Status = finding.Fixable
	f.Proposed = cur + " " + tls13
	f.Reason = fmt.Sprintf("ssl_protocols allows only %s, and post-quantum key exchange needs TLS 1.3.", cur)
	f.Requires = requires
	f.Fix = &finding.Fix{Old: line, New: line[:st.ae] + " " + tls13 + line[st.ae:]}
	return f, true
}

// hasPQ reports whether a group list already names X25519MLKEM768, or
// defers to OpenSSL's default list, which includes it from OpenSSL 3.5.
// Groups are split on ":" and on "/" (OpenSSL 3.5 tuples), and the "?", "*"
// and "-" prefixes are ignored. Naming the group with "-" removes it, but
// adding it in front would not undo that, so such a list gets no finding.
func hasPQ(v string) bool {
	if strings.EqualFold(strings.TrimSpace(v), "auto") {
		return true
	}
	for _, g := range strings.FieldsFunc(v, func(r rune) bool { return r == ':' || r == '/' }) {
		g = strings.TrimLeft(strings.TrimSpace(g), "?*-")
		if strings.EqualFold(g, PQGroup) || strings.EqualFold(g, "DEFAULT") {
			return true
		}
	}
	return false
}

var atVar = regexp.MustCompile(`@[A-Za-z_][A-Za-z0-9_]*@`)

// placeholder reports whether a value is filled in later: an nginx or
// envsubst variable ($x, ${X}), a Go, Jinja or Helm template ({{ }}), ERB
// (<% %>), or an autoconf-style @VAR@.
func placeholder(v string) bool {
	return strings.Contains(v, "$") || strings.Contains(v, "{{") || strings.Contains(v, "{%") ||
		strings.Contains(v, "<%") || atVar.MatchString(v)
}

// stmt is one directive found on a line. vs and ve bound its first argument
// in the line, inside the quotes if it is quoted. as and ae bound all its
// arguments on this line, quotes included, with no space at either end.
// vs < 0 means no argument on this line.
type stmt struct {
	name   string
	vs, ve int
	as, ae int
}

func (st stmt) value(line string) string {
	if st.vs < 0 {
		return ""
	}
	return line[st.vs:st.ve]
}

// lexLine splits one line into the directives that start on it. It stops at
// a "#" that begins a token, since the rest of the line is a comment.
// Template markers ({{ }}, ${ }, {% %}, <% %>) count as part of a token, so
// their braces are not read as nginx blocks. A directive whose value starts
// on a later line is not seen; the parser is line-based.
func lexLine(line string, first bool) []stmt {
	var out []stmt
	i, n := 0, len(line)
	if first {
		i = len(line) - len(strings.TrimPrefix(line, "\uFEFF"))
	}
	for i < n {
		c := line[i]
		switch {
		case isSpace(c) || c == ';' || c == '{' || c == '}':
			if end := skipTemplate(line, i); end > i {
				i = end
			} else {
				i++
			}
			continue
		case c == '#':
			return out
		case c == '"' || c == '\'':
			i = skipStatement(line, skipQuoted(line, i))
			continue
		}
		start := i
		for i < n && !isSpace(line[i]) && !strings.ContainsRune(";{}\"'", rune(line[i])) {
			i++
		}
		st := stmt{name: line[start:i], vs: -1}
		if st.name != "ssl_ecdh_curve" && st.name != "ssl_protocols" && st.name != "include" {
			i = skipStatement(line, i)
			continue
		}
		for i < n && isSpace(line[i]) {
			i++
		}
		if i >= n || line[i] == '#' || line[i] == ';' {
			out = append(out, st)
			continue
		}
		st.as = i
		if q := line[i]; q == '"' || q == '\'' {
			end := skipQuoted(line, i)
			st.vs, st.ve = i+1, end
			if end > i+1 && end <= n && line[end-1] == q {
				st.ve = end - 1
			}
			i = skipStatement(line, end)
			st.ae = i
			for st.ae > st.as && isSpace(line[st.ae-1]) {
				st.ae--
			}
		} else {
			st.vs = i
			for i < n {
				if end := skipTemplate(line, i); end > i {
					i = end
					continue
				}
				c := line[i]
				if c == ';' || c == '{' || c == '}' || (c == '#' && isSpace(line[i-1])) {
					break
				}
				i++
			}
			st.ve = i
			for st.ve > st.vs && isSpace(line[st.ve-1]) {
				st.ve--
			}
			st.ae = st.ve
		}
		out = append(out, st)
	}
	return out
}

// skipStatement moves past the rest of a directive's arguments and stops
// at the ";", "{" or "}" that ends it, or at a "#" comment.
func skipStatement(line string, i int) int {
	n := len(line)
	for i < n {
		if end := skipTemplate(line, i); end > i {
			i = end
			continue
		}
		c := line[i]
		switch {
		case c == ';' || c == '{' || c == '}':
			return i
		case c == '#' && (i == 0 || isSpace(line[i-1])):
			return i
		case c == '"' || c == '\'':
			i = skipQuoted(line, i)
		default:
			i++
		}
	}
	return i
}

// skipQuoted returns the index just past the quoted string that starts at
// i, or the end of the line if the quote is not closed. A backslash escapes
// the next byte, as in nginx.
func skipQuoted(line string, i int) int {
	q := line[i]
	for j := i + 1; j < len(line); j++ {
		switch line[j] {
		case '\\':
			j++
		case q:
			return j + 1
		}
	}
	return len(line)
}

// templateMarks pairs each template opener with its closer.
var templateMarks = [][2]string{{"{{", "}}"}, {"${", "}"}, {"{%", "%}"}, {"<%", "%>"}}

// skipTemplate returns the index just past a template marker that starts at
// i, or i if none does. An unclosed marker runs to the end of the line.
func skipTemplate(line string, i int) int {
	for _, m := range templateMarks {
		if strings.HasPrefix(line[i:], m[0]) {
			if j := strings.Index(line[i+len(m[0]):], m[1]); j >= 0 {
				return i + len(m[0]) + j + len(m[1])
			}
			return len(line)
		}
	}
	return i
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v'
}
