// Package gotls finds tls.Config values in Go source whose CurvePreferences leave
// out the post-quantum group or whose MaxVersion is below TLS 1.3, GODEBUG
// settings that turn the group off, and go.mod files whose go directive is
// below 1.24.
package gotls

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

// PQCurve is the Go expression for the hybrid post-quantum group.
const PQCurve = "tls.X25519MLKEM768"

// pqCurveName is PQCurve without the package name.
const pqCurveName = "X25519MLKEM768"

// requires is the runtime every Go fix needs.
const requires = "Go 1.24 or later"

// pqNames are the crypto/tls CurveIDs that give post-quantum key exchange,
// from src/crypto/tls/common.go on Go master (isPQKeyExchange).
var pqNames = map[string]bool{
	"X25519MLKEM768":     true,
	"SecP256r1MLKEM768":  true,
	"SecP384r1MLKEM1024": true,
	"MLKEM1024":          true,
}

// pqValues are the code points of pqNames, for lists written as numbers.
var pqValues = map[int64]bool{4588: true, 4587: true, 4589: true, 514: true}

// oldVersions are the crypto/tls version constants below TLS 1.3.
var oldVersions = map[string]bool{
	"VersionTLS12": true,
	"VersionTLS11": true,
	"VersionTLS10": true,
	"VersionSSL30": true,
}

// tls13 is the wire value of TLS 1.3.
const tls13 = 0x0304

// tlsUsers are imports that mark a module as one that speaks TLS.
var tlsUsers = map[string]bool{"crypto/tls": true, "net/http": true}

// Scan reports findings in the repo's files.
func Scan(r *repo.Repo) ([]finding.Finding, error) {
	var out []finding.Finding
	usesTLS := map[string]bool{} // .go file path -> imports crypto/tls or net/http
	var mods []string

	for _, rel := range r.Files {
		switch {
		case path.Base(rel) == "go.mod":
			mods = append(mods, rel)
		case strings.HasSuffix(rel, ".go"):
			if skipGoFile(rel) {
				continue
			}
			src, err := r.Read(rel)
			if err != nil {
				continue
			}
			fs, tls := scanGoFile(rel, src)
			out = append(out, fs...)
			usesTLS[rel] = tls
		}
	}

	modDirs := map[string]bool{}
	for _, m := range mods {
		modDirs[path.Dir(m)] = true
	}
	modUsesTLS := map[string]bool{}
	for f, tls := range usesTLS {
		if !tls {
			continue
		}
		if d, ok := moduleOf(f, modDirs); ok {
			modUsesTLS[d] = true
		}
	}
	for _, m := range mods {
		src, err := r.Read(m)
		if err != nil {
			continue
		}
		out = append(out, scanGoMod(m, src, modUsesTLS[path.Dir(m)])...)
	}

	finding.Sort(out)
	return out, nil
}

// moduleOf returns the directory of the nearest go.mod at or above file.
func moduleOf(file string, modDirs map[string]bool) (string, bool) {
	d := path.Dir(file)
	for {
		if modDirs[d] {
			return d, true
		}
		if d == "." || d == "/" {
			return "", false
		}
		d = path.Dir(d)
	}
}

// scanGoFile reports findings in one Go file. It also says whether the file
// imports crypto/tls or net/http, which the go-version rule needs.
func scanGoFile(rel string, src []byte) ([]finding.Finding, bool) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.ParseComments)
	if f == nil {
		return nil, false
	}
	usesTLS := false
	for _, imp := range f.Imports {
		if p, err := strconv.Unquote(imp.Path.Value); err == nil && tlsUsers[p] {
			usesTLS = true
		}
	}
	if err != nil {
		return nil, usesTLS
	}

	s := &fileScan{rel: rel, src: src, fset: fset, file: f}
	s.goDebug()
	if s.resolveImport() {
		ast.Inspect(f, s.visit)
	}
	return s.out, usesTLS
}

type fileScan struct {
	rel  string
	src  []byte
	fset *token.FileSet
	file *ast.File
	// names are the identifiers crypto/tls is imported as.
	names map[string]bool
	// dot is true when crypto/tls is dot-imported.
	dot bool
	out []finding.Finding
}

// resolveImport records how the file imports crypto/tls. It returns false
// if the file does not import it under a usable name.
func (s *fileScan) resolveImport() bool {
	s.names = map[string]bool{}
	for _, imp := range s.file.Imports {
		if p, err := strconv.Unquote(imp.Path.Value); err != nil || p != "crypto/tls" {
			continue
		}
		switch {
		case imp.Name == nil:
			s.names["tls"] = true
		case imp.Name.Name == ".":
			s.dot = true
		case imp.Name.Name != "_":
			s.names[imp.Name.Name] = true
		}
	}
	return s.dot || len(s.names) > 0
}

// tlsName returns the exported name if e refers to crypto/tls.<name>.
func (s *fileScan) tlsName(e ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok && s.names[id.Name] {
			return e.Sel.Name, true
		}
	case *ast.Ident:
		if s.dot && e.IsExported() {
			return e.Name, true
		}
	}
	return "", false
}

// qualifier returns the package prefix used in e, such as "tls." or "".
func qualifier(e ast.Expr) string {
	if sel, ok := e.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok {
			return id.Name + "."
		}
	}
	return ""
}

func (s *fileScan) visit(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.CompositeLit:
		if name, ok := s.tlsName(n.Type); !ok || name != "Config" {
			return true
		}
		for _, el := range n.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			switch key.Name {
			case "CurvePreferences":
				s.check(kv.Value, true)
			case "MaxVersion":
				s.checkMaxVersion(kv.Value, true)
			}
		}
	case *ast.AssignStmt:
		if n.Tok != token.ASSIGN || len(n.Lhs) != len(n.Rhs) {
			return true
		}
		for i, lhs := range n.Lhs {
			sel, ok := lhs.(*ast.SelectorExpr)
			if !ok {
				continue
			}
			switch sel.Sel.Name {
			case "CurvePreferences":
				s.check(n.Rhs[i], false)
			case "MaxVersion":
				s.checkMaxVersion(n.Rhs[i], false)
			}
		}
	}
	return true
}

// curveSlice returns the element type expression if lit is []tls.CurveID{...}.
func (s *fileScan) curveSlice(lit *ast.CompositeLit) (ast.Expr, bool) {
	arr, ok := lit.Type.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return nil, false
	}
	if name, ok := s.tlsName(arr.Elt); ok && name == "CurveID" {
		return arr.Elt, true
	}
	return nil, false
}

// check reports a CurvePreferences value. inConfig is true for a field in a
// tls.Config literal; an assignment's target type is unknown, so a literal
// of some other type there is not ours and gives no finding.
func (s *fileScan) check(v ast.Expr, inConfig bool) {
	if id, ok := v.(*ast.Ident); ok && id.Name == "nil" {
		return // Go's defaults
	}
	lit, ok := v.(*ast.CompositeLit)
	if !ok {
		s.unresolved(v)
		return
	}
	elt, ok := s.curveSlice(lit)
	if !ok {
		if inConfig {
			s.unresolved(v)
		}
		return
	}
	if len(lit.Elts) == 0 {
		return // an empty list means Go's defaults
	}
	for _, e := range lit.Elts {
		pq, ok := s.constCurve(e)
		if !ok {
			s.unresolved(v)
			return
		}
		if pq {
			return
		}
	}
	s.fixable(lit, qualifier(elt)+pqCurveName)
}

// constCurve reports whether e is a constant CurveID and whether it is a
// post-quantum one.
func (s *fileScan) constCurve(e ast.Expr) (pq, ok bool) {
	if lit, isLit := e.(*ast.BasicLit); isLit && lit.Kind == token.INT {
		n, err := strconv.ParseInt(lit.Value, 0, 64)
		return err == nil && pqValues[n], err == nil
	}
	name, ok := s.tlsName(e)
	if !ok {
		return false, false
	}
	return pqNames[name], true
}

func (s *fileScan) offset(p token.Pos) int { return s.fset.Position(p).Offset }

func (s *fileScan) text(e ast.Expr) string {
	return strings.Join(strings.Fields(string(s.src[s.offset(e.Pos()):s.offset(e.End())])), " ")
}

func (s *fileScan) unresolved(v ast.Expr) {
	s.unresolvedRule(v, finding.RuleGoCurvePreferences,
		"CurvePreferences comes from an expression pqfix cannot read, so check by hand that it includes "+PQCurve+".")
}

func (s *fileScan) unresolvedRule(v ast.Expr, rule, reason string) {
	s.out = append(s.out, finding.Finding{
		File:    s.rel,
		Line:    s.fset.Position(v.Pos()).Line,
		Rule:    rule,
		Status:  finding.Unresolved,
		Current: s.text(v),
		Reason:  reason,
	})
}

// lineEdit replaces src[from:to] with text. It returns the whole line before
// and after, without the line ending, and false if the edit spans lines or
// the patched file no longer parses.
func (s *fileScan) lineEdit(from, to int, text string) (old, repl string, ok bool) {
	if bytes.IndexByte(s.src[from:to], '\n') >= 0 {
		return "", "", false
	}
	start := bytes.LastIndexByte(s.src[:from], '\n') + 1
	end := bytes.IndexByte(s.src[from:], '\n')
	if end < 0 {
		end = len(s.src)
	} else {
		end += from
	}
	old = strings.TrimSuffix(string(s.src[start:end]), "\r")
	repl = old[:from-start] + text + old[to-start:]

	patched := make([]byte, 0, len(s.src)+len(text))
	patched = append(patched, s.src[:from]...)
	patched = append(patched, text...)
	patched = append(patched, s.src[to:]...)
	if _, err := parser.ParseFile(token.NewFileSet(), s.rel, patched, 0); err != nil {
		return "", "", false
	}
	return old, repl, true
}

// checkMaxVersion reports a MaxVersion value below TLS 1.3. inConfig is true
// for a field in a tls.Config literal; in an assignment a literal that is
// not an integer belongs to some other type and gives no finding.
func (s *fileScan) checkMaxVersion(v ast.Expr, inConfig bool) {
	const unresolvedReason = "MaxVersion comes from an expression pqfix cannot read, so check by hand that it allows TLS 1.3."
	qual := ""
	if lit, ok := v.(*ast.BasicLit); ok {
		if lit.Kind != token.INT {
			if inConfig {
				s.unresolvedRule(v, finding.RuleGoMaxVersion, unresolvedReason)
			}
			return
		}
		n, err := strconv.ParseInt(lit.Value, 0, 64)
		if err != nil {
			s.unresolvedRule(v, finding.RuleGoMaxVersion, unresolvedReason)
			return
		}
		if n == 0 || n >= tls13 {
			return // 0 means Go's default maximum, TLS 1.3
		}
		qual = s.importQualifier()
	} else {
		name, ok := s.tlsName(v)
		if !ok || (name != "VersionTLS13" && !oldVersions[name]) {
			s.unresolvedRule(v, finding.RuleGoMaxVersion, unresolvedReason)
			return
		}
		if !oldVersions[name] {
			return
		}
		qual = qualifier(v)
	}

	proposed := qual + "VersionTLS13"
	old, repl, ok := s.lineEdit(s.offset(v.Pos()), s.offset(v.End()), proposed)
	if !ok {
		s.unresolvedRule(v, finding.RuleGoMaxVersion, unresolvedReason)
		return
	}
	s.out = append(s.out, finding.Finding{
		File:     s.rel,
		Line:     s.fset.Position(v.Pos()).Line,
		Rule:     finding.RuleGoMaxVersion,
		Status:   finding.Fixable,
		Current:  s.text(v),
		Proposed: proposed,
		Reason:   "MaxVersion caps connections below TLS 1.3, and post-quantum key exchange exists only in TLS 1.3.",
		Requires: requires,
		Fix:      &finding.Fix{Old: old, New: repl},
	})
}

// importQualifier returns the prefix for a crypto/tls name in this file:
// "tls." for the usual import, the alias for a renamed one, "" for a dot
// import.
func (s *fileScan) importQualifier() string {
	if s.names["tls"] {
		return "tls."
	}
	best := ""
	for n := range s.names {
		if best == "" || n < best {
			best = n
		}
	}
	if best == "" {
		return ""
	}
	return best + "."
}

// fixable inserts pq before the first element of lit, on that element's line.
func (s *fileScan) fixable(lit *ast.CompositeLit, pq string) {
	var cur []string
	for _, e := range lit.Elts {
		cur = append(cur, s.text(e))
	}
	first := lit.Elts[0]
	off := s.offset(first.Pos())
	// The patched file must still parse; if not, do not offer the fix.
	old, repl, ok := s.lineEdit(off, off, pq+", ")
	if !ok {
		s.unresolved(lit)
		return
	}

	s.out = append(s.out, finding.Finding{
		File:     s.rel,
		Line:     s.fset.Position(first.Pos()).Line,
		Rule:     finding.RuleGoCurvePreferences,
		Status:   finding.Fixable,
		Current:  strings.Join(cur, ", "),
		Proposed: strings.Join(append([]string{pq}, cur...), ", "),
		Reason:   "CurvePreferences lists only classical curves, so Go never offers the post-quantum group " + pqCurveName + ".",
		Requires: requires,
		Fix:      &finding.Fix{Old: old, New: repl},
	})
}

// goDebug reports //go:debug directives that turn off X25519MLKEM768.
func (s *fileScan) goDebug() {
	for _, cg := range s.file.Comments {
		for _, c := range cg.List {
			rest, ok := strings.CutPrefix(c.Text, "//go:debug")
			if !ok || (rest != "" && rest[0] != ' ' && rest[0] != '\t') {
				continue
			}
			for _, kv := range debugSettings(rest) {
				if reason, bad := debugDisablesPQ(kv, "The //go:debug directive"); bad {
					s.out = append(s.out, finding.Finding{
						File:    s.rel,
						Line:    s.fset.Position(c.Pos()).Line,
						Rule:    finding.RuleGoCurvePreferences,
						Status:  finding.Unresolved,
						Current: strings.TrimSpace(c.Text),
						Reason:  reason,
					})
				}
			}
		}
	}
}

// debugSettings splits "a=1, b=2" into its key=value pairs.
func debugSettings(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

// debugDisablesPQ reports whether one GODEBUG key=value setting turns off
// X25519MLKEM768, with the reason to show. where names the setting's source.
func debugDisablesPQ(kv, where string) (string, bool) {
	k, v, ok := strings.Cut(kv, "=")
	if !ok {
		return "", false
	}
	switch k {
	case "tlsmlkem":
		if v == "0" {
			return where + " sets tlsmlkem=0, which turns off " + pqCurveName + "; remove it unless a peer cannot handle post-quantum key exchange.", true
		}
	case "default":
		if ver, ok := strings.CutPrefix(v, "go"); ok {
			if below, ok := below124(ver); ok && below {
				return where + " sets default=" + v + ", which keeps the Go " + ver + " behaviour of tlsmlkem=0 and turns off " + pqCurveName + ".", true
			}
		}
	}
	return "", false
}

// below124 parses a Go version such as "1.22", "1.22.3" or "1.24rc1" and
// reports whether it is below 1.24.
func below124(v string) (bool, bool) {
	major, rest, ok := strings.Cut(v, ".")
	if !ok {
		return false, false
	}
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	ma, err1 := strconv.Atoi(major)
	mi, err2 := strconv.Atoi(rest[:end])
	if err1 != nil || err2 != nil {
		return false, false
	}
	return ma < 1 || (ma == 1 && mi < 24), true
}

// scanGoMod reports the go directive when it is below 1.24 and the module
// speaks TLS, and godebug settings that turn off X25519MLKEM768.
func scanGoMod(rel string, src []byte, usesTLS bool) []finding.Finding {
	var out []finding.Finding
	inGodebug := false
	for i, raw := range strings.Split(string(src), "\n") {
		line := raw
		if j := strings.Index(line, "//"); j >= 0 {
			line = line[:j]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var settings []string
		switch {
		case inGodebug:
			if fields[0] == ")" {
				inGodebug = false
				continue
			}
			settings = fields
		case fields[0] == "godebug":
			if len(fields) >= 2 && fields[1] == "(" {
				inGodebug = true
				continue
			}
			settings = fields[1:]
		case fields[0] == "go" && len(fields) == 2:
			below, ok := below124(fields[1])
			if ok && below && usesTLS {
				out = append(out, finding.Finding{
					File:     rel,
					Line:     i + 1,
					Rule:     finding.RuleGoVersion,
					Status:   finding.NeedsUpgrade,
					Current:  fields[1],
					Reason:   fmt.Sprintf("This module targets Go %s, and Go below 1.24 has no %s and leaves post-quantum key exchange out of its defaults.", fields[1], pqCurveName),
					Requires: requires,
				})
			}
		}
		for _, kv := range debugSettings(strings.Join(settings, " ")) {
			if reason, bad := debugDisablesPQ(kv, "The go.mod godebug setting"); bad {
				out = append(out, finding.Finding{
					File:    rel,
					Line:    i + 1,
					Rule:    finding.RuleGoCurvePreferences,
					Status:  finding.Unresolved,
					Current: strings.TrimSpace(strings.TrimSuffix(raw, "\r")),
					Reason:  reason,
				})
			}
		}
	}
	return out
}

// skipGoFile reports whether a .go file is test code: a _test.go file or a
// file under a testdata directory, which the go tool never builds. Tests
// often limit curves on purpose, so findings there are noise.
func skipGoFile(rel string) bool {
	if strings.HasSuffix(rel, "_test.go") {
		return true
	}
	return strings.HasPrefix(rel, "testdata/") || strings.Contains(rel, "/testdata/")
}
