// Package terraform finds AWS load balancer listeners in Terraform files whose ssl_policy
// is not a post-quantum policy.
package terraform

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

// RecommendedPolicy is the AWS policy pqfix writes into ssl_policy when the
// current policy has no post-quantum twin and allows TLS 1.2.
const RecommendedPolicy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"

// RecommendedFIPSPolicy takes the place of RecommendedPolicy for a FIPS
// policy, so the listener stays FIPS. It has the same protocols and TLS 1.2
// ciphers as RecommendedPolicy but leaves out x25519 and ChaCha20.
const RecommendedFIPSPolicy = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09"

// Policies for a TLS 1.3-only listener with no post-quantum twin, so the fix
// does not turn TLS 1.2 back on.
const (
	recommendedTLS13Policy     = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
	recommendedTLS13FIPSPolicy = "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09"
)

// awsDefaultPolicy is the policy AWS gives an HTTPS or TLS listener created
// without ssl_policy through the API, CLI or Terraform.
const awsDefaultPolicy = "ELBSecurityPolicy-2016-08"

// policyPrefix starts every ELB security policy name.
const policyPrefix = "ELBSecurityPolicy-"

// PQPolicies lists the AWS security policies that a listener can use and that
// offer hybrid post-quantum key exchange.
//
// Source, read 2026-12-03:
//   - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
//   - https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html
//
// Both pages list every 2025-09 name. The CNSA 2.0 names appear only on the
// Application Load Balancer page. That page also lists
// ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP3-FIPS-PQ-2026-07, which is left
// out because AWS allows it only for backend connections, not listeners.
var PQPolicies = []string{
	"ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07",
	"ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07",
}

// Replacement is the policy pqfix proposes for a non-PQ policy.
type Replacement struct {
	// To is the post-quantum policy to write.
	To string
	// Drops names what To leaves out that the old policy allowed. It is
	// empty when To allows everything the old policy did.
	Drops string
}

// Replacements maps every non-PQ policy on the AWS pages to the policy pqfix
// proposes for it. Source: the protocol, cipher and key exchange tables on the
// two pages cited at PQPolicies, read 2026-12-03.
//
// A policy maps to its twin when a PQ policy has exactly the same protocols
// and ciphers and every key exchange group the old one had. Clients see no
// change apart from the added post-quantum groups, so Drops is empty.
//
// A policy with no twin maps to RecommendedPolicy, or RecommendedFIPSPolicy
// for a FIPS policy. Every PQ policy needs TLS 1.3, so a TLS 1.2-only policy
// gains TLS 1.3, but no replacement allows a protocol older than the old
// policy's oldest.
var Replacements = map[string]Replacement{
	// Twins.
	"ELBSecurityPolicy-TLS13-1-3-2021-06":                       {"ELBSecurityPolicy-TLS13-1-3-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-2021-06":                       {"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-Res-2021-06":                   {"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06":                  {"ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06":                  {"ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-0-2021-06":                       {"ELBSecurityPolicy-TLS13-1-0-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04":                  {"ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04":                  {"ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04":              {"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04":             {"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04":             {"ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-2023-04":             {"ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04":                  {"ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07":          {"ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07", ""},
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07":          {"ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07", ""},
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07": {"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP2-FIPS-2023-07": {"ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP3-FIPS-2023-07": {"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09", ""},
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07": {"ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09", ""},

	// No twin.
	"ELBSecurityPolicy-2015-05":                             {RecommendedPolicy, "TLS 1.0, TLS 1.1 and older ciphers"},
	"ELBSecurityPolicy-2016-08":                             {RecommendedPolicy, "TLS 1.0, TLS 1.1 and older ciphers"},
	"ELBSecurityPolicy-FS-2018-06":                          {RecommendedPolicy, "TLS 1.0, TLS 1.1 and older ciphers"},
	"ELBSecurityPolicy-FS-1-1-2019-08":                      {RecommendedPolicy, "TLS 1.1 and older ciphers"},
	"ELBSecurityPolicy-TLS-1-1-2017-01":                     {RecommendedPolicy, "TLS 1.1 and older ciphers"},
	"ELBSecurityPolicy-TLS13-1-1-2021-06":                   {RecommendedPolicy, "TLS 1.1 and older ciphers"},
	"ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04":              {RecommendedFIPSPolicy, "TLS 1.1 and older ciphers"},
	"ELBSecurityPolicy-FS-1-2-2019-08":                      {RecommendedPolicy, "older TLS 1.2 ciphers such as CBC"},
	"ELBSecurityPolicy-FS-1-2-Res-2019-08":                  {RecommendedPolicy, "older TLS 1.2 ciphers such as CBC"},
	"ELBSecurityPolicy-TLS-1-2-2017-01":                     {RecommendedPolicy, "older TLS 1.2 ciphers such as CBC"},
	"ELBSecurityPolicy-TLS-1-2-Ext-2018-06":                 {RecommendedPolicy, "older TLS 1.2 ciphers such as CBC"},
	"ELBSecurityPolicy-TLS13-1-2-Ext0-RFC9151-FIPS-2023-07": {RecommendedFIPSPolicy, "the AES256-GCM-SHA384 cipher"},
	"ELBSecurityPolicy-FS-1-2-Res-2020-10":                  {RecommendedPolicy, ""},
}

// unknownDrops marks a policy pqfix has no table entry for.
const unknownDrops = "?"

// propose returns the policy pqfix writes in place of old.
func propose(old string) Replacement {
	if r, ok := Replacements[old]; ok {
		return r
	}
	fips := strings.Contains(old, "FIPS")
	switch {
	case strings.Contains(old, "TLS13-1-3") && fips:
		return Replacement{recommendedTLS13FIPSPolicy, unknownDrops}
	case strings.Contains(old, "TLS13-1-3"):
		return Replacement{recommendedTLS13Policy, unknownDrops}
	case fips:
		return Replacement{RecommendedFIPSPolicy, unknownDrops}
	default:
		return Replacement{RecommendedPolicy, unknownDrops}
	}
}

// listenerTypes are the Terraform resource types the rule checks.
var listenerTypes = []string{"aws_lb_listener", "aws_alb_listener"}

// Scan reports listeners in the repo's .tf files whose ssl_policy does not
// offer post-quantum key exchange, and variables named for an SSL or TLS
// policy whose default does not. Files that fail to parse are skipped.
func Scan(r *repo.Repo) ([]finding.Finding, error) {
	var out []finding.Finding
	for _, rel := range r.Files {
		if !strings.HasSuffix(rel, ".tf") {
			continue
		}
		src, err := r.Read(rel)
		if err != nil {
			continue
		}
		out = append(out, scanFile(rel, src)...)
	}
	finding.Sort(out)
	return out, nil
}

// file is one parsed Terraform file.
type file struct {
	rel   string
	src   []byte
	lines []string
}

// scanFile checks one Terraform file.
func scanFile(rel string, src []byte) []finding.Finding {
	parsed, diags := hclsyntax.ParseConfig(src, rel, hcl.InitialPos)
	if diags.HasErrors() {
		return nil
	}
	body, ok := parsed.Body.(*hclsyntax.Body)
	if !ok {
		return nil
	}
	f := &file{rel: rel, src: src, lines: splitLines(src)}

	var out []finding.Finding
	for _, b := range body.Blocks {
		switch {
		case b.Type == "resource" && len(b.Labels) >= 1 && slices.Contains(listenerTypes, b.Labels[0]):
			out = append(out, f.checkListener(b)...)
		case b.Type == "variable" && len(b.Labels) == 1 && isPolicyVariable(b.Labels[0]):
			out = append(out, f.checkVariable(b)...)
		}
	}
	return out
}

// isPolicyVariable reports whether a variable name says it holds a policy.
func isPolicyVariable(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "ssl_policy") || strings.Contains(n, "tls_policy")
}

// checkListener returns the findings for one listener block.
func (f *file) checkListener(b *hclsyntax.Block) []finding.Finding {
	// tls is true when protocol is a literal HTTPS or TLS. known is false
	// when protocol is missing or not a literal.
	tls, known := false, false
	if a, ok := b.Body.Attributes["protocol"]; ok {
		if v, ok := stringLiteral(a.Expr); ok {
			known = true
			tls = strings.EqualFold(v, "HTTPS") || strings.EqualFold(v, "TLS")
		}
	}
	if known && !tls {
		return nil
	}

	base := finding.Finding{File: f.rel, Rule: finding.RuleTerraformSSLPolicy}
	attr, ok := b.Body.Attributes["ssl_policy"]
	if !ok || isNull(attr.Expr) {
		if !tls {
			// Protocol is unknown and nothing says the listener uses TLS.
			return nil
		}
		base.Line = b.TypeRange.Start.Line
		base.Status = finding.Unresolved
		if ok {
			base.Line = attr.SrcRange.Start.Line
			base.Current = "null"
		}
		base.Reason = fmt.Sprintf("The listener sets no ssl_policy, so AWS uses %s, which lacks post-quantum key exchange; set ssl_policy = %q.", awsDefaultPolicy, RecommendedPolicy)
		return []finding.Finding{base}
	}

	base.Line = attr.SrcRange.Start.Line
	if value, ok := stringLiteral(attr.Expr); ok {
		if slices.Contains(PQPolicies, value) {
			return nil
		}
		lit := policyLiteral{value: value, rng: attr.Expr.Range()}
		if fs := f.fixLiterals(base, []policyLiteral{lit}, directSubject); len(fs) > 0 {
			return fs
		}
		r := propose(value)
		base.Current = value
		base.Status = finding.Unresolved
		base.Reason = fmt.Sprintf("ssl_policy %s does not offer post-quantum key exchange, and pqfix cannot rewrite it in place; set it to %s.", value, r.To)
		return []finding.Finding{base}
	}

	lits := policyLiterals(attr.Expr)
	var weak []policyLiteral
	for _, l := range lits {
		if !slices.Contains(PQPolicies, l.value) {
			weak = append(weak, l)
		}
	}
	if fs := f.fixLiterals(base, weak, expressionSubject); len(fs) > 0 {
		return fs
	}
	if len(lits) > 0 && len(weak) == 0 && onlyInputs(attr.Expr) {
		// Every policy written here is post-quantum. The rest comes from
		// module inputs, which the caller sets and pqfix cannot see.
		return nil
	}
	base.Current = string(attr.Expr.Range().SliceBytes(f.src))
	base.Status = finding.Unresolved
	base.Reason = fmt.Sprintf("ssl_policy comes from an expression, so pqfix cannot know its value; make sure it resolves to a post-quantum policy such as %s.", RecommendedPolicy)
	return []finding.Finding{base}
}

// checkVariable returns the findings for a variable whose default is an ELB
// policy without post-quantum key exchange.
func (f *file) checkVariable(b *hclsyntax.Block) []finding.Finding {
	attr, ok := b.Body.Attributes["default"]
	if !ok {
		return nil
	}
	var weak []policyLiteral
	for _, l := range policyLiterals(attr.Expr) {
		if !slices.Contains(PQPolicies, l.value) {
			weak = append(weak, l)
		}
	}
	base := finding.Finding{File: f.rel, Rule: finding.RuleTerraformSSLPolicy}
	return f.fixLiterals(base, weak, variableSubject(b.Labels[0]))
}

// policyLiteral is a quoted string in the source that names an ELB policy.
type policyLiteral struct {
	value string
	rng   hcl.Range
}

// policyLiterals returns every plain string literal in e that starts with
// "ELBSecurityPolicy-", in source order.
func policyLiterals(e hclsyntax.Expression) []policyLiteral {
	var out []policyLiteral
	hclsyntax.VisitAll(e, func(n hclsyntax.Node) hcl.Diagnostics {
		t, ok := n.(*hclsyntax.TemplateExpr)
		if !ok {
			return nil
		}
		if v, ok := stringLiteral(t); ok && strings.HasPrefix(v, policyPrefix) {
			out = append(out, policyLiteral{value: v, rng: t.SrcRange})
		}
		return nil
	})
	return out
}

// onlyInputs reports whether every variable e reads comes from a module
// input: var, or each and count, which iterate over values the caller passes.
func onlyInputs(e hclsyntax.Expression) bool {
	for _, tr := range e.Variables() {
		switch tr.RootName() {
		case "var", "each", "count":
		default:
			return false
		}
	}
	return true
}

// subject writes the first part of a Reason for the policies in olds.
type subject func(olds []string) string

func directSubject(olds []string) string {
	if olds[0] == "" {
		return "ssl_policy is empty, so it does not offer post-quantum key exchange"
	}
	return fmt.Sprintf("ssl_policy %s does not offer post-quantum key exchange", olds[0])
}

func expressionSubject(olds []string) string {
	verb := "does"
	if len(olds) > 1 {
		verb = "do"
	}
	return fmt.Sprintf("ssl_policy falls back to %s, which %s not offer post-quantum key exchange; the rest of the expression still decides the final value", joinAnd(olds), verb)
}

func variableSubject(name string) subject {
	return func(olds []string) string {
		verb := "does"
		if len(olds) > 1 {
			verb = "do"
		}
		return fmt.Sprintf("Variable %s defaults to %s, which %s not offer post-quantum key exchange; a caller that sets %s still decides the final value", name, joinAnd(olds), verb, name)
	}
}

// fixLiterals returns one Fixable finding for each line that holds one or
// more of lits, with one Fix that rewrites every literal on that line.
// Literals that span lines are left out.
func (f *file) fixLiterals(base finding.Finding, lits []policyLiteral, subj subject) []finding.Finding {
	byLine := map[int][]policyLiteral{}
	for _, l := range lits {
		if l.rng.Start.Line != l.rng.End.Line || l.rng.Start.Line < 1 || l.rng.Start.Line > len(f.lines) {
			continue
		}
		byLine[l.rng.Start.Line] = append(byLine[l.rng.Start.Line], l)
	}
	lineNums := make([]int, 0, len(byLine))
	for n := range byLine {
		lineNums = append(lineNums, n)
	}
	sort.Ints(lineNums)

	var out []finding.Finding
	for _, n := range lineNums {
		group := byLine[n]
		line := f.lines[n-1]
		// Column counts characters, not bytes, so work from byte offsets.
		lineStart := lineStartOffset(f.src, group[0].rng.Start.Byte)
		newLine := line
		var olds, news []string
		ok := true
		// Rewrite from the right so earlier offsets stay valid.
		for i := len(group) - 1; i >= 0; i-- {
			l := group[i]
			start, end := l.rng.Start.Byte-lineStart, l.rng.End.Byte-lineStart
			if start < 0 || end > len(line) || start > end {
				ok = false
				break
			}
			newLine = newLine[:start] + `"` + propose(l.value).To + `"` + newLine[end:]
		}
		if !ok {
			continue
		}
		for _, l := range group {
			olds = append(olds, l.value)
			news = append(news, propose(l.value).To)
		}
		fd := base
		fd.Line = n
		fd.Status = finding.Fixable
		fd.Current = strings.Join(olds, ", ")
		fd.Proposed = strings.Join(news, ", ")
		fd.Reason = subj(olds) + dropsClause(olds) + "."
		fd.Fix = &finding.Fix{Old: line, New: newLine}
		out = append(out, fd)
	}
	return out
}

// dropsClause says what clients may lose when each of olds is replaced.
// It is empty when nothing is lost.
func dropsClause(olds []string) string {
	var parts []string
	for _, o := range olds {
		r := propose(o)
		switch {
		case r.Drops == "":
			continue
		case r.Drops == unknownDrops && o == "":
			parts = append(parts, fmt.Sprintf("check that %s keeps the protocols and ciphers your clients need", r.To))
		case r.Drops == unknownDrops:
			parts = append(parts, fmt.Sprintf("pqfix does not know %s, so check that %s keeps the protocols and ciphers your clients need", o, r.To))
		case len(olds) == 1:
			parts = append(parts, fmt.Sprintf("the new policy drops %s, so old clients may fail to connect", r.Drops))
		default:
			parts = append(parts, fmt.Sprintf("the new policy for %s drops %s, so old clients may fail to connect", o, r.Drops))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "; " + strings.Join(parts, "; ")
}

// joinAnd joins names as "a", "a and b" or "a, b and c".
func joinAnd(names []string) string {
	if len(names) == 1 {
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// stringLiteral returns the value of a plain quoted string with no
// interpolation or directives.
func stringLiteral(e hclsyntax.Expression) (string, bool) {
	t, ok := e.(*hclsyntax.TemplateExpr)
	if !ok || !t.IsStringLiteral() {
		return "", false
	}
	lit, ok := t.Parts[0].(*hclsyntax.LiteralValueExpr)
	if !ok || lit.Val.Type() != cty.String || lit.Val.IsNull() {
		return "", false
	}
	return lit.Val.AsString(), true
}

// isNull reports whether e is the literal null.
func isNull(e hclsyntax.Expression) bool {
	lit, ok := e.(*hclsyntax.LiteralValueExpr)
	return ok && lit.Val.IsNull()
}

// splitLines splits src into lines without their line endings.
func splitLines(src []byte) []string {
	parts := strings.Split(string(src), "\n")
	for i, p := range parts {
		parts[i] = strings.TrimSuffix(p, "\r")
	}
	return parts
}

// lineStartOffset returns the byte offset where the line holding off begins.
func lineStartOffset(src []byte, off int) int {
	return bytes.LastIndexByte(src[:off], '\n') + 1
}
