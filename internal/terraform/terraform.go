// Package terraform finds AWS load balancer listeners in Terraform files whose ssl_policy
// is not a post-quantum policy.
package terraform

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

// RecommendedPolicy is the AWS policy pqfix writes into ssl_policy.
const RecommendedPolicy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"

// RecommendedFIPSPolicy is the policy pqfix writes in place of a FIPS policy,
// so the listener stays FIPS. It has the same protocols and TLS 1.2 ciphers as
// RecommendedPolicy but leaves out x25519 and ChaCha20.
const RecommendedFIPSPolicy = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09"

// awsDefaultPolicy is the policy AWS gives an HTTPS or TLS listener created
// without ssl_policy through the API, CLI or Terraform.
const awsDefaultPolicy = "ELBSecurityPolicy-2016-08"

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

// legacyProtocolPolicies allow TLS 1.0 or TLS 1.1. Every one of them also
// allows TLS 1.2 ciphers that the recommended policies drop. Taken from the
// protocol tables on the same AWS pages.
var legacyProtocolPolicies = []string{
	"ELBSecurityPolicy-2015-05",
	"ELBSecurityPolicy-2016-08",
	"ELBSecurityPolicy-FS-1-1-2019-08",
	"ELBSecurityPolicy-FS-2018-06",
	"ELBSecurityPolicy-TLS-1-1-2017-01",
	"ELBSecurityPolicy-TLS13-1-0-2021-06",
	"ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-1-2021-06",
	"ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04",
}

// compatiblePolicies allow no protocol or cipher that the policy pqfix
// proposes for them leaves out, so the change cannot lock out a client.
// Taken from the protocol and cipher tables on the same AWS pages.
var compatiblePolicies = []string{
	"ELBSecurityPolicy-FS-1-2-Res-2020-10",
	"ELBSecurityPolicy-TLS13-1-2-Res-2021-06",
	"ELBSecurityPolicy-TLS13-1-3-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07",
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07",
	"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07",
}

// olderCipherPolicies allow only TLS 1.2 and 1.3 but include TLS 1.2 ciphers,
// such as CBC ciphers, that the recommended policies drop.
var olderCipherPolicies = []string{
	"ELBSecurityPolicy-FS-1-2-2019-08",
	"ELBSecurityPolicy-FS-1-2-Res-2019-08",
	"ELBSecurityPolicy-TLS-1-2-2017-01",
	"ELBSecurityPolicy-TLS-1-2-Ext-2018-06",
	"ELBSecurityPolicy-TLS13-1-2-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-2-Ext0-RFC9151-FIPS-2023-07",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP2-FIPS-2023-07",
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP3-FIPS-2023-07",
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07",
}

// listenerTypes are the Terraform resource types the rule checks.
var listenerTypes = []string{"aws_lb_listener", "aws_alb_listener"}

// Scan reports listeners in the repo's .tf files whose ssl_policy does not
// offer post-quantum key exchange. Files that fail to parse are skipped.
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

// scanFile checks one Terraform file.
func scanFile(rel string, src []byte) []finding.Finding {
	file, diags := hclsyntax.ParseConfig(src, rel, hcl.InitialPos)
	if diags.HasErrors() {
		return nil
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil
	}
	lines := splitLines(src)

	var out []finding.Finding
	for _, b := range body.Blocks {
		if b.Type != "resource" || len(b.Labels) < 1 || !slices.Contains(listenerTypes, b.Labels[0]) {
			continue
		}
		if f, ok := checkListener(rel, b, src, lines); ok {
			out = append(out, f)
		}
	}
	return out
}

// checkListener returns a finding for one listener block, if it has a problem.
func checkListener(rel string, b *hclsyntax.Block, src []byte, lines []string) (finding.Finding, bool) {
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
		return finding.Finding{}, false
	}

	f := finding.Finding{File: rel, Rule: finding.RuleTerraformSSLPolicy}
	attr, ok := b.Body.Attributes["ssl_policy"]
	if !ok || isNull(attr.Expr) {
		if !tls {
			// Protocol is unknown and nothing says the listener uses TLS.
			return finding.Finding{}, false
		}
		f.Line = b.TypeRange.Start.Line
		f.Status = finding.Unresolved
		if ok {
			f.Line = attr.SrcRange.Start.Line
			f.Current = "null"
		}
		f.Reason = fmt.Sprintf("The listener sets no ssl_policy, so AWS uses %s, which lacks post-quantum key exchange; set ssl_policy = %q.", awsDefaultPolicy, RecommendedPolicy)
		return f, true
	}

	f.Line = attr.SrcRange.Start.Line
	rng := attr.Expr.Range()
	value, literal := stringLiteral(attr.Expr)
	if !literal {
		f.Current = string(rng.SliceBytes(src))
		f.Status = finding.Unresolved
		f.Reason = fmt.Sprintf("ssl_policy comes from an expression, so pqfix cannot know its value; make sure it resolves to a post-quantum policy such as %s.", RecommendedPolicy)
		return f, true
	}
	f.Current = value
	if slices.Contains(PQPolicies, value) {
		return finding.Finding{}, false
	}

	proposed := RecommendedPolicy
	if strings.Contains(value, "FIPS") {
		proposed = RecommendedFIPSPolicy
	}
	if rng.Start.Line != rng.End.Line || rng.Start.Line < 1 || rng.Start.Line > len(lines) {
		f.Status = finding.Unresolved
		f.Reason = fmt.Sprintf("ssl_policy %s does not offer post-quantum key exchange, and pqfix cannot rewrite a value that spans lines; set it to %s.", value, proposed)
		return f, true
	}

	line := lines[rng.Start.Line-1]
	// Column counts characters, not bytes, so work from byte offsets.
	lineStart := lineStartOffset(src, rng.Start.Byte)
	start, end := rng.Start.Byte-lineStart, rng.End.Byte-lineStart
	if start < 0 || end > len(line) || start > end {
		f.Status = finding.Unresolved
		f.Reason = fmt.Sprintf("ssl_policy %s does not offer post-quantum key exchange; set it to %s.", value, proposed)
		return f, true
	}

	f.Status = finding.Fixable
	f.Proposed = proposed
	f.Reason = fixReason(value)
	f.Fix = &finding.Fix{
		Old: line,
		New: line[:start] + `"` + proposed + `"` + line[end:],
	}
	return f, true
}

// fixReason says why the policy fails and what clients may lose with the fix.
func fixReason(current string) string {
	base := fmt.Sprintf("ssl_policy %s does not offer post-quantum key exchange", current)
	if current == "" {
		base = "ssl_policy is empty, so it does not offer post-quantum key exchange"
	}
	switch {
	case slices.Contains(compatiblePolicies, current):
		return base + "."
	case slices.Contains(legacyProtocolPolicies, current):
		return base + "; the new policy drops TLS 1.0, TLS 1.1 and older ciphers, so old clients may fail to connect."
	case slices.Contains(olderCipherPolicies, current):
		return base + "; the new policy drops older TLS 1.2 ciphers such as CBC, so old clients may fail to connect."
	default:
		return base + "; the new policy allows only TLS 1.2 and 1.3 with AES-GCM ciphers for TLS 1.2, so old clients may fail to connect."
	}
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
