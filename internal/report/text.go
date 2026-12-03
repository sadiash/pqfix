// Package report prints findings as text, JSON or SARIF.
package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/sadiash/pqfix/internal/finding"
)

// Text prints each finding with its proposed change, then a summary line.
func Text(w io.Writer, fs []finding.Finding) error {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "%s:%d  %s  %s\n", f.File, f.Line, f.Rule, f.Status)
		fmt.Fprintf(&b, "  %s\n", f.Reason)
		if f.Fix != nil {
			fmt.Fprintf(&b, "  - %s\n", strings.TrimSpace(f.Fix.Old))
			fmt.Fprintf(&b, "  + %s\n", strings.TrimSpace(f.Fix.New))
		}
		if f.Requires != "" {
			fmt.Fprintf(&b, "  Needs %s.\n", f.Requires)
		}
		b.WriteString("\n")
	}
	b.WriteString(Summary(fs))
	b.WriteString("\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// Summary returns one line such as "3 findings: 2 fixable, 1 unresolved."
func Summary(fs []finding.Finding) string {
	if len(fs) == 0 {
		return "No settings that block post-quantum key exchange found."
	}
	c := finding.Counts(fs)
	var parts []string
	for _, s := range []finding.Status{finding.Fixable, finding.Unresolved, finding.NeedsUpgrade} {
		if c[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c[s], s))
		}
	}
	noun := "findings"
	if len(fs) == 1 {
		noun = "finding"
	}
	s := fmt.Sprintf("%d %s: %s.", len(fs), noun, strings.Join(parts, ", "))
	if c[finding.Fixable] > 0 {
		s += " Run pqfix --write to apply the fixable ones."
	}
	return s
}
