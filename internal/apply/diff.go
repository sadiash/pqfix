package apply

import (
	"fmt"
	"strings"
)

const context = 3

// Diff returns a unified diff between a and b, which must have the same
// number of lines: pqfix only replaces lines. It returns "" if they match.
func Diff(name, a, b string) string {
	al, aEOL := splitLines(a)
	bl, bEOL := splitLines(b)
	if len(al) != len(bl) {
		panic("apply.Diff: line counts differ")
	}

	var changed []int
	for i := range al {
		if al[i] != bl[i] {
			changed = append(changed, i)
		}
	}
	if len(changed) == 0 {
		return ""
	}

	var out strings.Builder
	fmt.Fprintf(&out, "--- a/%s\n+++ b/%s\n", name, name)
	last := len(al) - 1
	noEOL := func(i int, eol bool) {
		if i == last && !eol {
			out.WriteString("\\ No newline at end of file\n")
		}
	}

	for k := 0; k < len(changed); {
		// A hunk runs from context lines before the first change to context
		// lines after the last change that is within 2*context of the next.
		end := k
		for end+1 < len(changed) && changed[end+1]-changed[end] <= 2*context {
			end++
		}
		start := max(changed[k]-context, 0)
		stop := min(changed[end]+context, last)
		n := stop - start + 1
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", start+1, n, start+1, n)
		for i := start; i <= stop; {
			if al[i] == bl[i] {
				fmt.Fprintf(&out, " %s\n", al[i])
				noEOL(i, aEOL)
				i++
				continue
			}
			// Print a run of changed lines as all removals, then all
			// additions, as diff and git do.
			j := i
			for j <= stop && al[j] != bl[j] {
				j++
			}
			for k := i; k < j; k++ {
				fmt.Fprintf(&out, "-%s\n", al[k])
				noEOL(k, aEOL)
			}
			for k := i; k < j; k++ {
				fmt.Fprintf(&out, "+%s\n", bl[k])
				noEOL(k, bEOL)
			}
			i = j
		}
		k = end + 1
	}
	return out.String()
}

// splitLines splits s into lines and reports whether it ended with a newline.
func splitLines(s string) ([]string, bool) {
	if s == "" {
		return nil, true
	}
	eol := strings.HasSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n"), eol
}
