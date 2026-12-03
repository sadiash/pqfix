package report

import (
	"encoding/json"
	"io"

	"github.com/sadiash/pqfix/internal/finding"
)

type jsonReport struct {
	Version  string                 `json:"version"`
	Findings []finding.Finding      `json:"findings"`
	Summary  map[finding.Status]int `json:"summary"`
}

// JSON prints findings as one JSON object.
func JSON(w io.Writer, fs []finding.Finding, version string) error {
	if fs == nil {
		fs = []finding.Finding{}
	}
	c := finding.Counts(fs)
	for _, s := range []finding.Status{finding.Fixable, finding.Unresolved, finding.NeedsUpgrade} {
		c[s] += 0 // list every status, even at zero
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(jsonReport{Version: version, Findings: fs, Summary: c})
}
