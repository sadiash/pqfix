package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/sadiash/pqfix/internal/finding"
)

const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
	infoURI      = "https://github.com/sadiash/pqfix"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// SARIF prints findings as SARIF 2.1.0 for GitHub code scanning.
// File paths are relative to the scan root, so scan from the repo root.
func SARIF(w io.Writer, fs []finding.Finding, version string) error {
	index := map[string]int{}
	rules := make([]sarifRule, len(finding.Rules))
	for i, r := range finding.Rules {
		index[r.ID] = i
		rules[i] = sarifRule{ID: r.ID, ShortDescription: sarifMessage{r.Summary}}
	}

	results := []sarifResult{}
	for _, f := range fs {
		i, ok := index[f.Rule]
		if !ok {
			return fmt.Errorf("finding has unknown rule %q", f.Rule)
		}
		results = append(results, sarifResult{
			RuleID:    f.Rule,
			RuleIndex: i,
			Level:     sarifLevel(f.Status),
			Message:   sarifMessage{sarifText(f)},
			Locations: []sarifLocation{{sarifPhysical{
				ArtifactLocation: sarifArtifact{URI: f.File, URIBaseID: "%SRCROOT%"},
				Region:           sarifRegion{StartLine: max(f.Line, 1)},
			}}},
		})
	}

	log := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "pqfix",
				Version:        version,
				InformationURI: infoURI,
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

// sarifLevel maps status to SARIF level. An unresolved value may be fine,
// so it is a note; the others are warnings.
func sarifLevel(s finding.Status) string {
	if s == finding.Unresolved {
		return "note"
	}
	return "warning"
}

func sarifText(f finding.Finding) string {
	t := f.Reason
	if f.Proposed != "" {
		t += fmt.Sprintf(" Proposed value: %s.", f.Proposed)
	}
	if f.Requires != "" {
		t += fmt.Sprintf(" Needs %s.", f.Requires)
	}
	return t
}
