// Package gotls finds tls.Config values in Go source whose CurvePreferences leave
// out the post-quantum group.
package gotls

import (
	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

// PQCurve is the Go expression for the hybrid post-quantum group.
const PQCurve = "tls.X25519MLKEM768"

// Scan reports findings in the repo's files. Not built yet.
func Scan(r *repo.Repo) ([]finding.Finding, error) {
	return nil, nil
}
