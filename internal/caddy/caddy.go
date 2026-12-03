// Package caddy finds curves lines in Caddyfiles that leave out the post-quantum group.
package caddy

import (
	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

// PQGroup is the Caddy name of the hybrid post-quantum group. Caddy uses
// lower case, unlike OpenSSL.
const PQGroup = "x25519mlkem768"

// Scan reports findings in the repo's files. Not built yet.
func Scan(r *repo.Repo) ([]finding.Finding, error) {
	return nil, nil
}
