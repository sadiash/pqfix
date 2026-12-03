// Package nginx finds ssl_ecdh_curve lines in nginx configs that leave out the
// post-quantum group.
package nginx

import (
	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

// PQGroup is the OpenSSL name of the hybrid post-quantum group.
const PQGroup = "X25519MLKEM768"

// Scan reports findings in the repo's files. Not built yet.
func Scan(r *repo.Repo) ([]finding.Finding, error) {
	return nil, nil
}
