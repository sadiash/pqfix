// Package terraform finds AWS load balancer listeners in Terraform files whose ssl_policy
// is not a post-quantum policy.
package terraform

import (
	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

// RecommendedPolicy is the AWS policy pqfix writes into ssl_policy.
const RecommendedPolicy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"

// Scan reports findings in the repo's files. Not built yet.
func Scan(r *repo.Repo) ([]finding.Finding, error) {
	return nil, nil
}
