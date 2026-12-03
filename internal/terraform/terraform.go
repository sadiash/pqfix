// Package terraform finds AWS load balancer listeners in Terraform files whose ssl_policy
// is not a post-quantum policy.
package terraform

// RecommendedPolicy is the AWS policy pqfix writes into ssl_policy.
const RecommendedPolicy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
