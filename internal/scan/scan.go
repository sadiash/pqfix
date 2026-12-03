// Package scan runs every rule over a repo.
package scan

import (
	"fmt"

	"github.com/sadiash/pqfix/internal/caddy"
	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/gotls"
	"github.com/sadiash/pqfix/internal/haproxy"
	"github.com/sadiash/pqfix/internal/nginx"
	"github.com/sadiash/pqfix/internal/repo"
	"github.com/sadiash/pqfix/internal/terraform"
)

type rule struct {
	name string
	scan func(*repo.Repo) ([]finding.Finding, error)
}

var rules = []rule{
	{"terraform", terraform.Scan},
	{"nginx", nginx.Scan},
	{"haproxy", haproxy.Scan},
	{"caddy", caddy.Scan},
	{"go", gotls.Scan},
}

// Run scans the repo with every rule and returns the findings sorted by
// file and line.
func Run(r *repo.Repo) ([]finding.Finding, error) {
	var all []finding.Finding
	for _, ru := range rules {
		fs, err := ru.scan(r)
		if err != nil {
			return nil, fmt.Errorf("%s rule: %w", ru.name, err)
		}
		all = append(all, fs...)
	}
	finding.Sort(all)
	return all, nil
}
