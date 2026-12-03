package haproxy

import (
	"testing"

	"github.com/sadiash/pqfix/internal/fixture"
)

func TestFixtures(t *testing.T) {
	fixture.Check(t, "haproxy", PQGroup)
}
