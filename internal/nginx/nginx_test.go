package nginx

import (
	"testing"

	"github.com/sadiash/pqfix/internal/fixture"
)

func TestFixtures(t *testing.T) {
	fixture.Check(t, "nginx", PQGroup)
}
