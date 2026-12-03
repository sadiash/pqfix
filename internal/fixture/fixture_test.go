package fixture

import "testing"

func TestChangedLines(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"x\ny\n", "x\ny\n", 0},
		{"x\ny\n", "x\nz\n", 1},
		{"x\ny\n", "a\nb\n", 2},
		{"x\n", "x\ny\n", 3},
	}
	for _, tt := range tests {
		if got := changedLines(tt.a, tt.b); got != tt.want {
			t.Errorf("changedLines(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}
