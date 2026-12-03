// Package verify checks that servers agree on X25519MLKEM768 in a real
// TLS handshake.
package verify

import (
	"fmt"
	"io"
)

// Run is the verify subcommand. args excludes the word "verify".
// It returns the exit code. Not built yet.
func Run(args []string, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, "pqfix verify: not built yet")
	return 2
}
