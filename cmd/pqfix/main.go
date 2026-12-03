// Command pqfix finds TLS settings that block post-quantum key exchange,
// rewrites them, and checks the fix with a real handshake.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `Usage:
  pqfix [path]                    scan a repo and print proposed fixes
  pqfix --write [path]            apply the fixes in place
  pqfix verify host[:port] ...    check that servers pick X25519MLKEM768

Flags:
  --json      print findings as JSON
  --sarif     print findings as SARIF for GitHub code scanning
  --version   print the version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run parses args and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqfix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	showVersion := fs.Bool("version", false, "print the version")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "pqfix", version)
		return 0
	}

	fmt.Fprintln(stderr, "pqfix: scanning is not built yet")
	return 2
}
