// Command pqfix finds TLS settings that block post-quantum key exchange,
// rewrites them, and checks the fix with a real handshake.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/sadiash/pqfix/internal/apply"
	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
	"github.com/sadiash/pqfix/internal/report"
	"github.com/sadiash/pqfix/internal/scan"
	"github.com/sadiash/pqfix/internal/target"
	"github.com/sadiash/pqfix/internal/verify"
)

// version is set at release time with -ldflags "-X main.version=...".
// A go install build has no ldflags, so init reads the module version.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(bi.Main.Version, "v") {
		version = strings.TrimPrefix(bi.Main.Version, "v")
	}
}

const usage = `pqfix finds TLS settings that turn off post-quantum key exchange and fixes them.

Usage:
  pqfix [flags] [path]                  scan path (default .) and print proposed fixes
  pqfix --write [path]                  apply the fixes in place
  pqfix verify [flags] host[:port] ...  check that servers pick X25519MLKEM768

Flags:
  --write     apply every fixable finding and print a unified diff
  --force     with --write, run even if the git tree has changes
  --openssl V the OpenSSL version your nginx or HAProxy servers use, such as 3.5,
              or "local" to ask the nginx and haproxy commands on this machine
  --json      print findings as JSON
  --sarif     print findings as SARIF for GitHub code scanning
  --version   print the version

OpenSSL before 3.5 rejects the name X25519MLKEM768, and nginx and HAProxy
then refuse to start. pqfix names the group only if it knows the OpenSSL is
3.5 or later from --openssl. Otherwise it lets OpenSSL choose its own default
groups, which include X25519MLKEM768 from OpenSSL 3.5.

Exit codes: 0 no findings, 1 findings, 2 error.
Run "pqfix verify --help" for verify flags.
`

// detect finds the OpenSSL that local nginx and haproxy use. Tests replace it.
var detect = target.Detect

// Exit codes.
const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type options struct {
	write, force, json, sarif, version bool
	path                               string
	openssl                            string
}

// run parses args and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "verify" {
		return verify.Run(args[1:], stdout, stderr)
	}

	opts, code, ok := parse(args, stderr)
	if !ok {
		return code
	}
	if opts.version {
		fmt.Fprintln(stdout, "pqfix", version)
		return exitOK
	}

	r, err := repo.Open(opts.path)
	if err != nil {
		fmt.Fprintln(stderr, "pqfix:", err)
		return exitError
	}
	findings, err := scan.Run(r)
	if err != nil {
		fmt.Fprintln(stderr, "pqfix:", err)
		return exitError
	}
	nginxSSL, haproxySSL := opensslSources(opts.openssl)
	findings = target.Resolve(findings, nginxSSL, haproxySSL)

	if opts.write {
		return write(r, findings, opts.force, stdout, stderr)
	}

	switch {
	case opts.json:
		err = report.JSON(stdout, findings, version)
	case opts.sarif:
		err = report.SARIF(stdout, findings, version)
	default:
		err = report.Text(stdout, findings)
	}
	if err != nil {
		fmt.Fprintln(stderr, "pqfix:", err)
		return exitError
	}
	if len(findings) > 0 {
		return exitFindings
	}
	return exitOK
}

// parse reads flags, which may come before or after the path. On failure
// or --help it returns ok=false and the exit code to use.
func parse(args []string, stderr io.Writer) (opts options, code int, ok bool) {
	fs := flag.NewFlagSet("pqfix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.BoolVar(&opts.write, "write", false, "")
	fs.BoolVar(&opts.force, "force", false, "")
	fs.BoolVar(&opts.json, "json", false, "")
	fs.BoolVar(&opts.sarif, "sarif", false, "")
	fs.BoolVar(&opts.version, "version", false, "")
	fs.StringVar(&opts.openssl, "openssl", "", "")

	var paths []string
	for {
		if err := fs.Parse(args); err != nil {
			if err == flag.ErrHelp {
				return opts, exitOK, false
			}
			return opts, exitError, false
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		paths = append(paths, args[0])
		args = args[1:]
	}

	switch {
	case len(paths) > 1:
		fmt.Fprintln(stderr, "pqfix: give one path at most")
		return opts, exitError, false
	case opts.json && opts.sarif:
		fmt.Fprintln(stderr, "pqfix: use --json or --sarif, not both")
		return opts, exitError, false
	case opts.write && (opts.json || opts.sarif):
		fmt.Fprintln(stderr, "pqfix: --write prints a diff; it cannot be combined with --json or --sarif")
		return opts, exitError, false
	case opts.force && !opts.write:
		fmt.Fprintln(stderr, "pqfix: --force only applies with --write")
		return opts, exitError, false
	}
	if opts.openssl != "" && opts.openssl != "local" {
		if _, err := target.Parse(opts.openssl); err != nil {
			fmt.Fprintln(stderr, "pqfix: --openssl:", err)
			return opts, exitError, false
		}
	}
	opts.path = "."
	if len(paths) == 1 {
		opts.path = paths[0]
	}
	return opts, exitOK, true
}

// write applies fixable findings, prints a unified diff to stdout and a
// summary to stderr. It refuses to touch a dirty or missing git tree
// unless force is set, so git can always undo its changes.
func write(r *repo.Repo, findings []finding.Finding, force bool, stdout, stderr io.Writer) int {
	counts := finding.Counts(findings)
	left := len(findings) - counts[finding.Fixable]
	if counts[finding.Fixable] == 0 {
		fmt.Fprintln(stderr, "pqfix: nothing to fix.")
		printLeft(stderr, left)
		return exitOK
	}

	if !force {
		dirty, err := apply.Dirty(r.Root)
		switch {
		case errors.Is(err, apply.ErrNotGit):
			fmt.Fprintf(stderr, "pqfix: %s is not in a git repository, so git could not undo the changes. Run with --force to write anyway.\n", r.Root)
			return exitError
		case err != nil:
			fmt.Fprintln(stderr, "pqfix: git status:", err)
			return exitError
		case len(dirty) > 0:
			fmt.Fprintf(stderr, "pqfix: the git tree has %d uncommitted %s. Commit or stash them first, or run with --force.\n", len(dirty), plural(len(dirty), "change", "changes"))
			return exitError
		}
	}

	res, err := apply.Apply(r, findings)
	for _, c := range res.Changes {
		fmt.Fprint(stdout, c.Diff)
	}
	if err != nil {
		fmt.Fprintln(stderr, "pqfix:", err)
		return exitError
	}

	lines := 0
	requires := map[string]bool{}
	applied := map[string]bool{}
	for _, c := range res.Changes {
		lines += c.Lines
		applied[c.File] = true
	}
	skipped := map[*finding.Fix]bool{}
	for _, s := range res.Skips {
		skipped[s.Finding.Fix] = true
	}
	var needs []string
	for _, f := range findings {
		if f.Fix != nil && applied[f.File] && !skipped[f.Fix] && f.Requires != "" && !requires[f.Requires] {
			requires[f.Requires] = true
			needs = append(needs, f.Requires)
		}
	}

	fmt.Fprintf(stderr, "pqfix: fixed %d %s in %d %s.\n", lines, plural(lines, "line", "lines"), len(res.Changes), plural(len(res.Changes), "file", "files"))
	for _, n := range needs {
		fmt.Fprintf(stderr, "pqfix: some fixes need %s.\n", n)
	}
	for _, s := range res.Skips {
		fmt.Fprintf(stderr, "pqfix: skipped %s:%d: %s.\n", s.Finding.File, s.Finding.Line, s.Reason)
	}
	printLeft(stderr, left)
	if len(res.Skips) > 0 {
		return exitError
	}
	return exitOK
}

func printLeft(w io.Writer, n int) {
	if n > 0 {
		fmt.Fprintf(w, "pqfix: %d %s need a person to decide. Run pqfix without --write to see %s.\n", n, plural(n, "finding", "findings"), plural(n, "it", "them"))
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// opensslSources returns the OpenSSL versions for nginx and HAProxy.
// Without --openssl both are unknown. pqfix does not read the local nginx
// unless asked: the machine that scans, such as a CI runner, is often not
// the server the config runs on.
func opensslSources(flag string) (nginx, haproxy target.Source) {
	switch flag {
	case "":
		return target.Source{}, target.Source{}
	case "local":
		return detect()
	}
	v, _ := target.Parse(flag) // parse already checked it
	s := target.Source{Version: v, From: "--openssl"}
	return s, s
}
