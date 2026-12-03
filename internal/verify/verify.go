// Package verify checks that servers agree on X25519MLKEM768 in a real
// TLS handshake.
package verify

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Exit codes.
const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

// DefaultTimeout bounds the dial and handshake for one host.
const DefaultTimeout = 5 * time.Second

// parallel is how many hosts are checked at once.
const parallel = 8

// Status is the outcome of checking one host.
type Status int

// Outcomes.
const (
	// Pass: the server completed a handshake on X25519MLKEM768.
	Pass Status = iota
	// Fail: the TCP connection opened but the TLS check did not pass.
	Fail
	// Unreachable: no TCP connection was made.
	Unreachable
)

func (s Status) String() string {
	switch s {
	case Pass:
		return "pass"
	case Fail:
		return "fail"
	case Unreachable:
		return "unreachable"
	}
	return "Status(" + strconv.Itoa(int(s)) + ")"
}

// Options control one check.
type Options struct {
	// Timeout covers the dial and the handshake. Zero means DefaultTimeout.
	Timeout time.Duration
	// Insecure skips certificate verification.
	Insecure bool
	// ServerName overrides the name sent in SNI and checked in the
	// certificate. Empty means the host part of the address.
	ServerName string
}

// Result is the outcome for one host.
type Result struct {
	Host   string // host:port as dialled, or the input if it did not parse
	Status Status
	Group  tls.CurveID // negotiated group; zero unless the handshake completed
	Reason string      // why the host did not pass; empty on Pass
}

// Check dials host, offers only X25519MLKEM768 in a TLS 1.3 handshake,
// and reports whether the server agreed. host is host, host:port,
// [ipv6]:port or a bare IPv6 address; the port defaults to 443.
func Check(ctx context.Context, host string, opts Options) Result {
	addr, name, err := ParseHost(host)
	if err != nil {
		return Result{Host: host, Status: Unreachable, Reason: err.Error()}
	}
	res := Result{Host: addr}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Dial TCP first so a dead host is not reported as a TLS failure.
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Status = Unreachable
		res.Reason = dialReason(err, timeout)
		return res
	}
	defer conn.Close()

	if opts.ServerName != "" {
		name = opts.ServerName
	}
	tc := tls.Client(conn, &tls.Config{
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		MinVersion:         tls.VersionTLS13,
		ServerName:         name, // Go leaves SNI out for IP literals
		InsecureSkipVerify: opts.Insecure,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		res.Status = Fail
		res.Reason = handshakeReason(err, timeout)
		return res
	}

	res.Group = tc.ConnectionState().CurveID
	if res.Group != tls.X25519MLKEM768 {
		res.Status = Fail
		res.Reason = "server picked " + res.Group.String()
		return res
	}
	res.Status = Pass
	return res
}

// ParseHost turns user input into a dialable host:port and the host name
// to verify. A bare IPv6 address gets port 443; give a port in brackets,
// as in [::1]:8443.
func ParseHost(s string) (addr, host string, err error) {
	s = strings.TrimSpace(s)
	bad := func(why string) (string, string, error) {
		return "", "", fmt.Errorf("bad host %q: %s", s, why)
	}
	if s == "" {
		return bad("empty")
	}
	if strings.Contains(s, "/") {
		return bad("give host[:port], not a URL")
	}

	port := "443"
	switch {
	case strings.HasPrefix(s, "["):
		if strings.HasSuffix(s, "]") {
			host = s[1 : len(s)-1]
		} else {
			h, p, err := net.SplitHostPort(s)
			if err != nil {
				return bad("use [ipv6]:port")
			}
			host, port = h, p
		}
		if _, err := netip.ParseAddr(host); err != nil || !strings.Contains(host, ":") {
			return bad("brackets are only for IPv6 addresses")
		}
	case strings.Count(s, ":") > 1:
		if _, err := netip.ParseAddr(s); err != nil {
			return bad("not an IPv6 address; use [ipv6]:port for a port")
		}
		host = s
	case strings.Contains(s, ":"):
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return bad(err.Error())
		}
		host, port = h, p
	default:
		host = s
	}

	if host == "" {
		return bad("no host name")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return bad("port must be a number from 1 to 65535")
	}
	return net.JoinHostPort(host, port), host, nil
}

// dialReason turns a TCP dial error into a short reason.
func dialReason(err error, timeout time.Duration) string {
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr):
		if dnsErr.IsNotFound {
			return "DNS lookup failed: no such host"
		}
		if dnsErr.IsTimeout {
			return "DNS lookup timed out"
		}
		return "DNS lookup failed: " + dnsErr.Err
	case errors.Is(err, context.DeadlineExceeded), isTimeout(err):
		return "connect timed out after " + timeout.String()
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "no route to host"
	case errors.Is(err, syscall.ENETUNREACH):
		return "network unreachable"
	}
	return trimNetError(err)
}

// handshakeReason turns a TLS handshake error into a short reason.
func handshakeReason(err error, timeout time.Duration) string {
	var (
		hostErr x509.HostnameError
		certErr *tls.CertificateVerificationError
		recErr  tls.RecordHeaderError
		opErr   *net.OpError
	)
	switch {
	case errors.As(err, &hostErr):
		return "certificate is not valid for " + hostErr.Host + " (use --insecure for test servers)"
	case errors.As(err, &certErr):
		return "certificate not trusted (use --insecure for test servers)"
	case errors.As(err, &recErr):
		return "server did not answer with TLS"
	case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
		return "server closed the connection during the handshake"
	case errors.Is(err, context.DeadlineExceeded), isTimeout(err):
		return "TLS handshake timed out after " + timeout.String()
	case errors.As(err, &opErr) && opErr.Op == "remote error":
		// The server sent an alert. Its type is unexported, so match the text.
		switch opErr.Err.Error() {
		case "tls: handshake failure", "tls: insufficient security level":
			return "server does not offer X25519MLKEM768"
		case "tls: protocol version not supported":
			return "server does not offer TLS 1.3"
		}
		return "server sent alert: " + strings.TrimPrefix(opErr.Err.Error(), "tls: ")
	}
	return strings.TrimPrefix(trimNetError(err), "tls: ")
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// trimNetError drops the "dial tcp 1.2.3.4:443: " style prefix, which
// repeats the address already printed on the line.
func trimNetError(err error) string {
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Err != nil {
		err = opErr.Err
	}
	var sysErr *os.SyscallError
	if errors.As(err, &sysErr) && sysErr.Err != nil {
		err = sysErr.Err
	}
	return err.Error()
}

const usage = `Usage: pqfix verify [flags] host[:port] ...

Opens a TLS 1.3 connection to each host that offers only X25519MLKEM768
and prints pass, fail or unreachable. The port defaults to 443. Write an
IPv6 address with a port as [::1]:8443.

Flags:
  --file path        read hosts from a file, one per line; # starts a comment
  --timeout 5s       time allowed per host for connect and handshake
  --insecure         skip certificate checks (for self-signed test servers)
  --servername name  send this name in SNI instead of the host
  -h, --help         print this help

Exit codes: 0 all passed, 1 any host failed or was unreachable, 2 usage error.
`

// fileList collects repeated --file flags.
type fileList []string

func (f *fileList) String() string     { return strings.Join(*f, ",") }
func (f *fileList) Set(s string) error { *f = append(*f, s); return nil }

// Run is the verify subcommand. args excludes the word "verify".
// It returns the exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	var (
		files fileList
		opts  Options
	)
	fs := flag.NewFlagSet("pqfix verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.Var(&files, "file", "")
	fs.DurationVar(&opts.Timeout, "timeout", DefaultTimeout, "")
	fs.BoolVar(&opts.Insecure, "insecure", false, "")
	fs.StringVar(&opts.ServerName, "servername", "", "")

	// Flags may come before or after hosts.
	var inputs []string
	for {
		if err := fs.Parse(args); err != nil {
			if err == flag.ErrHelp {
				return exitOK
			}
			return exitUsage
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		inputs = append(inputs, args[0])
		args = args[1:]
	}
	if opts.Timeout <= 0 {
		fmt.Fprintln(stderr, "pqfix verify: --timeout must be more than zero")
		return exitUsage
	}

	var hosts []string
	for _, in := range inputs {
		addr, _, err := ParseHost(in)
		if err != nil {
			fmt.Fprintln(stderr, "pqfix verify:", err)
			return exitUsage
		}
		hosts = append(hosts, addr)
	}
	for _, path := range files {
		fromFile, err := readHostFile(path)
		if err != nil {
			fmt.Fprintln(stderr, "pqfix verify:", err)
			return exitUsage
		}
		hosts = append(hosts, fromFile...)
	}
	if len(hosts) == 0 {
		fmt.Fprintln(stderr, "pqfix verify: give at least one host, or --file")
		fmt.Fprint(stderr, usage)
		return exitUsage
	}

	// Check in parallel; print in input order as results arrive.
	results := make([]chan Result, len(hosts))
	sem := make(chan struct{}, parallel)
	for i, h := range hosts {
		results[i] = make(chan Result, 1)
		go func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] <- Check(context.Background(), h, opts)
		}()
	}

	width := 0
	for _, h := range hosts {
		width = max(width, len(h))
	}
	var counts [3]int
	for _, ch := range results {
		r := <-ch
		counts[r.Status]++
		detail := r.Reason
		if r.Status == Pass {
			detail = r.Group.String()
		}
		fmt.Fprintf(stdout, "%-11s  %-*s  %s\n", r.Status, width, r.Host, detail)
	}
	fmt.Fprintf(stdout, "%d passed, %d failed, %d unreachable.\n",
		counts[Pass], counts[Fail], counts[Unreachable])

	if counts[Pass] == len(hosts) {
		return exitOK
	}
	return exitFail
}

// readHostFile reads one host per line, skipping blank lines and # comments.
func readHostFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var hosts []string
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		addr, _, err := ParseHost(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n, err)
		}
		hosts = append(hosts, addr)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return hosts, nil
}
