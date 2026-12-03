package verify

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tlsServer starts an HTTPS server on loopback with httptest's self-signed
// certificate and returns its host:port. cfg may be nil.
func tlsServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	s.TLS = cfg
	s.Config.ErrorLog = log.New(io.Discard, "", 0) // failed handshakes are expected
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

// tcpServer starts a plain TCP listener on loopback that runs handle on
// each connection, and returns its host:port.
func tcpServer(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
	return ln.Addr().String()
}

// closedPort returns a loopback address with nothing listening.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestCheck(t *testing.T) {
	pq := tlsServer(t, nil) // Go 1.25 servers offer X25519MLKEM768 by default
	classic := tlsServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	tls12 := tlsServer(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	closes := tcpServer(t, func(net.Conn) {})
	httpOnly := tcpServer(t, func(c net.Conn) {
		io.WriteString(c, "HTTP/1.0 400 Bad Request\r\n\r\n")
	})
	silent := tcpServer(t, func(c net.Conn) {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		io.Copy(io.Discard, c)
	})
	closed := closedPort(t)

	insecure := Options{Insecure: true}
	tests := []struct {
		name   string
		host   string
		opts   Options
		status Status
		reason string
	}{
		{"pq server", pq, insecure, Pass, ""},
		{"classic-only server", classic, insecure, Fail, "server does not offer X25519MLKEM768"},
		{"TLS 1.2 server", tls12, insecure, Fail, "server does not offer TLS 1.3"},
		{"self-signed without --insecure", pq, Options{}, Fail, "certificate not trusted (use --insecure for test servers)"},
		{"server closes", closes, insecure, Fail, "server closed the connection during the handshake"},
		{"server speaks HTTP", httpOnly, insecure, Fail, "server did not answer with TLS"},
		{"server says nothing", silent, Options{Insecure: true, Timeout: 200 * time.Millisecond}, Fail, "TLS handshake timed out after 200ms"},
		{"closed port", closed, insecure, Unreachable, "connection refused"},
		{"bad host", "a:b:c", insecure, Unreachable, `bad host "a:b:c": not an IPv6 address; use [ipv6]:port for a port`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Check(context.Background(), tt.host, tt.opts)
			if r.Status != tt.status || r.Reason != tt.reason {
				t.Fatalf("got %v %q, want %v %q", r.Status, r.Reason, tt.status, tt.reason)
			}
			if r.Status == Pass && r.Group != tls.X25519MLKEM768 {
				t.Fatalf("group = %v, want X25519MLKEM768", r.Group)
			}
			if r.Status != Pass && r.Group != 0 {
				t.Fatalf("group = %v on %v, want 0", r.Group, r.Status)
			}
		})
	}
}

func TestParseHost(t *testing.T) {
	tests := []struct {
		in, addr, host string
	}{
		{"example.com", "example.com:443", "example.com"},
		{"example.com:8443", "example.com:8443", "example.com"},
		{"[::1]:8443", "[::1]:8443", "::1"},
		{"[::1]", "[::1]:443", "::1"},
		{"::1", "[::1]:443", "::1"},
		{"2001:db8::1", "[2001:db8::1]:443", "2001:db8::1"},
		{"127.0.0.1", "127.0.0.1:443", "127.0.0.1"},
		{"127.0.0.1:8443", "127.0.0.1:8443", "127.0.0.1"},
		{"  example.com  ", "example.com:443", "example.com"},
	}
	for _, tt := range tests {
		addr, host, err := ParseHost(tt.in)
		if err != nil || addr != tt.addr || host != tt.host {
			t.Errorf("ParseHost(%q) = %q, %q, %v; want %q, %q", tt.in, addr, host, err, tt.addr, tt.host)
		}
	}

	for _, in := range []string{
		"", ":443", "example.com:", "example.com:0", "example.com:99999",
		"example.com:https", "https://example.com", "[example.com]:443",
		"[::1", "::1:8443:x", "[1.2.3.4]",
	} {
		if addr, _, err := ParseHost(in); err == nil {
			t.Errorf("ParseHost(%q) = %q, want an error", in, addr)
		}
	}
}

func run(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRunOutput(t *testing.T) {
	pq := tlsServer(t, nil)
	classic := tlsServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	closed := closedPort(t)

	list := filepath.Join(t.TempDir(), "hosts.txt")
	content := "# endpoints checked after deploy\n\n" + classic + "  # old config\n   \n" + closed + "\n"
	if err := os.WriteFile(list, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	// Flags after a host must still count. Args come before the file.
	code, out, errOut := run(pq, "--insecure", "--file", list, "--timeout", "2s")
	if code != 1 {
		t.Errorf("exit code = %d, want 1; stderr: %s", code, errOut)
	}
	w := len(classic) // all three loopback addresses have the same shape
	w = max(w, len(pq), len(closed))
	want := fmt.Sprintf("pass         %-*s  X25519MLKEM768\n", w, pq) +
		fmt.Sprintf("fail         %-*s  server does not offer X25519MLKEM768\n", w, classic) +
		fmt.Sprintf("unreachable  %-*s  connection refused\n", w, closed) +
		"1 passed, 1 failed, 1 unreachable.\n"
	if out != want {
		t.Errorf("stdout:\n%s\nwant:\n%s", out, want)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
}

func TestRunAllPass(t *testing.T) {
	a := tlsServer(t, nil)
	b := tlsServer(t, nil)
	code, out, _ := run("--insecure", a, b)
	if code != 0 {
		t.Errorf("exit code = %d, want 0\n%s", code, out)
	}
	if !strings.HasSuffix(out, "2 passed, 0 failed, 0 unreachable.\n") {
		t.Errorf("stdout = %q, want the summary line", out)
	}
}

func TestRunOrderUnderConcurrency(t *testing.T) {
	// More hosts than the parallel limit, with slow and fast hosts mixed,
	// must still print in input order.
	fast := closedPort(t)
	slow := tcpServer(t, func(c net.Conn) {
		time.Sleep(100 * time.Millisecond)
	})
	var args []string
	for i := 0; i < 2*parallel; i++ {
		if i%3 == 0 {
			args = append(args, slow)
		} else {
			args = append(args, fast)
		}
	}
	_, out, _ := run(args...)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != len(args)+1 {
		t.Fatalf("got %d lines, want %d:\n%s", len(lines), len(args)+1, out)
	}
	for i, h := range args {
		if !strings.Contains(lines[i], " "+h+" ") {
			t.Errorf("line %d = %q, want host %s", i, lines[i], h)
		}
	}
}

func TestRunUsage(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.txt")
	badList := filepath.Join(t.TempDir(), "bad.txt")
	if err := os.WriteFile(badList, []byte("example.com\nhttps://bad\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(empty, []byte("# nothing here\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		args   []string
		code   int
		stderr string
	}{
		{"help", []string{"--help"}, 0, "Usage: pqfix verify"},
		{"short help", []string{"-h"}, 0, "Usage: pqfix verify"},
		{"no hosts", nil, 2, "give at least one host"},
		{"empty file", []string{"--file", empty}, 2, "give at least one host"},
		{"bad duration", []string{"--timeout", "soon", "example.com"}, 2, "invalid value"},
		{"zero timeout", []string{"--timeout", "0s", "example.com"}, 2, "--timeout must be more than zero"},
		{"bad flag", []string{"--nope", "example.com"}, 2, "flag provided but not defined"},
		{"missing file", []string{"--file", missing}, 2, "nope.txt"},
		{"bad host in file", []string{"--file", badList}, 2, "bad.txt:2: bad host"},
		{"bad host arg", []string{"example.com:http"}, 2, "bad host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errOut := run(tt.args...)
			if code != tt.code {
				t.Errorf("exit code = %d, want %d", code, tt.code)
			}
			if out != "" {
				t.Errorf("stdout = %q, want empty", out)
			}
			if !strings.Contains(errOut, tt.stderr) {
				t.Errorf("stderr = %q, want it to contain %q", errOut, tt.stderr)
			}
		})
	}
}

func TestHandshakeReason(t *testing.T) {
	alert := func(text string) error {
		return &net.OpError{Op: "remote error", Err: errors.New(text)}
	}
	tests := []struct {
		err  error
		want string
	}{
		{&tls.CertificateVerificationError{Err: x509.HostnameError{Host: "a.test"}},
			"certificate is not valid for a.test (use --insecure for test servers)"},
		{&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}},
			"certificate not trusted (use --insecure for test servers)"},
		{alert("tls: handshake failure"), "server does not offer X25519MLKEM768"},
		{alert("tls: insufficient security level"), "server does not offer X25519MLKEM768"},
		{alert("tls: protocol version not supported"), "server does not offer TLS 1.3"},
		{alert("tls: internal error"), "server sent alert: internal error"},
		{errors.New("tls: something odd"), "something odd"},
	}
	for _, tt := range tests {
		if got := handshakeReason(tt.err, time.Second); got != tt.want {
			t.Errorf("handshakeReason(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}
