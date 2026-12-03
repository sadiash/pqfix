//go:build e2e

// Package e2e runs pqfix against real nginx, HAProxy and Caddy servers in
// Docker. Each server starts with a config that blocks post-quantum key
// exchange, and pqfix verify must fail. Then pqfix --write fixes the config,
// the server restarts, and pqfix verify must pass.
//
// Run with: go test -tags e2e ./e2e/
package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var pqfix string // path to the built binary

func TestMain(m *testing.M) {
	if _, err := exec.LookPath("docker"); err != nil {
		fmt.Println("skipping e2e: docker not installed")
		os.Exit(0)
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		fmt.Println("skipping e2e: docker daemon not running")
		os.Exit(0)
	}
	dir, err := os.MkdirTemp("", "pqfix-e2e-bin")
	if err != nil {
		panic(err)
	}
	pqfix = filepath.Join(dir, "pqfix")
	if out, err := exec.Command("go", "build", "-o", pqfix, "../cmd/pqfix").CombinedOutput(); err != nil {
		fmt.Printf("build pqfix: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type server struct {
	name     string
	image    string
	confName string // file name pqfix scans and fixes
	confPath string // where the config is mounted in the container
	port     string // TLS port inside the container
	broken   string
	args     []string // extra docker run args before the image
	// write holds extra pqfix --write arguments, such as --openssl 3.5.
	// Without --openssl, pqfix knows no OpenSSL version here and writes the
	// safe fix, which leaves the groups to OpenSSL's defaults.
	write []string
	// oldOpenSSL marks an image with OpenSSL before 3.5. The fixed server
	// must start, but cannot offer X25519MLKEM768, so verify still fails.
	oldOpenSSL bool
}

var servers = []server{
	{
		name:     "nginx",
		image:    "nginx:alpine",
		write:    []string{"--openssl", "3.5"},
		confName: "nginx.conf",
		confPath: "/etc/nginx/nginx.conf",
		port:     "443",
		broken: `events {}
http {
    server {
        listen 443 ssl;
        ssl_certificate     /certs/cert.pem;
        ssl_certificate_key /certs/key.pem;
        ssl_protocols       TLSv1.3;
        ssl_ecdh_curve      X25519:prime256v1;
        location / { return 200 "ok\n"; }
    }
}
`,
	},
	{
		// The h5bp "balanced" pattern: TLS 1.2 only. Post-quantum needs
		// TLS 1.3, so pqfix must fix both lines before verify passes.
		name:     "nginx-tls12",
		image:    "nginx:alpine",
		confName: "nginx.conf",
		confPath: "/etc/nginx/nginx.conf",
		port:     "443",
		broken: `events {}
http {
    server {
        listen 443 ssl;
        ssl_certificate     /certs/cert.pem;
        ssl_certificate_key /certs/key.pem;
        ssl_protocols TLSv1.2;
        ssl_ecdh_curve X25519:prime256v1:secp521r1:secp384r1;
        location / { return 200 "ok\n"; }
    }
}
`,
	},
	{
		name:     "haproxy",
		image:    "haproxy:alpine",
		write:    []string{"--openssl", "3.5"},
		confName: "haproxy.cfg",
		confPath: "/usr/local/etc/haproxy/haproxy.cfg",
		port:     "8443",
		broken: `global
    log stdout format raw local0

defaults
    mode http
    timeout connect 5s
    timeout client 5s
    timeout server 5s

frontend https
    bind :8443 ssl crt /certs/combined.pem curves X25519:P-256
    http-request return status 200 content-type text/plain string ok
`,
	},
	{
		// One bind line needs two fixes: the curve list and the TLS 1.2
		// cap. --write must merge them into one line.
		name:     "haproxy-tls12",
		image:    "haproxy:alpine",
		confName: "haproxy.cfg",
		confPath: "/usr/local/etc/haproxy/haproxy.cfg",
		port:     "8443",
		broken: `global
    log stdout format raw local0

defaults
    mode http
    timeout connect 5s
    timeout client 5s
    timeout server 5s

frontend https
    bind :8443 ssl crt /certs/combined.pem ssl-max-ver TLSv1.2 curves X25519:P-256
    http-request return status 200 content-type text/plain string ok
`,
	},
	{
		// Debian 12's nginx links OpenSSL 3.0, which rejects the name
		// X25519MLKEM768. pqfix's default fix must keep the server running.
		name:       "nginx-openssl30",
		image:      "nginx:1.26-bookworm",
		confName:   "nginx.conf",
		confPath:   "/etc/nginx/nginx.conf",
		port:       "443",
		oldOpenSSL: true,
		broken: `events {}
http {
    server {
        listen 443 ssl;
        ssl_certificate     /certs/cert.pem;
        ssl_certificate_key /certs/key.pem;
        ssl_protocols       TLSv1.2 TLSv1.3;
        ssl_ecdh_curve      X25519:prime256v1;
        location / { return 200 "ok\n"; }
    }
}
`,
	},
	{
		name:     "caddy",
		image:    "caddy:alpine",
		confName: "Caddyfile",
		confPath: "/etc/caddy/Caddyfile",
		port:     "443",
		broken: `{
	auto_https off
}

:443 {
	tls /certs/cert.pem /certs/key.pem {
		curves x25519 secp256r1
	}
	respond "ok"
}
`,
	},
}

func TestServers(t *testing.T) {
	for _, s := range servers {
		t.Run(s.name, func(t *testing.T) {
			dir := t.TempDir()
			certs := filepath.Join(dir, "certs")
			conf := filepath.Join(dir, "conf")
			os.MkdirAll(certs, 0o755)
			os.MkdirAll(conf, 0o755)
			writeCert(t, certs)
			confFile := filepath.Join(conf, s.confName)
			if err := os.WriteFile(confFile, []byte(s.broken), 0o644); err != nil {
				t.Fatal(err)
			}

			// 1. The broken config must fail verify.
			addr := start(t, s, confFile, certs)
			out, code := run(t, pqfix, "verify", "--insecure", addr)
			if code != 1 || !strings.HasPrefix(out, "fail") {
				t.Fatalf("broken: verify exit %d, output:\n%s", code, out)
			}
			openssl(t, addr, false)

			// 2. pqfix finds the line and fixes it.
			out, code = run(t, pqfix, conf)
			if code != 1 || !strings.Contains(out, "fixable") {
				t.Fatalf("scan: exit %d, output:\n%s", code, out)
			}
			out, code = run(t, pqfix, append(append([]string{"--write", "--force"}, s.write...), conf)...)
			if code != 0 {
				t.Fatalf("write: exit %d, output:\n%s", code, out)
			}
			t.Logf("diff:\n%s", out)

			// 3. The fixed server must start. On OpenSSL 3.5 it must pass
			// verify; on older OpenSSL it answers without X25519MLKEM768.
			addr = start(t, s, confFile, certs)
			out, code = run(t, pqfix, "verify", "--insecure", addr)
			if s.oldOpenSSL {
				if code != 1 || !strings.Contains(out, "does not offer X25519MLKEM768") {
					t.Fatalf("fixed on old OpenSSL: verify exit %d, output:\n%s", code, out)
				}
				return
			}
			if code != 0 || !strings.HasPrefix(out, "pass") {
				t.Fatalf("fixed: verify exit %d, output:\n%s", code, out)
			}
			openssl(t, addr, true)

			// 4. A second scan finds nothing.
			if out, code = run(t, pqfix, conf); code != 0 {
				t.Errorf("rescan: exit %d, output:\n%s", code, out)
			}
		})
	}
}

// start runs the server and returns its host address. Any earlier container
// for this test is removed first; the container is removed at cleanup.
func start(t *testing.T, s server, confFile, certs string) string {
	t.Helper()
	name := "pqfix-e2e-" + s.name
	exec.Command("docker", "rm", "-f", name).Run()
	args := []string{"run", "-d", "--name", name,
		"-p", "127.0.0.1::" + s.port,
		"-v", confFile + ":" + s.confPath + ":ro",
		"-v", certs + ":/certs:ro"}
	args = append(args, s.args...)
	args = append(args, s.image)
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", name).Run() })

	out, err := exec.Command("docker", "port", name, s.port+"/tcp").Output()
	if err != nil {
		t.Fatalf("docker port: %v", err)
	}
	addr := strings.TrimSpace(strings.Split(string(out), "\n")[0])

	// Wait for the server to accept TLS.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if running(name) {
			if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
				// Docker's proxy accepts before the server is up; a byte
				// of TLS reply means the server is listening.
				c.SetDeadline(time.Now().Add(time.Second))
				c.Write(clientHelloProbe)
				buf := make([]byte, 1)
				_, rerr := c.Read(buf)
				c.Close()
				if rerr == nil {
					return addr
				}
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
	t.Fatalf("%s did not start:\n%s", s.name, logs)
	return ""
}

func running(name string) bool {
	out, err := exec.Command("docker", "inspect", "-f", "{{.State.Running}}", name).Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// clientHelloProbe is a TLS record header with a short, invalid handshake.
// Any TLS server answers it with an alert, which is all the probe needs.
var clientHelloProbe = []byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00}

func run(t *testing.T, name string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return string(out), ee.ExitCode()
		}
		t.Fatalf("%s %v: %v", name, args, err)
	}
	return string(out), 0
}

// openssl cross-checks the handshake with the openssl command line:
// `openssl s_client -groups X25519MLKEM768`. It needs OpenSSL 3.5 or later
// and skips otherwise.
func openssl(t *testing.T, addr string, wantPQ bool) {
	t.Helper()
	path, err := exec.LookPath("openssl")
	if err != nil {
		t.Log("openssl not installed; skipping cross-check")
		return
	}
	ver, _ := exec.Command(path, "version").Output()
	var major, minor int
	fmt.Sscanf(strings.TrimPrefix(string(ver), "OpenSSL "), "%d.%d", &major, &minor)
	if major < 3 || (major == 3 && minor < 5) {
		t.Logf("%s is older than 3.5; skipping cross-check", strings.TrimSpace(string(ver)))
		return
	}
	cmd := exec.Command(path, "s_client", "-connect", addr, "-groups", "X25519MLKEM768", "-brief")
	cmd.Stdin = strings.NewReader("")
	out, _ := cmd.CombinedOutput()
	got := strings.Contains(string(out), "Negotiated TLS1.3 group: X25519MLKEM768")
	if got != wantPQ {
		t.Errorf("openssl s_client: negotiated X25519MLKEM768 = %v, want %v\n%s", got, wantPQ, out)
	}
}

// writeCert writes a self-signed ECDSA certificate for localhost as
// cert.pem, key.pem and combined.pem (for HAProxy).
func writeCert(t *testing.T, dir string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	for name, data := range map[string][]byte{
		"cert.pem":     cert,
		"key.pem":      keyPEM,
		"combined.pem": append(append([]byte{}, cert...), keyPEM...),
	} {
		// Readable by the non-root users the server images run as.
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
