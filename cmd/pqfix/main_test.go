package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sadiash/pqfix/internal/target"
)

func TestMain(m *testing.M) {
	detect = func() (target.Source, target.Source) { return target.Source{}, target.Source{} }
	os.Exit(m.Run())
}

func TestRun(t *testing.T) {
	empty := t.TempDir()
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"version", []string{"--version"}, 0, "pqfix dev", ""},
		{"help", []string{"--help"}, 0, "", "Usage:"},
		{"unknown flag", []string{"--nope"}, 2, "", "Usage:"},
		{"two paths", []string{"a", "b"}, 2, "", "one path"},
		{"json and sarif", []string{"--json", "--sarif"}, 2, "", "not both"},
		{"write and json", []string{"--write", "--json"}, 2, "", "cannot be combined"},
		{"force alone", []string{"--force"}, 2, "", "only applies"},
		{"missing path", []string{empty + "/nope"}, 2, "", "no such file"},
		{"clean dir", []string{empty}, 0, "No settings", ""},
		{"flag after path", []string{empty, "--json"}, 0, `"findings": []`, ""},
		{"sarif", []string{"--sarif", empty}, 0, `"version": "2.1.0"`, ""},
		{"bad openssl", []string{"--openssl", "latest", empty}, 2, "", "--openssl"},
		{"openssl local", []string{"--openssl", "local", empty}, 0, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tt.args, &stdout, &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr %q)", code, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

const brokenNginx = "server {\n    ssl_ecdh_curve X25519:prime256v1;\n}\n"
const fixedNginx = "server {\n    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n}\n"

// gitRepo makes a committed git repo holding nginx.conf.
func gitRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(brokenNginx), 0o644)
	for _, args := range [][]string{
		{"init", "-q"}, {"add", "."}, {"commit", "-q", "-m", "x"},
	} {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	return dir
}

func runIn(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestWriteCleanTree(t *testing.T) {
	dir := gitRepo(t)
	code, out, errOut := runIn(t, "--write", "--openssl", "3.5", dir)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if !strings.Contains(out, "--- a/nginx.conf") || !strings.Contains(out, "+    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;") {
		t.Errorf("diff = %q", out)
	}
	if !strings.Contains(errOut, "fixed 1 line in 1 file") || !strings.Contains(errOut, "OpenSSL 3.5") {
		t.Errorf("stderr = %q", errOut)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "nginx.conf"))
	if string(got) != fixedNginx {
		t.Errorf("file = %q", got)
	}

	// A second scan finds nothing and a second write has nothing to do.
	if code, _, _ := runIn(t, dir); code != 0 {
		t.Errorf("rescan exit %d, want 0", code)
	}
}

func TestWriteRefusesDirtyTree(t *testing.T) {
	dir := gitRepo(t)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	code, _, errOut := runIn(t, "--write", dir)
	if code != 2 || !strings.Contains(errOut, "uncommitted") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "nginx.conf"))
	if string(got) != brokenNginx {
		t.Error("file changed despite dirty tree")
	}
	if code, _, errOut := runIn(t, "--write", "--force", dir); code != 0 {
		t.Fatalf("--force: exit %d, stderr %q", code, errOut)
	}
}

func TestWriteRefusesOutsideGit(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(brokenNginx), 0o644)
	code, _, errOut := runIn(t, "--write", dir)
	if code != 2 || !strings.Contains(errOut, "not in a git repository") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}

func TestWriteNothingToFix(t *testing.T) {
	dir := t.TempDir()
	code, _, errOut := runIn(t, "--write", dir)
	if code != 0 || !strings.Contains(errOut, "nothing to fix") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}

func TestScanExitCodes(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(brokenNginx), 0o644)
	code, out, _ := runIn(t, dir)
	if code != 1 || !strings.Contains(out, "nginx.conf:2") {
		t.Errorf("exit %d, out %q", code, out)
	}
}

// Without a known OpenSSL 3.5, pqfix must not name the group: OpenSSL 3.0
// rejects it and nginx would not start. It writes auto instead.
func TestWriteSafeWhenOpenSSLUnknown(t *testing.T) {
	dir := gitRepo(t)
	code, out, errOut := runIn(t, "--write", dir)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if !strings.Contains(out, "+    ssl_ecdh_curve auto;") {
		t.Errorf("diff = %q", out)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "nginx.conf"))
	if strings.Contains(string(got), "X25519MLKEM768") {
		t.Errorf("file names the group without a known OpenSSL 3.5: %q", got)
	}
}

func TestOpenSSLOld(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(brokenNginx), 0o644)
	code, out, _ := runIn(t, "--openssl", "3.0.15", dir)
	if code != 1 || !strings.Contains(out, "+ ssl_ecdh_curve auto;") || !strings.Contains(out, "OpenSSL 3.0.15") {
		t.Errorf("exit %d, out %q", code, out)
	}
}

// Without --openssl, pqfix must not read the local nginx: on a CI runner
// that nginx is not the server the config is for.
func TestNoDetectWithoutFlag(t *testing.T) {
	called := false
	old := detect
	detect = func() (target.Source, target.Source) {
		called = true
		v, _ := target.Parse("3.5")
		return target.Source{Version: v, From: "nginx -V"}, target.Source{}
	}
	defer func() { detect = old }()

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(brokenNginx), 0o644)
	if _, out, _ := runIn(t, dir); called || !strings.Contains(out, "ssl_ecdh_curve auto;") {
		t.Errorf("detect called = %v, out %q", called, out)
	}
	if _, out, _ := runIn(t, "--openssl", "local", dir); !called || strings.Contains(out, "ssl_ecdh_curve auto;") {
		t.Errorf("--openssl local: detect called = %v, out %q", called, out)
	}
}
