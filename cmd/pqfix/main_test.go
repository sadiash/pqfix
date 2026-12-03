package main

import (
	"bytes"
	"strings"
	"testing"
)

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
