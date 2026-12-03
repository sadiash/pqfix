package repo

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOpenSkipsDirs(t *testing.T) {
	root := t.TempDir()
	write(t, root, "main.tf", "x")
	write(t, root, "deploy/nginx.conf", "x")
	write(t, root, ".git/config", "x")
	write(t, root, "node_modules/a/nginx.conf", "x")
	write(t, root, ".terraform/modules/x.tf", "x")
	if err := os.Symlink(filepath.Join(root, "main.tf"), filepath.Join(root, "link.tf")); err != nil {
		t.Fatal(err)
	}

	r, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"deploy/nginx.conf", "main.tf"}
	if !reflect.DeepEqual(r.Files, want) {
		t.Errorf("Files = %v, want %v", r.Files, want)
	}
}

func TestOpenSingleFile(t *testing.T) {
	root := t.TempDir()
	write(t, root, "nginx.conf", "x")
	r, err := Open(filepath.Join(root, "nginx.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.Files, []string{"nginx.conf"}) {
		t.Errorf("Files = %v", r.Files)
	}
}

func TestInside(t *testing.T) {
	r := &Repo{Root: "/src/app"}
	for p, want := range map[string]bool{
		"conf/x.conf":     true,
		"/src/app/a.conf": true,
		"../other.conf":   false,
		"/etc/nginx.conf": false,
		"a/../../b":       false,
		"..foo/x":         true,
	} {
		if got := r.Inside(p); got != want {
			t.Errorf("Inside(%q) = %v, want %v", p, got, want)
		}
	}
}
