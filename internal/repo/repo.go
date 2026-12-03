// Package repo lists the files pqfix scans.
package repo

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// MaxFileSize is the largest file pqfix reads. Config files are far smaller.
const MaxFileSize = 1 << 20

// skipDirs are directory names pqfix never enters.
var skipDirs = map[string]bool{
	".git":         true,
	".hg":          true,
	".svn":         true,
	".terraform":   true,
	"node_modules": true,
	"vendor":       true,
}

// Repo is a set of files under one root.
type Repo struct {
	// Root is the absolute path of the scan root.
	Root string
	// Files are paths relative to Root, with forward slashes, sorted.
	Files []string
}

// Open lists the regular files under path. If path is a file, the repo
// holds that one file and Root is its directory. Symlinks are skipped.
func Open(path string) (*Repo, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return &Repo{Root: filepath.Dir(abs), Files: []string{filepath.Base(abs)}}, nil
	}

	r := &Repo{Root: abs}
	err = filepath.WalkDir(abs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == abs {
				return err
			}
			return nil // unreadable entry: skip it
		}
		if d.IsDir() {
			if p != abs && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > MaxFileSize {
			return nil
		}
		rel, err := filepath.Rel(abs, p)
		if err != nil {
			return err
		}
		r.Files = append(r.Files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// Read returns the contents of a file given by its relative path.
func (r *Repo) Read(rel string) ([]byte, error) {
	return os.ReadFile(r.Abs(rel))
}

// Abs returns the absolute path for a relative path.
func (r *Repo) Abs(rel string) string {
	return filepath.Join(r.Root, filepath.FromSlash(rel))
}

// Has reports whether rel is one of the repo's files.
func (r *Repo) Has(rel string) bool {
	for _, f := range r.Files {
		if f == rel {
			return true
		}
	}
	return false
}

// Inside reports whether an absolute or relative path stays inside Root
// after cleaning. Rules use it before following an include.
func (r *Repo) Inside(p string) bool {
	if !filepath.IsAbs(p) {
		p = filepath.Join(r.Root, p)
	}
	rel, err := filepath.Rel(r.Root, filepath.Clean(p))
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// ErrNotFound is returned by helpers when a file is not in the repo.
var ErrNotFound = errors.New("file not in repo")
