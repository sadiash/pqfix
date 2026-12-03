// Package apply writes fixes into files and produces unified diffs.
package apply

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

// Change is one file pqfix rewrote.
type Change struct {
	File  string // relative path
	Lines int    // lines changed
	Diff  string // unified diff
}

// Skip is a fixable finding pqfix did not apply.
type Skip struct {
	Finding finding.Finding
	Reason  string
}

// Result lists what Apply did.
type Result struct {
	Changes []Change
	Skips   []Skip
}

// Apply writes every fixable finding into its file. A fix is applied only if
// its line still reads Fix.Old. Each file is written once, through a
// temporary file and a rename, and keeps its permissions and line endings.
func Apply(r *repo.Repo, fs []finding.Finding) (Result, error) {
	byFile := map[string][]finding.Finding{}
	var files []string
	for _, f := range fs {
		if f.Status != finding.Fixable || f.Fix == nil {
			continue
		}
		if _, ok := byFile[f.File]; !ok {
			files = append(files, f.File)
		}
		byFile[f.File] = append(byFile[f.File], f)
	}
	sort.Strings(files)

	var res Result
	for _, file := range files {
		src, err := r.Read(file)
		if err != nil {
			return res, err
		}
		out, applied, skips := Lines(string(src), byFile[file])
		res.Skips = append(res.Skips, skips...)
		if applied == 0 {
			continue
		}
		if err := writeFile(r.Abs(file), []byte(out)); err != nil {
			return res, err
		}
		res.Changes = append(res.Changes, Change{
			File:  file,
			Lines: applied,
			Diff:  Diff(file, string(src), out),
		})
	}
	return res, nil
}

// Lines applies fixes to src and returns the new text, the number of lines
// changed and the fixes it skipped. Several fixes on one line are merged
// when each changes a different part of the line.
func Lines(src string, fs []finding.Finding) (string, int, []Skip) {
	lines := strings.Split(src, "\n")
	var skips []Skip
	byLine := map[int][]finding.Finding{}
	var order []int
	for _, f := range fs {
		i := f.Line - 1
		if i < 0 || i >= len(lines) {
			skips = append(skips, Skip{f, "line is past the end of the file"})
			continue
		}
		if _, ok := byLine[i]; !ok {
			order = append(order, i)
		}
		byLine[i] = append(byLine[i], f)
	}

	applied := 0
	for _, i := range order {
		cur, cr := strings.CutSuffix(lines[i], "\r")
		var edits []edit
		for _, f := range byLine[i] {
			if cur != f.Fix.Old {
				skips = append(skips, Skip{f, "the line changed since the scan"})
				continue
			}
			e := lineEdit(f.Fix.Old, f.Fix.New)
			e.f = f
			if e.overlapsAny(edits) {
				skips = append(skips, Skip{f, "another fix changes the same part of this line"})
				continue
			}
			edits = append(edits, e)
		}
		if len(edits) == 0 {
			continue
		}
		// Apply from the end of the line so earlier offsets stay valid.
		sort.Slice(edits, func(a, b int) bool { return edits[a].start > edits[b].start })
		for _, e := range edits {
			cur = cur[:e.start] + e.text + cur[e.end:]
		}
		if cr {
			cur += "\r"
		}
		lines[i] = cur
		applied++
	}
	return strings.Join(lines, "\n"), applied, skips
}

// edit replaces old[start:end] with text.
type edit struct {
	start, end int
	text       string
	f          finding.Finding
}

// lineEdit finds the one region where old and new differ.
func lineEdit(old, new string) edit {
	p := 0
	for p < len(old) && p < len(new) && old[p] == new[p] {
		p++
	}
	q := 0
	for q < len(old)-p && q < len(new)-p && old[len(old)-1-q] == new[len(new)-1-q] {
		q++
	}
	return edit{start: p, end: len(old) - q, text: new[p : len(new)-q]}
}

// overlapsAny reports whether e touches the region of any other edit. Two
// insertions at the same point count as overlapping.
func (e edit) overlapsAny(others []edit) bool {
	for _, o := range others {
		if e.start < o.end && o.start < e.end {
			return true
		}
		if e.start == o.start || e.end == o.end {
			return true
		}
	}
	return false
}

// writeFile replaces path with data, keeping its permissions.
func writeFile(path string, data []byte) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pqfix-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), info.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
