package apply

import (
	"errors"
	"os/exec"
	"strings"
)

// ErrNotGit means the directory is not inside a git work tree.
var ErrNotGit = errors.New("not inside a git repository")

// Dirty returns the paths git reports as changed or untracked in the work
// tree holding dir. It returns ErrNotGit if dir is not in a git work tree or
// git is not installed.
func Dirty(dir string) ([]string, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return nil, ErrNotGit
	}
	check := exec.Command("git", "-C", dir, "rev-parse", "--is-inside-work-tree")
	if out, err := check.Output(); err != nil || strings.TrimSpace(string(out)) != "true" {
		return nil, ErrNotGit
	}
	out, err := exec.Command("git", "-C", dir, "status", "--porcelain").Output()
	if err != nil {
		return nil, err
	}
	var dirty []string
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if len(line) > 3 {
			dirty = append(dirty, line[3:])
		}
	}
	return dirty, nil
}
