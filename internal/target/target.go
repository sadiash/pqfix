// Package target decides, for each finding that names X25519MLKEM768 in an
// OpenSSL group list, whether the server's OpenSSL can take that name.
//
// OpenSSL before 3.5 rejects the name, and nginx and HAProxy then refuse to
// start. So pqfix names the group only when it knows the OpenSSL version is
// 3.5 or later. Otherwise it uses the finding's Safe fix, which leaves the
// choice to OpenSSL's defaults: X25519MLKEM768 from 3.5, classical groups
// before.
package target

import (
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/sadiash/pqfix/internal/finding"
)

// Version is an OpenSSL version. The zero value means unknown.
type Version struct {
	Major, Minor, Patch int
	Known               bool
}

func (v Version) String() string {
	if !v.Known {
		return "unknown"
	}
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// HasMLKEM reports whether this OpenSSL accepts the name X25519MLKEM768.
func (v Version) HasMLKEM() bool {
	return v.Known && (v.Major > 3 || (v.Major == 3 && v.Minor >= 5))
}

var versionRE = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)

// Parse reads a version such as "3.5", "3.5.9" or "OpenSSL 3.5.9 1 Jul 2025".
func Parse(s string) (Version, error) {
	m := versionRE.FindStringSubmatch(s)
	if m == nil {
		return Version{}, fmt.Errorf("%q is not an OpenSSL version such as 3.5", s)
	}
	v := Version{Known: true}
	v.Major, _ = strconv.Atoi(m[1])
	v.Minor, _ = strconv.Atoi(m[2])
	if m[3] != "" {
		v.Patch, _ = strconv.Atoi(m[3])
	}
	return v, nil
}

// Source is an OpenSSL version and where pqfix learned it.
type Source struct {
	Version Version
	From    string // "--openssl", "nginx -V", "haproxy -vv", or "" when unknown
}

// Detect asks the nginx and haproxy binaries on PATH which OpenSSL they
// use. A missing binary gives an unknown Source. pqfix calls it only for
// --openssl local, because the scanning machine may not be the server.
func Detect() (nginx, haproxy Source) {
	if out, err := exec.Command("nginx", "-V").CombinedOutput(); err == nil {
		if v, ok := parseNginx(string(out)); ok {
			nginx = Source{v, "nginx -V"}
		}
	}
	if out, err := exec.Command("haproxy", "-vv").CombinedOutput(); err == nil {
		if v, ok := parseHAProxy(string(out)); ok {
			haproxy = Source{v, "haproxy -vv"}
		}
	}
	return nginx, haproxy
}

// parseNginx reads `nginx -V` output. "running with OpenSSL" (the library
// loaded now) wins over "built with OpenSSL".
func parseNginx(out string) (Version, bool) {
	for _, key := range []string{"running with OpenSSL", "built with OpenSSL"} {
		if i := strings.Index(out, key); i >= 0 {
			if v, err := Parse(out[i+len(key):]); err == nil {
				return v, true
			}
		}
	}
	return Version{}, false
}

// parseHAProxy reads `haproxy -vv` output. "Running on" wins over "Built with".
func parseHAProxy(out string) (Version, bool) {
	for _, key := range []string{"Running on SSL library version", "Built with SSL library version"} {
		i := strings.Index(out, key)
		if i < 0 {
			continue
		}
		line := out[i:]
		if j := strings.IndexByte(line, '\n'); j >= 0 {
			line = line[:j]
		}
		if k := strings.Index(line, "OpenSSL"); k >= 0 {
			if v, err := Parse(line[k:]); err == nil {
				return v, true
			}
		}
	}
	return Version{}, false
}

// Resolve picks the fix for every finding that has a Safe fix. nginx rules
// use the nginx source, HAProxy rules the haproxy source. A finding keeps
// its main Fix only when its source says OpenSSL 3.5 or later; otherwise
// Safe replaces it and the Reason says why. Safe is cleared either way.
func Resolve(fs []finding.Finding, nginx, haproxy Source) []finding.Finding {
	out := make([]finding.Finding, len(fs))
	for i, f := range fs {
		out[i] = f
		if f.Safe == nil {
			continue
		}
		src := nginx
		server := "nginx"
		if strings.HasPrefix(f.Rule, "haproxy/") {
			src, server = haproxy, "HAProxy"
		}
		g := &out[i]
		if !src.Version.HasMLKEM() {
			g.Fix = f.Safe
			g.Proposed = f.SafeProposed
			g.Requires = ""
			g.Reason = strings.TrimSuffix(f.Reason, ".") + ". " + safeNote(src, server)
		}
		g.Safe, g.SafeProposed = nil, ""
	}
	return out
}

func safeNote(src Source, server string) string {
	if !src.Version.Known {
		return fmt.Sprintf("pqfix does not know which OpenSSL your %s server uses, so the fix lets OpenSSL choose its default groups, which include X25519MLKEM768 from OpenSSL 3.5; pass --openssl 3.5 to name the group instead.", server)
	}
	return fmt.Sprintf("%s reports OpenSSL %s, which rejects the name X25519MLKEM768, so the fix lets OpenSSL choose its default groups, which include X25519MLKEM768 once OpenSSL is 3.5 or later.", src.From, src.Version)
}
