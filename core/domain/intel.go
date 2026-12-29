package domain

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// Package ecosystems as OSV names them.
const (
	EcosystemPyPI     = "PyPI"
	EcosystemNPM      = "npm"
	EcosystemCratesIO = "crates.io"
	EcosystemGo       = "Go"
)

// PackageRef names one package version in an ecosystem ("PyPI", "npm").
// An empty Version means unpinned.
type PackageRef struct {
	Ecosystem string
	Name      string
	Version   string
}

// Key is the ecosystem-scoped package key used for matching.
func (p PackageRef) Key() string { return PackageKey(p.Ecosystem, p.Name) }

// PackageKey normalizes a package key: PyPI names are case-insensitive and
// treat "-", "_" and "." alike (PEP 503); npm names are case-sensitive.
func PackageKey(ecosystem, name string) string {
	if strings.EqualFold(ecosystem, "PyPI") {
		name = strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(name))
		ecosystem = "PyPI"
	}
	return ecosystem + "/" + name
}

// Advisory is one published vulnerability or malicious-package report
// (OSV schema subset: GHSA, PYSEC, CVE, MAL ids).
type Advisory struct {
	ID        string
	Aliases   []string
	Summary   string
	Severity  Severity
	Malicious bool // OpenSSF malicious-packages (MAL-*) entry
	Published time.Time
	Modified  time.Time
	Affected  []AffectedPackage
}

// AffectedPackage lists the affected versions of one package.
type AffectedPackage struct {
	Ecosystem string
	Name      string
	Versions  []string       // explicit affected versions
	Ranges    []VersionRange // ECOSYSTEM or SEMVER ranges
}

// VersionRange is one [Introduced, Fixed) or [Introduced, LastAffected] range.
// An empty Introduced means "from the first version".
type VersionRange struct {
	Introduced   string
	Fixed        string
	LastAffected string
}

// Affects reports whether the advisory applies to p, and the first fixed
// version when known. An unpinned package matches only a malicious-package
// report that covers every version (a package published to attack). Reports
// on specific compromised releases of a legitimate package, and all
// vulnerabilities, need the installed version (pin it or use a lock file).
func (a Advisory) Affects(p PackageRef) (bool, string) {
	for _, ap := range a.Affected {
		if PackageKey(ap.Ecosystem, ap.Name) != p.Key() {
			continue
		}
		if p.Version == "" {
			if a.Malicious && allVersions(ap) {
				return true, ""
			}
			continue
		}
		if slices.Contains(ap.Versions, p.Version) {
			return true, firstFixed(ap)
		}
		for _, r := range ap.Ranges {
			if r.Introduced != "" && r.Introduced != "0" && CompareVersions(p.Version, r.Introduced) < 0 {
				continue
			}
			switch {
			case r.Fixed != "" && CompareVersions(p.Version, r.Fixed) < 0:
				return true, r.Fixed
			case r.LastAffected != "" && CompareVersions(p.Version, r.LastAffected) <= 0:
				return true, ""
			case r.Fixed == "" && r.LastAffected == "":
				return true, ""
			}
		}
		if a.Malicious && len(ap.Versions) == 0 && len(ap.Ranges) == 0 {
			return true, ""
		}
	}
	return false, ""
}

// allVersions reports whether ap covers every version of the package.
func allVersions(ap AffectedPackage) bool {
	if len(ap.Versions) > 0 {
		return false
	}
	if len(ap.Ranges) == 0 {
		return true
	}
	for _, r := range ap.Ranges {
		if (r.Introduced == "" || r.Introduced == "0") && r.Fixed == "" && r.LastAffected == "" {
			return true
		}
	}
	return false
}

func firstFixed(ap AffectedPackage) string {
	for _, r := range ap.Ranges {
		if r.Fixed != "" {
			return r.Fixed
		}
	}
	return ""
}

// CompareVersions orders dotted versions such as 1.2.10 > 1.2.9 and
// 1.0.0rc1 < 1.0.0. It covers SemVer and common PEP 440 forms; it is a
// matching aid, not a full PEP 440 implementation.
func CompareVersions(a, b string) int {
	as, bs := versionParts(a), versionParts(b)
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y versionPart
		if i < len(as) {
			x = as[i]
		} else {
			x = versionPart{num: 0, release: true}
		}
		if i < len(bs) {
			y = bs[i]
		} else {
			y = versionPart{num: 0, release: true}
		}
		if c := x.cmp(y); c != 0 {
			return c
		}
	}
	return 0
}

type versionPart struct {
	num     int
	text    string
	release bool // numeric part; text parts (rc, beta, dev) sort before releases
}

func (p versionPart) cmp(o versionPart) int {
	switch {
	case p.release && !o.release:
		return 1
	case !p.release && o.release:
		return -1
	case !p.release && p.text != o.text:
		pr, or := preRank(p.text), preRank(o.text)
		if pr == or {
			return strings.Compare(p.text, o.text)
		}
		if pr < or {
			return -1
		}
		return 1
	case p.num < o.num:
		return -1
	case p.num > o.num:
		return 1
	}
	return 0
}

// preRank orders pre-release tags: dev < alpha < beta < rc.
func preRank(t string) int {
	switch t {
	case "dev":
		return 0
	case "a", "alpha":
		return 1
	case "b", "beta":
		return 2
	case "c", "rc", "pre", "preview":
		return 3
	}
	return 4
}

func versionParts(v string) []versionPart {
	v = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 { // build metadata does not order
		v = v[:i]
	}
	var out []versionPart
	for i := 0; i < len(v); {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			j := i
			for j < len(v) && v[j] >= '0' && v[j] <= '9' {
				j++
			}
			n, _ := strconv.Atoi(v[i:j])
			out = append(out, versionPart{num: n, release: true})
			i = j
		case c >= 'a' && c <= 'z':
			j := i
			for j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
				j++
			}
			t := v[i:j]
			if t == "post" { // 1.0.post1 sorts after 1.0
				out = append(out, versionPart{num: 0, release: true})
			} else {
				out = append(out, versionPart{text: t})
			}
			i = j
		default:
			i++
		}
	}
	return out
}
