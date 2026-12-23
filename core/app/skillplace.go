package app

import (
	"cmp"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// lineSuffix is a line, a line and a column, or a line anchor at the end of
// a location: file:12, file:12:5, file#L12, file#L12-L20.
var lineSuffix = regexp.MustCompile(`(?::\d+(?::\d+)?|#L\d+(?:-L?\d+)?)$`)

// windowsDrive is an absolute Windows path, with either slash.
var windowsDrive = regexp.MustCompile(`^[A-Za-z]:/`)

// hitKind is how a location stands to one skill's folder.
type hitKind int

const (
	// hitAbove: the location is a folder that holds the skill's folder.
	hitAbove hitKind = iota
	// hitFolder: the location is the skill's folder itself.
	hitFolder
	// hitListed: a file or folder under it that the listing names, or one
	// under a folder or a link that the listing names and that is never read
	// (through a link, it only counts as inside: see locate).
	hitListed
	// hitInside: somewhere under it that the listing does not name. That
	// can be a file of the skill named in a form that is not known here, so
	// it stands for the whole skill.
	hitInside
)

// hit is one skill that a location names, and where under its folder.
type hit struct {
	skill int
	rel   string // under the skill's folder, as a key; "" for the folder itself or one above it
	kind  hitKind
}

// spot is where a location is among the skills: the hits of its best reading.
// A location that cannot be placed in or above any skill has none, and placed
// is false; so is one that only a reading through a link that a skill lists
// places, which keeps those hits.
type spot struct {
	hits   []hit
	placed bool
}

// placer names the skills' folders and the findings' locations in one form,
// and finds where a location is among the skills. A key is a place as the
// source names it (links followed, Unicode NFC), lowercased: a disk that
// ignores case names one file in either, and on one that does not, the
// lowercased match only holds back more.
type placer struct {
	src ports.SkillSource
	// bases are what a relative location is read against: the working
	// directory, then the scanned folder.
	bases []string
	// dirs are each skill's folder in every form that it was reached by, and
	// files its listed files and folders, by key.
	dirs  [][]string
	files []listing
	// placed keeps what the source said of each path, which many findings
	// share.
	placed map[string]placeAnswer
}

// listing is what a skill's listing names, by key: its files and the folders
// that hold them, the folders and links that are listed whole and never
// read, and of those the links.
type listing struct {
	names, closed, links map[string]bool
	// paths are the listed files' paths as the listing writes them.
	paths map[string]string
}

type placeAnswer struct {
	place  string
	exists bool
}

func newPlacer(src ports.SkillSource, t ports.ScanTarget, skills []domain.SkillRef) *placer {
	cwd := domain.PlacePath(t.Cwd, ".")
	root := absText(cwd, filepath.ToSlash(cmp.Or(t.Root, t.Ref)))
	p := &placer{src: src, placed: map[string]placeAnswer{}}
	for _, b := range []string{cwd, root, absText(cwd, filepath.ToSlash(t.Ref))} {
		if b != "" && !slices.Contains(p.bases, b) {
			p.bases = append(p.bases, b)
		}
		if b != "" && domain.IsSkillMD(path.Base(b)) {
			p.bases = append(p.bases, path.Dir(path.Clean(b)))
		}
	}
	for _, s := range skills {
		var keys []string
		dir := root
		if s.Rel != "" {
			dir = strings.TrimSuffix(root, "/") + "/" + s.Rel
		}
		for _, d := range []string{dir, absText(cwd, filepath.ToSlash(s.Dir))} {
			if d == "" {
				continue
			}
			ks, _ := p.keys(d)
			keys = append(keys, ks...)
		}
		slices.Sort(keys)
		p.dirs = append(p.dirs, slices.Compact(keys))
		l := listing{names: map[string]bool{}, closed: map[string]bool{}, links: map[string]bool{}, paths: map[string]string{}}
		for _, f := range s.Files {
			name := strings.ToLower(src.Fold(f.Path))
			l.paths[name] = f.Path
			for n := name; n != "." && n != "/" && n != ""; n = path.Dir(n) {
				l.names[n] = true
			}
			if f.Folder || f.Link {
				l.closed[name] = true
			}
			if f.Link {
				l.links[name] = true
			}
		}
		p.files = append(p.files, l)
	}
	return p
}

// absText is p made absolute against base, as text: a path that is absolute
// already, a Windows one and one in the home folder stay as they are. Nothing
// is cleaned, so that the source follows a ".." after a link as the system
// does.
func absText(base, p string) string {
	if p == "" || isAbsText(p) {
		return p
	}
	return strings.TrimSuffix(base, "/") + "/" + p
}

// isAbsText says whether p, with forward slashes, is absolute on some system
// or starts at the home folder.
func isAbsText(p string) bool {
	return path.IsAbs(p) || windowsDrive.MatchString(p) || p == "~" || strings.HasPrefix(p, "~/")
}

// keys are the keys of p, an absolute path: as written and cleaned, and as
// the source places it; and whether it exists.
func (p *placer) keys(abs string) ([]string, bool) {
	a, ok := p.placed[abs]
	if !ok {
		a.place, a.exists = p.src.Place(abs)
		p.placed[abs] = a
	}
	placed, exists := a.place, a.exists
	ks := []string{strings.ToLower(placed)}
	if !strings.HasPrefix(abs, "~") {
		ks = append(ks, strings.ToLower(p.src.Fold(path.Clean(abs))))
	}
	slices.Sort(ks)
	return slices.Compact(ks), exists
}

// reading is one way to read a location: as a path that is absolute, and
// whether a line suffix was cut from it.
type reading struct {
	abs string
	cut bool
}

// readings are the ways to read a location as a path: slashes for
// backslashes, without a file:// scheme, with and without a line suffix,
// against each base when it is relative. None means that it names no path
// on this disk: it is empty, a URL, a member of an archive or of another
// user's home folder.
func (p *placer) readings(loc string) []reading {
	s := strings.ReplaceAll(loc, `\`, "/")
	if len(s) >= len("file://") && strings.EqualFold(s[:len("file://")], "file://") {
		s = s[len("file://"):]
		if rest, ok := strings.CutPrefix(s, "localhost/"); ok {
			s = "/" + rest
		}
	}
	if s == "" || strings.Contains(s, "://") || strings.Contains(s, "!/") || strings.HasPrefix(s, "~") && s != "~" && !strings.HasPrefix(s, "~/") {
		return nil
	}
	texts := []reading{{abs: s}}
	if u, err := url.PathUnescape(s); err == nil && u != s {
		texts = append(texts, reading{abs: u})
	}
	for _, r := range texts {
		if m := lineSuffix.FindStringIndex(r.abs); m != nil && m[0] > 0 {
			texts = append(texts, reading{abs: r.abs[:m[0]], cut: true})
		}
	}
	var out []reading
	for _, r := range texts {
		if isAbsText(r.abs) {
			out = append(out, r)
			continue
		}
		for _, b := range p.bases {
			out = append(out, reading{abs: absText(b, r.abs), cut: r.cut})
		}
	}
	return out
}

// locate places a location among the skills. Of its readings, those that
// name a skill's folder, a folder above one or a listed file count first;
// only when none does, those that fall somewhere inside a skill; and when
// none of those either, the location cannot be placed. A reading with a cut
// line suffix counts only when what is left exists or is listed. A reading
// through a link that a skill lists names a place that is never read: it
// counts with those inside a skill, so it never outranks the reading with
// the link followed, and when only such readings place the location, it is
// not placed (the link points where no skill is known to be).
func (p *placer) locate(loc string) spot {
	var best []hit
	bestClass, direct := 3, false
	for _, r := range p.readings(loc) {
		ks, exists := p.keys(r.abs)
		for _, k := range ks {
			hs := p.hits(k)
			class := 3
			for _, h := range hs {
				if h.kind == hitInside {
					class = min(class, 2)
				} else {
					class = 1
				}
			}
			if class == 3 || r.cut && !exists && class != 1 {
				continue
			}
			linked := p.throughLink(hs)
			if linked {
				class = 2
			}
			switch {
			case class < bestClass:
				best, bestClass, direct = hs, class, !linked
			case class == bestClass:
				best, direct = append(best, hs...), direct || !linked
			}
		}
	}
	return spot{hits: best, placed: bestClass < 3 && direct}
}

// throughLink says whether hs place a key at a link that its skill lists or
// under one.
func (p *placer) throughLink(hs []hit) bool {
	return slices.ContainsFunc(hs, func(h hit) bool { return h.kind == hitListed && under(p.files[h.skill].links, h.rel) })
}

// hits are the skills that the key k names: those whose folder it is or is
// above, and the deepest one whose folder holds it.
func (p *placer) hits(k string) []hit {
	var hs []hit
	for i, ds := range p.dirs {
		for _, d := range ds {
			if k == d {
				hs = append(hs, hit{skill: i, kind: hitFolder})
				break
			}
			if k == "/" || strings.HasPrefix(d, k+"/") {
				hs = append(hs, hit{skill: i, kind: hitAbove})
				break
			}
		}
	}
	in, inLen, rel := -1, -1, ""
	for i, ds := range p.dirs {
		for _, d := range ds {
			if strings.HasPrefix(k, d+"/") && len(d) > inLen {
				in, inLen, rel = i, len(d), k[len(d)+1:]
			}
		}
	}
	if in < 0 {
		return hs
	}
	kind := hitInside
	// A folder that holds a nested skill is a folder that is known.
	if len(hs) > 0 || p.listed(in, rel) {
		kind = hitListed
	}
	return append(hs, hit{skill: in, rel: rel, kind: kind})
}

// listed says whether rel names a listed file of skill i, a folder of listed
// files, or a place under a listed folder or link, which is never read.
func (p *placer) listed(i int, rel string) bool {
	return p.files[i].names[rel] || under(p.files[i].closed, rel)
}

// under says whether rel, a key under a skill's folder, is in set or lies
// under a folder that is.
func under(set map[string]bool, rel string) bool {
	for n := rel; n != "." && n != "/" && n != ""; n = path.Dir(n) {
		if set[n] {
			return true
		}
	}
	return false
}

// name is the file of a hit under its skill's folder as the listing writes
// it, or as a key when the listing does not name it.
func (p *placer) name(h hit) string {
	if n, ok := p.files[h.skill].paths[h.rel]; ok {
		return n
	}
	return h.rel
}

// listedName is the file of a hit as the listing writes it, or of the
// deepest listed folder or link that holds it, or "" for the skill: nothing
// of the location's own text is in it.
func (p *placer) listedName(h hit) string {
	for n := h.rel; n != "." && n != "/" && n != ""; n = path.Dir(n) {
		if s, ok := p.files[h.skill].paths[n]; ok {
			return s
		}
	}
	return ""
}

// secretHolds are, for each skill, the files and folders under its folder to
// hold back for the findings of a detection that means a plaintext secret;
// "" holds back the whole skill. A finding that names a listed file holds
// back that file; one that falls in a skill's folder but names nothing that
// is listed, or names the skill's folder or one above it, holds back the
// whole skill; one that cannot be placed in or above any skill (an empty
// location, a URL, a member of an archive, a place outside the scanned
// folder, a file of the scanned folder outside every skill) holds back every
// skill: where the secret is is not known, so nothing that it could be in is
// sent. secret[k] says whether the detection of finding k means a plaintext
// secret.
func secretHolds(nSkills int, secret []bool, spots []spot) [][]string {
	held := make([][]string, nSkills)
	for k := range spots {
		if !secret[k] {
			continue
		}
		if !spots[k].placed {
			for i := range held {
				held[i] = append(held[i], "")
			}
			continue
		}
		for _, h := range spots[k].hits {
			rel := ""
			if h.kind == hitListed {
				rel = h.rel
			}
			held[h.skill] = append(held[h.skill], rel)
		}
	}
	return held
}
