package app

import (
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"math/bits"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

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

// spot is where a location is among the skills: the hits of its best
// readings. A location that cannot be placed in or above any skill has none,
// and placed is false; so is one that a reading names only through a link
// (see locate), which keeps its hits.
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
	// listedBy are the skills that list each name, a file or a folder under
	// a skill's folder, by key, and longest is the longest such name: what a
	// location's text is matched against at its end (see endsInAnother).
	listedBy map[string][]int
	longest  int
	// placed keeps what the source said of each path, which many findings
	// share.
	placed map[string]placeAnswer
	// inside are the bases that lie in a skill's folder, each with the names
	// that the skill lists under it, as a relative location read against
	// that base would write them (see endsInBaseSkill). It is made on first
	// use.
	inside     []baseNames
	insideDone bool
	hash       nameHash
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
	p := &placer{src: src, placed: map[string]placeAnswer{}, listedBy: map[string][]int{}}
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
			disk, text, _ := p.keys(d)
			keys = append(keys, disk)
			if text != "" {
				keys = append(keys, text)
			}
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
		for n := range l.names {
			p.listedBy[n] = append(p.listedBy[n], len(p.files))
			p.longest = max(p.longest, len(n))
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

// keys are the keys of abs, an absolute path: disk, as the source places it
// (its links followed as the system follows them, so that a ".." after a link
// climbs from where the link points), and text, as written and cleaned, when
// that is another key ("" for a path in the home folder, which only the
// source names); and whether the place that the disk key names exists.
func (p *placer) keys(abs string) (disk, text string, exists bool) {
	a, ok := p.placed[abs]
	if !ok {
		a.place, a.exists = p.src.Place(abs)
		p.placed[abs] = a
	}
	disk = strings.ToLower(a.place)
	if !strings.HasPrefix(abs, "~") {
		if t := strings.ToLower(p.src.Fold(path.Clean(abs))); t != disk {
			text = t
		}
	}
	return disk, text, a.exists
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

// locate places a location among the skills. A reading is placed by its disk
// key, where the source says the path is. Its text key, where that is
// another, is the same path with no link followed; what separates the two is
// a link (one that a skill lists, one in a folder that the listing skips, or
// one that a ".." follows), so the text key counts at the disk key's class at
// best and never places the reading on its own. Of the readings, those that
// name a skill's folder, a folder above one or a listed file count first;
// only when none does, those that fall somewhere inside a skill. The location
// is not placed when no reading places it in or above a skill, and when any
// reading names such a place but its disk key does not place it there (it is
// in no skill, or under a link that a skill lists, which is never read): a
// link takes that reading where no skill is known to be, so where the file
// is, is not known, whatever the other readings say. A reading that names
// nothing that exists counts only when no reading names a place that does (a
// relative location read against the wrong base, an escape that was none),
// and one with a cut line suffix only when what is left exists or is listed.
// When no reading names a place that exists or that a listing names, and
// one of them falls in no skill, the location is not placed either: a
// relative location is read against the working directory and against the
// scanned folder, and with nothing to tell the two apart, the place may be
// the one outside every skill ("s1/gone.md" from above a scanned skill s2 is
// a place beside s2, or one in s2 that holds none of a skill nested in it).
//
// A location that is placed but names no place that exists may be two paths
// that a scanner wrote as one ("s1/run.sh /t/s2/notes.md", or one joined
// onto the other), which is placed by its start; a real file name with
// spaces is there. So each path that its text holds is placed too (see
// textParts): if one of them names a place that exists or a skill, and it is
// not placed or names a skill that the location does not, the location is
// not placed. So is one that holds more than maxTextParts of them, which
// bounds the work that a long location costs, and one whose text ends in a
// file or folder of another skill with no separator before it (see
// endsInAnother, and endsInBaseSkill for a base that is inside a skill).
func (p *placer) locate(loc string) spot {
	s, exists := p.place(loc)
	if !s.placed || exists {
		return s
	}
	if p.endsInAnother(loc, s.hits) || p.endsInBaseSkill(loc, s.hits) {
		s.placed = false
		return s
	}
	parts := textParts(loc)
	if len(parts) > maxTextParts {
		s.placed = false
		return s
	}
	for _, q := range parts {
		qs, qExists := p.place(q)
		if len(qs.hits) == 0 && !qExists {
			continue
		}
		if !qs.placed || slices.ContainsFunc(qs.hits, func(h hit) bool {
			return !slices.ContainsFunc(s.hits, func(g hit) bool { return g.skill == h.skill })
		}) {
			s.placed = false
			break
		}
	}
	return s
}

// endsInAnother says whether a reading of loc, as written or cleaned, ends
// in a file or folder that a skill other than those of hits lists, written
// under the name of that skill's folder: "s1/xs2/notes.md" ends in
// "s2/notes.md", a second path run into the first with no separator, which
// no part of the text names on its own. The folder's name may start
// anywhere in the text. It looks at the listing alone, and at the end of
// the text only as far as the longest listed name, so it reads nothing from
// the disk and costs a lookup for each slash there.
func (p *placer) endsInAnother(loc string, hits []hit) bool {
	for _, r := range p.readings(loc) {
		for _, t := range []string{r.abs, path.Clean(r.abs)} {
			t = strings.ToLower(p.src.Fold(t))
			for j := max(len(t)-p.longest-1, 0); j < len(t)-1; j++ {
				if t[j] != '/' {
					continue
				}
				for _, i := range p.listedBy[t[j+1:]] {
					if slices.ContainsFunc(hits, func(h hit) bool { return h.skill == i }) {
						continue
					}
					if slices.ContainsFunc(p.dirs[i], func(d string) bool { return strings.HasSuffix(t[:j], path.Base(d)) }) {
						return true
					}
				}
			}
		}
	}
	return false
}

// baseNames is a base that lies in a skill's folder, and the names that the
// skill lists at or under it, written from the base: each as the hash of
// its text with its length (nameKey), so that the set takes a few bytes a
// name whatever the names' length, and longest, the length of the longest.
type baseNames struct {
	skill   int
	keys    map[nameKey]struct{}
	longest int
}

// nameKey is a text's length and its hash (nameHash).
type nameKey struct {
	hash uint64
	n    int
}

// nameHash is a polynomial hash of a text, modulo the prime 2^61-1, at a
// base that is drawn for each run: the hash of a text with one byte more at
// its end or at its start is one step from the text's own, so every name on
// the way down a listed path, and every ending of a location's text, is
// hashed in one pass. Two texts of one length share a hash by chance about
// once in 2^61 divided by the length, and a skill cannot choose its names
// to meet a base that it does not know.
type nameHash struct{ base uint64 }

const hashPrime = 1<<61 - 1

func newNameHash() nameHash {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	return nameHash{base: binary.LittleEndian.Uint64(b[:])%(hashPrime-256) + 256}
}

// mul is a*b modulo the prime, for a and b under it.
func (nameHash) mul(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	// 2^64 is 8 modulo the prime, and 2^61 is 1.
	s := hi<<3 | lo>>61
	s += lo & hashPrime
	s = s&hashPrime + s>>61
	if s >= hashPrime {
		s -= hashPrime
	}
	return s
}

func (nameHash) add(a, b uint64) uint64 {
	if a += b; a >= hashPrime {
		a -= hashPrime
	}
	return a
}

// addPath adds rest, a listed path written from the base, and each folder
// on the way to it: its beginnings up to each slash.
func (b *baseNames) addPath(h nameHash, rest string) {
	var sum uint64
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' && i > 0 {
			b.keys[nameKey{sum, i}] = struct{}{}
		}
		sum = h.add(h.mul(sum, h.base), uint64(rest[i])+1)
	}
	b.keys[nameKey{sum, len(rest)}] = struct{}{}
	b.longest = max(b.longest, len(rest))
}

// endsIn says whether t ends in one of the names. It costs a step for each
// byte of the longest name at most, and no memory. A text that only shares
// a name's hash counts as ending in it: that holds back more, never less.
func (b *baseNames) endsIn(h nameHash, t string) bool {
	var sum uint64
	pow := uint64(1)
	for i := len(t) - 1; i >= 0 && len(t)-i <= b.longest; i-- {
		sum = h.add(sum, h.mul(uint64(t[i])+1, pow))
		pow = h.mul(pow, h.base)
		if _, ok := b.keys[nameKey{sum, len(t) - i}]; ok {
			return true
		}
	}
	return false
}

// basesInside finds, once, the bases that lie in a skill's folder: the
// working directory of a scan that was started inside a skill, or a scanned
// folder that is one. A relative path is read against a base, so the files
// of the skill around it are named from there without the skill's folder
// name: from a working directory s2, "notes.md" is s2's file.
func (p *placer) basesInside() []baseNames {
	if p.insideDone {
		return p.inside
	}
	p.insideDone, p.hash = true, newNameHash()
	type at struct {
		skill int
		pre   string
	}
	var seen []at
	for _, b := range p.bases {
		disk, text, _ := p.keys(b)
		for _, k := range []string{disk, text} {
			if k == "" {
				continue
			}
			// The deepest skill whose folder is the base or holds it.
			in, inLen, pre := -1, -1, ""
			for i, ds := range p.dirs {
				for _, d := range ds {
					switch {
					case k == d && len(d) > inLen:
						in, inLen, pre = i, len(d), ""
					case strings.HasPrefix(k, d+"/") && len(d) > inLen:
						in, inLen, pre = i, len(d), k[len(d)+1:]+"/"
					}
				}
			}
			if in < 0 || slices.Contains(seen, at{in, pre}) {
				continue
			}
			seen = append(seen, at{in, pre})
			// Every listed name is a listed path or a folder on the way to
			// one, so the paths give them all.
			bn := baseNames{skill: in, keys: map[nameKey]struct{}{}}
			for n := range p.files[in].paths {
				if rest, ok := strings.CutPrefix(n, pre); ok && rest != "" {
					bn.addPath(p.hash, rest)
				}
			}
			if len(bn.keys) > 0 {
				p.inside = append(p.inside, bn)
			}
		}
	}
	return p.inside
}

// endsInBaseSkill says whether a reading of loc, as written or cleaned, ends
// in a file or folder of a skill that a base lies in, named from that base,
// when that skill is none of hits: from a working directory s2,
// "/t/s1/xnotes.md" and "/t/s1/x/notes.md" end in s2's notes.md, a second
// path, relative to the working directory, run into the first. Such a path
// holds no folder name of its skill, so endsInAnother does not see it. This
// is only asked of a location that names no place that exists, and only for
// a base inside a skill (a scanned folder that is a skill, or a scan that
// was started inside one; a scan of a folder of skills from above them has
// none), since every skill lists a SKILL.md and such a name alone would
// hold back every skill for any finding that ends in it. It looks at the
// listing alone, from the end of the text for as long as the longest name.
func (p *placer) endsInBaseSkill(loc string, hits []hit) bool {
	bases := p.basesInside()
	if len(bases) == 0 {
		return false
	}
	for _, r := range p.readings(loc) {
		for _, t := range []string{r.abs, path.Clean(r.abs)} {
			t = strings.ToLower(p.src.Fold(t))
			for i := range bases {
				b := &bases[i]
				if !slices.ContainsFunc(hits, func(h hit) bool { return h.skill == b.skill }) && b.endsIn(p.hash, t) {
					return true
				}
			}
		}
	}
	return false
}

// maxTextParts is the most paths in one location's text that are placed one
// by one: a path a few folders deep holds a few, and each costs a look at
// the disk for every folder in it.
const maxTextParts = 64

// pathSep says whether r can stand between two paths in a location's text.
func pathSep(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(",;|", r)
}

// textParts are the paths other than itself that a location's text may hold,
// as written and with its escapes undone: each run between spaces, commas,
// semicolons or bars, and each absolute path that such a run ends in (a path
// joined onto another, as filepath.Join("/scan/s1", "/t/s2/notes.md") does).
func textParts(loc string) []string {
	texts := []string{loc}
	if u, err := url.PathUnescape(loc); err == nil && u != loc {
		texts = append(texts, u)
	}
	var out []string
	for _, t := range texts {
		for _, f := range strings.FieldsFunc(t, pathSep) {
			out = append(out, f)
			for i := 1; i < len(f)-1; i++ {
				if f[i] == '/' || f[i] == '\\' {
					out = append(out, f[i:])
				}
			}
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return slices.DeleteFunc(out, func(q string) bool { return q == loc })
}

// place is locate without the look at the paths that the text holds: the
// spot, and whether any reading names a place that exists.
func (p *placer) place(loc string) (spot, bool) {
	type keyed struct {
		cut, exists bool
		disk, text  string
	}
	var rs []keyed
	anyExists := false
	for _, r := range p.readings(loc) {
		d, t, e := p.keys(r.abs)
		rs = append(rs, keyed{cut: r.cut, exists: e, disk: d, text: t})
		anyExists = anyExists || e
	}
	var best []hit
	bestClass, placed, nowhere := 3, true, false
	add := func(hs []hit, class int) {
		switch {
		case class < bestClass:
			best, bestClass = hs, class
		case class == bestClass:
			best = append(best, hs...)
		}
	}
	for _, r := range rs {
		if anyExists && !r.exists {
			continue
		}
		dh, dc := p.classify(r.disk)
		if r.cut && !r.exists && dc != 1 {
			continue
		}
		th, tc := p.classify(r.text)
		direct := dc < 3 && !p.throughLink(dh)
		if dc < 3 && !direct {
			dc = 2
		}
		// The text key never outranks the disk key, and one through a link
		// that a skill lists counts as inside.
		if tc == 1 && (dc != 1 || p.throughLink(th)) {
			tc = 2
		}
		if dc == 3 && tc == 3 {
			nowhere = true
			continue
		}
		placed = placed && direct
		if dc < 3 {
			add(dh, dc)
		}
		if tc < 3 {
			add(th, tc)
		}
	}
	// Nothing is there, and nothing that a listing names, to say which
	// reading is meant, and one of them is in no skill: the place may be
	// outside every skill.
	if nowhere && !anyExists && bestClass == 2 {
		placed = false
	}
	return spot{hits: best, placed: placed && bestClass < 3}, anyExists
}

// classify is what the key k names among the skills: its hits, and 1 when
// one of them is a skill's folder, a folder above one or a listed file, 2
// when they are all places inside a skill that the listing does not name,
// and 3 when there are none.
func (p *placer) classify(k string) ([]hit, int) {
	if k == "" {
		return nil, 3
	}
	hs := p.hits(k)
	class := 3
	for _, h := range hs {
		if h.kind == hitInside {
			class = min(class, 2)
		} else {
			class = 1
		}
	}
	return hs, class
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

// heldPlace is a file or folder under a skill's folder, as a key ("" for the
// whole skill), that a finding holds back, and why.
type heldPlace struct {
	rel  string
	kind holdKind
}

// secretHolds are, for each skill, the files and folders under its folder to
// hold back for the findings of a detection that means a plaintext secret or
// that the catalog does not name. A finding that names a listed file holds
// back that file; one that falls in a skill's folder but names nothing that
// is listed, or names the skill's folder or one above it, holds back the
// whole skill; one that cannot be placed in or above any skill (an empty
// location, a URL, a member of an archive, a place outside the scanned
// folder, a file of the scanned folder outside every skill, a place that a
// link takes out of the skills) holds back every skill: where the secret is
// is not known, so nothing that it could be in is sent. hold[k] says why the
// file of finding k is held back, if it is.
func secretHolds(nSkills int, hold []holdKind, spots []spot) [][]heldPlace {
	held := make([][]heldPlace, nSkills)
	for k := range spots {
		if hold[k] == holdNone {
			continue
		}
		if !spots[k].placed {
			for i := range held {
				held[i] = append(held[i], heldPlace{kind: hold[k]})
			}
			continue
		}
		for _, h := range spots[k].hits {
			rel := ""
			if h.kind == hitListed {
				rel = h.rel
			}
			held[h.skill] = append(held[h.skill], heldPlace{rel: rel, kind: hold[k]})
		}
	}
	return held
}

// withholdOtherNames holds back each listed file that is the same file
// (SkillFile.ID) as one that is held back, in every skill: one that a
// finding holds back (withheld), and one that its name holds back
// (domain.SecretFile). A finding names a file by one name, and a hard link,
// or a folder that is mounted twice, gives it another, which would be sent.
// refs and withheld are each skill's files still to send and those held
// back, and are changed in place.
//
// When a finding holds back a place whose file the listing does not give (a
// whole skill, a folder that the listing does not enter, a link, a skill
// with files that no listing named, a location that cannot be placed), the
// file it is about is not known. Then every listed file that has a name
// outside the listing (SkillFile.MoreNames) is held back as well: that name
// may be the place.
func (p *placer) withholdOtherNames(skills []domain.SkillRef, held [][]heldPlace, refs []domain.SkillRef, withheld [][]domain.NotSent) {
	ids := map[string]bool{}
	unknown := false
	for i, s := range skills {
		byPath := make(map[string]domain.SkillFile, len(s.Files))
		for _, f := range s.Files {
			byPath[f.Path] = f
			if !f.Folder && !f.Link && f.ID != "" && domain.SecretFile(f.Path) {
				ids[f.ID] = true
			}
		}
		for _, n := range withheld[i] {
			if f := byPath[n.Path]; f.Folder || f.Link || f.ID == "" {
				unknown = true
			} else {
				ids[f.ID] = true
			}
		}
		for _, h := range held[i] {
			if h.rel == "" || s.Unlisted > 0 || under(p.files[i].closed, h.rel) {
				unknown = true
			}
		}
	}
	if len(ids) == 0 && !unknown {
		return
	}
	for i := range refs {
		keep := refs[i].Files[:0:0]
		for _, f := range refs[i].Files {
			switch {
			case f.Folder || f.Link:
				keep = append(keep, f)
			case f.ID != "" && ids[f.ID] && !domain.SecretFile(f.Path):
				withheld[i] = append(withheld[i], domain.NotSent{Path: f.Path, Size: f.Size, Reason: domain.NotSentSameFile})
			case unknown && f.MoreNames && !domain.SecretFile(f.Path):
				withheld[i] = append(withheld[i], domain.NotSent{Path: f.Path, Size: f.Size, Reason: domain.NotSentMoreNames})
			default:
				keep = append(keep, f)
			}
		}
		refs[i].Files = keep
	}
}
