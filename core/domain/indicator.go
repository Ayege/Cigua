package domain

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Indicators of known malicious skills (ADR-0086): what a published report or
// an open data set says about a skill that was seen, in a form that a scan can
// compare offline. An indicator finds copies and reuse, never a new campaign.

// DetectionSkillIndicator is the finding for a skill that matches one.
const DetectionSkillIndicator DetectionID = "CG-SC-016"

// IndicatorKind says what an indicator's value is compared with.
type IndicatorKind string

// The kinds.
const (
	// IndicatorSkillDigest is the digest of a whole skill (SkillDigest), and
	// IndicatorFileDigest the digest of one file (FileDigests), both written
	// "sha256:" and 64 lower-case hex digits.
	IndicatorSkillDigest IndicatorKind = "skill-digest"
	IndicatorFileDigest  IndicatorKind = "file-digest"
	// IndicatorNearCopy is the likeness signature of one text file
	// (NearSignature), in hex.
	IndicatorNearCopy IndicatorKind = "near-copy"
	// IndicatorHost is a host name or an IP address, and IndicatorURL a host
	// with a path, both without a scheme.
	IndicatorHost IndicatorKind = "host"
	IndicatorURL  IndicatorKind = "url"
)

// IndicatorKinds are the valid kinds, in the order a feed lists them.
var IndicatorKinds = []IndicatorKind{IndicatorSkillDigest, IndicatorFileDigest, IndicatorNearCopy, IndicatorHost, IndicatorURL}

// IndicatorOrigin is where an indicator comes from: the report or the data
// set, its address and its licence (an SPDX id).
type IndicatorOrigin struct {
	Name, URL, Licence string
}

// Indicator is one entry of a feed.
type Indicator struct {
	Kind     IndicatorKind
	Value    string
	Campaign string
	// Date is the day on which the origin first reported the campaign,
	// YYYY-MM-DD.
	Date   string
	Origin IndicatorOrigin
}

// Compare orders indicators by kind, value and campaign.
func (i Indicator) Compare(o Indicator) int {
	return cmp.Or(cmp.Compare(slices.Index(IndicatorKinds, i.Kind), slices.Index(IndicatorKinds, o.Kind)),
		strings.Compare(i.Value, o.Value), strings.Compare(i.Campaign, o.Campaign))
}

// IndicatorFeed is a feed whose signature was verified.
type IndicatorFeed struct {
	// Version only grows: a feed with a lower one than was seen is refused.
	Version         int64
	Issued, Expires time.Time
	Indicators      []Indicator
	// Digest is the SHA-256 of the feed as it was published, and Signer who
	// signed it, as the verifier names it.
	Digest, Signer string
}

// Campaigns is how many campaigns the feed names.
func (f IndicatorFeed) Campaigns() int {
	seen := map[string]bool{}
	for _, i := range f.Indicators {
		seen[i.Campaign] = true
	}
	return len(seen)
}

// Expired says that the feed is past its last day of use.
func (f IndicatorFeed) Expired(now time.Time) bool { return !now.Before(f.Expires) }

// FeedMark is the newest version seen from one signer, and its digest.
type FeedMark struct {
	Version int64
	Digest  string
}

// IndicatorCache is what a machine keeps between syncs: the last good feed
// (nil before the first), when it was fetched, and a mark for each signer.
type IndicatorCache struct {
	Feed   *IndicatorFeed
	Synced time.Time
	Marks  map[string]FeedMark
}

// minDigestBytes is the smallest file that a digest indicator is compared
// with: an empty __init__.py or a one-word file is in thousands of skills.
const minDigestBytes = 32

// digestPrefix names the digest algorithm in an indicator's value.
const digestPrefix = "sha256:"

func sha256Value(b []byte) string {
	h := sha256.Sum256(b)
	return digestPrefix + hex.EncodeToString(h[:])
}

// ParseDigest reads "sha256:" and 64 lower-case hex digits.
func ParseDigest(s string) error {
	h, ok := strings.CutPrefix(s, digestPrefix)
	if !ok || len(h) != 2*sha256.Size || strings.Trim(h, "0123456789abcdef") != "" {
		return fmt.Errorf("%q is not sha256: and 64 lower-case hex digits", s)
	}
	return nil
}

// SkillText is a text file in the form that is hashed, so that what an editor,
// git or an archive changes on the way does not change the digest:
//
//   - UTF-16 with a byte order mark is read as UTF-8, and a UTF-8 byte order
//     mark is dropped;
//   - CR LF and a lone CR become LF;
//   - spaces and tabs at the end of a line are dropped;
//   - empty lines at the end are dropped, and a text that is not empty ends in
//     one LF.
//
// Nothing else changes: not letter case, not spaces inside a line, not
// Unicode forms. ok is false for a file that is not text (it holds a NUL or is
// not UTF-8), which is hashed as it is.
func SkillText(raw []byte) (text []byte, ok bool) {
	b := raw
	switch {
	case bytes.HasPrefix(b, []byte{0xff, 0xfe}), bytes.HasPrefix(b, []byte{0xfe, 0xff}):
		if len(b)%2 != 0 {
			return nil, false
		}
		big := b[0] == 0xfe
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			lo, hi := b[i], b[i+1]
			if big {
				lo, hi = hi, lo
			}
			u = append(u, uint16(hi)<<8|uint16(lo))
		}
		b = []byte(string(utf16.Decode(u)))
	default:
		b = bytes.TrimPrefix(b, []byte("\ufeff"))
	}
	if bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return nil, false
	}
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	b = bytes.ReplaceAll(b, []byte("\r"), []byte("\n"))
	out := make([]byte, 0, len(b)+1)
	for line := range bytes.SplitSeq(b, []byte("\n")) {
		out = append(append(out, bytes.TrimRight(line, " \t")...), '\n')
	}
	out = bytes.TrimRight(out, "\n")
	if len(out) == 0 {
		return nil, true
	}
	return append(out, '\n'), true
}

// normalDigest is the digest of the file in the form that is hashed.
func normalDigest(raw []byte) string {
	if text, ok := SkillText(raw); ok {
		return sha256Value(text)
	}
	return sha256Value(raw)
}

// FileDigests are the values that a file-digest indicator of this file can
// have: the digest of its normal form (SkillText) first, and the digest of
// its bytes when that differs, since a published list usually gives the
// second. A file of fewer than 32 bytes has none.
func FileDigests(raw []byte) []string {
	if len(raw) < minDigestBytes {
		return nil
	}
	n, r := normalDigest(raw), sha256Value(raw)
	if n == r {
		return []string{n}
	}
	return []string{n, r}
}

// SkillFileDigest is one file of a skill with the digest of its normal form.
type SkillFileDigest struct{ Path, Digest string }

// DigestSkillFile is the entry of a file in SkillDigest, whatever its size.
func DigestSkillFile(path string, raw []byte) SkillFileDigest {
	return SkillFileDigest{Path: path, Digest: normalDigest(raw)}
}

// SkillDigest is the digest of a whole skill: the SHA-256 over one line for
// each file, "path NUL digest LF", in the byte order of the paths. A path is
// relative to the skill's folder with forward slashes, and its letter case
// counts. The name of the skill's folder is not in it, so a copy under another
// name has the same digest; a file added, removed or renamed gives another.
// No file name holds a NUL, so no name can pass for two lines.
func SkillDigest(files []SkillFileDigest) string {
	files = slices.Clone(files)
	slices.SortFunc(files, func(a, b SkillFileDigest) int { return strings.Compare(a.Path, b.Path) })
	var b bytes.Buffer
	for _, f := range files {
		fmt.Fprintf(&b, "%s\x00%s\n", f.Path, f.Digest)
	}
	return sha256Value(b.Bytes())
}

// The near-copy scheme is MinHash (Broder, 1997) over the set of five-word
// runs ("shingles") of a text, each minimum cut to 16 bits (b-bit minwise
// hashing, Li and Koenig, 2010). The share of equal positions estimates the
// Jaccard likeness of two texts: the shingles they share over the shingles
// that either has.
const (
	nearHashes   = 64
	shingleWords = 5
	// MinShingles is the fewest different shingles a text needs: a shorter
	// one says too little to be told from another by likeness.
	MinShingles = 40
	// NearMatch is how many of the 64 positions must agree. By the binomial
	// distribution two texts reach it 96 times in 100 when they share 95% of
	// their shingles, 54 in 100 at 90%, 2 in 100 at 80%, 7 in 100,000 at 70%
	// and once in 2*10^11 when they share half.
	NearMatch = 58
)

// NearSignature is the likeness signature of a text.
type NearSignature [nearHashes]uint16

// NewNearSignature is the signature of a text file's bytes. Words are runs of
// letters and digits, lower-cased; everything between them is dropped, so a
// change of layout, punctuation or letter case changes nothing. ok is false
// for a file that is not text or has fewer than MinShingles shingles.
func NewNearSignature(raw []byte) (sig NearSignature, ok bool) {
	shingles := shinglesOf(raw)
	if len(shingles) < MinShingles {
		return sig, false
	}
	var low [nearHashes]uint64
	for i := range low {
		low[i] = ^uint64(0)
	}
	for s := range shingles {
		for i := range low {
			low[i] = min(low[i], splitmix(s+uint64(i+1)*0x9e3779b97f4a7c15))
		}
	}
	for i, v := range low {
		sig[i] = uint16(v)
	}
	return sig, true
}

// shinglesOf is the set of hashes (FNV-1a, 64 bits) of the shingles of a text
// file, nil for a file that is not text.
func shinglesOf(raw []byte) map[uint64]bool {
	text, ok := SkillText(raw)
	if !ok {
		return nil
	}
	words := strings.FieldsFunc(strings.ToLower(string(text)), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	shingles := map[uint64]bool{}
	for i := 0; i+shingleWords <= len(words); i++ {
		h := fnv.New64a()
		for _, w := range words[i : i+shingleWords] {
			_, _ = h.Write([]byte(w)) // a hash's Write does not fail
			_, _ = h.Write([]byte{0})
		}
		shingles[h.Sum64()] = true
	}
	return shingles
}

// ShingleShare is the likeness that a signature estimates, counted in full:
// the shingles two files share over those that either has.
func ShingleShare(a, b []byte) float64 {
	x, y := shinglesOf(a), shinglesOf(b)
	both := 0
	for s := range x {
		if y[s] {
			both++
		}
	}
	if len(x)+len(y) == 0 {
		return 0
	}
	return float64(both) / float64(len(x)+len(y)-both)
}

// splitmix is the finalizer of SplitMix64 (Steele, Lea and Flood, 2014).
func splitmix(z uint64) uint64 {
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

// String is the signature as an indicator's value: 256 hex digits.
func (s NearSignature) String() string {
	b := make([]byte, 0, 2*nearHashes)
	for _, v := range s {
		b = append(b, byte(v>>8), byte(v))
	}
	return hex.EncodeToString(b)
}

// ParseNearSignature reads what String writes, in lower case only.
func ParseNearSignature(v string) (s NearSignature, err error) {
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != 2*nearHashes || strings.ToLower(v) != v {
		return s, fmt.Errorf("a near-copy value is %d lower-case hex digits", 4*nearHashes)
	}
	for i := range s {
		s[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
	}
	return s, nil
}

// Agree is how many positions of the two signatures are equal.
func (s NearSignature) Agree(o NearSignature) int {
	n := 0
	for i, v := range s {
		if v == o[i] {
			n++
		}
	}
	return n
}

// Near says that the texts are near copies. It stops as soon as too many
// positions differ, so texts that have nothing in common cost a few compares.
func (s NearSignature) Near(o NearSignature) bool {
	left := nearHashes - NearMatch
	for i, v := range s {
		if v != o[i] {
			if left--; left < 0 {
				return false
			}
		}
	}
	return true
}
