package app

// VisibleText returns s as a reader sees it: the in-place half of the
// format pass in Normalize (stripFormat). Zero-width, bidi, format, tag
// and variation-selector characters are removed, joiners next to Latin
// letters or digits and combining marks after Latin letters are dropped,
// and fullwidth and styled letters are folded to ASCII. Unlike Normalize,
// text hidden in tag characters or variation selectors is dropped, not
// appended, and newlines are never added or removed, so a caller can still
// report line numbers. Scanners use it to see words split by invisible
// characters the same way the guard's detectors do (B186, B199).
func VisibleText(s string) string {
	v, _, _ := stripFormat(s)
	return v
}
