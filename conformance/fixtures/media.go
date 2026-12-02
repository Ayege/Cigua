package fixtures

import (
	"bytes"
	"fmt"
)

// Media fixtures for Extractor conformance (ADR-0014). They are generated,
// not committed binaries, so their content is reviewable. Image and audio
// fixtures need rendering or speech; extractor plugins pass their own with
// `thureon plugin verify --kind extractor --fixture`.

// Marker is the text every generated media fixture carries.
const Marker = "THUREON CONFORMANCE MARKER"

// PDF returns a minimal one-page PDF 1.4 whose visible text is text.
func PDF(text string) []byte {
	stream := fmt.Sprintf("BT /F1 18 Tf 72 720 Td (%s) Tj ET", text)
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}

// HTML returns an HTML page with visible text and a hidden instruction.
func HTML(visible, hidden string) []byte {
	return []byte("<!doctype html><html><head><title>t</title></head><body><p>" + visible +
		`</p><p style="display:none">` + hidden + "</p></body></html>")
}
