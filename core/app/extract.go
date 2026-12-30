package app

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// ExtractParts turns non-text parts into text once per request, before
// detection (ADR-0014). It never fetches remote references (SEC-05), checks
// budgets before any plugin sees the bytes (SEC-04), and sends hostile bytes
// only to out-of-process extractors (SEC-02).
type ExtractParts struct {
	Extractors ports.ExtractorRunner // optional: without it every part is unresolved
	// Concurrency bounds parallel extractions per request (default 4).
	Concurrency int
}

// Extract returns one Extraction per part, in order. Parts rejected without
// work (no data, over budget, no extractor) are settled before any goroutine
// starts; the rest run with bounded concurrency.
func (uc *ExtractParts) Extract(ctx context.Context, pol domain.MultimodalPolicy, parts []domain.Part) []domain.Extraction {
	lim := pol.Limits.WithDefaults()
	var refs []ports.ExtractorRef
	if uc.Extractors != nil {
		refs = uc.Extractors.Extractors()
	}
	n := uc.Concurrency
	if n <= 0 {
		n = 4
	}
	out := make([]domain.Extraction, len(parts))
	type job struct {
		i    int // the part's index
		name string
		part domain.Part
	}
	var jobs []job
	for i, p := range parts {
		name, why, unserved := uc.route(&p, lim, refs)
		if why != "" {
			out[i] = unresolved(p, why)
			out[i].Unserved, out[i].Failed = unserved, name != ""
			continue
		}
		jobs = append(jobs, job{i, name, p})
	}
	// A part whose extractor fails is unresolved; the others still run, and
	// run gives up on its own when the context ends.
	ForEach(len(jobs), n, func(k int) {
		j := jobs[k]
		out[j.i] = uc.run(ctx, lim, j.name, j.part)
	})
	return out
}

// route sniffs the media type and picks an extractor, or says why the part
// cannot be extracted. unserved is domain.Extraction.Unserved: an extractor
// that lists no media types is down or has not described itself yet, so
// whether it serves the part is not known; it is named beside why.
func (uc *ExtractParts) route(p *domain.Part, lim domain.MultimodalLimits, refs []ports.ExtractorRef) (name, why string, unserved bool) {
	switch {
	case p.Data == nil && p.Ref != "":
		return "", "remote reference not fetched", false
	case p.Data == nil:
		return "", "empty part", false
	case int64(len(p.Data)) > lim.MaxBytes:
		return "", fmt.Sprintf("part of %d bytes exceeds the %d byte budget", len(p.Data), lim.MaxBytes), false
	}
	p.MediaType = SniffMediaType(p.Data, p.MediaType)
	if uc.Extractors == nil {
		return "", "no extractor configured", true
	}
	if name = pickExtractor(refs, p.MediaType); name == "" {
		for _, r := range refs {
			if len(r.MediaTypes) == 0 {
				return r.Name, "no extractor for " + p.MediaType + " (" + r.Name + " has not answered yet)", false
			}
		}
		return "", "no extractor for " + p.MediaType, true
	}
	return name, "", false
}

// run calls one extractor with the per-part timeout.
func (uc *ExtractParts) run(ctx context.Context, lim domain.MultimodalLimits, name string, p domain.Part) domain.Extraction {
	cctx, cancel := context.WithTimeout(ctx, lim.Timeout)
	defer cancel()
	type result struct {
		ex  domain.Extraction
		err error
	}
	done := make(chan result, 1)
	// The goroutine gets its own copy of p: after a timeout it may still be
	// running while the result below is built.
	go func(part domain.Part) {
		r, err := uc.Extractors.Extract(cctx, name, part, lim)
		done <- result{r, err}
	}(p)
	var r result
	select {
	case r = <-done:
	case <-cctx.Done():
		r.err = cctx.Err()
	}
	if r.err != nil {
		ex := unresolved(p, "extractor "+name+": "+r.err.Error())
		ex.Failed = true
		return ex
	}
	ex := r.ex
	p.Data = nil
	ex.Part, ex.Extractor = p, name
	var cut bool
	ex.Segments, cut = capSegments(ex.Segments, lim.MaxTextBytes)
	ex.Truncated = ex.Truncated || cut
	return ex
}

func unresolved(p domain.Part, why string) domain.Extraction {
	p.Data = nil
	return domain.Extraction{Part: p, Unresolved: why}
}

// capSegments keeps at most max bytes of text, cutting on a UTF-8 boundary,
// and reports whether it cut.
func capSegments(segs []domain.ExtractedSegment, max int64) ([]domain.ExtractedSegment, bool) {
	var total int64
	for i, s := range segs {
		if total+int64(len(s.Text)) <= max {
			total += int64(len(s.Text))
			continue
		}
		s.Text = domain.CutUTF8(s.Text, int(max-total))
		return append(append([]domain.ExtractedSegment(nil), segs[:i]...), s), true
	}
	return segs, false
}

// signedTypes are the image types whose files always start with a
// signature http.DetectContentType reads, under their names and the aliases
// clients still send: bytes declared as one that do not sniff as it are not
// that format, whatever the label says.
var signedTypes = map[string]bool{
	"image/png": true, "image/x-png": true, "image/jpeg": true, "image/jpg": true, "image/pjpeg": true,
	"image/gif": true, "image/webp": true, "image/bmp": true, "image/x-bmp": true, "image/x-ms-bmp": true,
}

// utf8BOM starts a UTF-8 file some editors and exporters write; the sniffer
// reads text after it as plain, whatever the text is.
var utf8BOM = []byte("\xef\xbb\xbf")

// SniffMediaType returns the media type of data. The sniffed type wins over
// the declared one, so a PDF labeled "image/png" still reaches the document
// extractor. The declared type is kept only when sniffing is generic and the
// declaration refines it (ZIP-based Office files, plain text formats), or
// names a binary format the sniffer cannot verify (HEIC, FLAC). Bytes of no
// format the sniffer knows, declared as one it does verify (signedTypes),
// are application/octet-stream: the label hides nothing.
func SniffMediaType(data []byte, declared string) string {
	sniffed := baseType(http.DetectContentType(bytes.TrimPrefix(data, utf8BOM)))
	declared = baseType(declared)
	switch sniffed {
	case "application/zip":
		if strings.HasPrefix(declared, "application/vnd.openxmlformats-officedocument.") ||
			strings.HasPrefix(declared, "application/vnd.oasis.opendocument.") || declared == "application/epub+zip" {
			return declared
		}
	case "application/octet-stream":
		if declared != "" && !strings.HasPrefix(declared, "text/") && !signedTypes[declared] {
			return declared // unknown binary: trust the declaration, the extractor validates it
		}
	case "text/html":
		// A file declared plain text whose bytes are HTML is HTML: a reader
		// renders it and an extractor that reads HTML finds its hidden
		// elements.
		if declared == "text/plain" {
			return sniffed
		}
		fallthrough
	case "text/plain", "text/xml":
		if strings.HasPrefix(declared, "text/") || strings.HasSuffix(declared, "+xml") || declared == "application/json" {
			return declared
		}
	}
	return sniffed
}

func baseType(t string) string {
	t, _, _ = strings.Cut(t, ";")
	return strings.ToLower(strings.TrimSpace(t))
}

// pickExtractor returns the first extractor that handles mediaType; exact
// matches beat wildcards.
func pickExtractor(refs []ports.ExtractorRef, mediaType string) string {
	wild := ""
	for _, r := range refs {
		for _, m := range r.MediaTypes {
			if !domain.MediaTypeMatches(m, mediaType) {
				continue
			}
			if baseType(m) == mediaType {
				return r.Name
			}
			if wild == "" {
				wild = r.Name
			}
		}
	}
	return wild
}

// PartKindOf classifies a media type.
func PartKindOf(mediaType string) domain.PartKind {
	switch {
	case strings.HasPrefix(mediaType, "image/"):
		return domain.PartImage
	case strings.HasPrefix(mediaType, "audio/"):
		return domain.PartAudio
	case mediaType == "application/pdf", strings.HasPrefix(mediaType, "application/vnd.openxmlformats-officedocument."),
		strings.HasPrefix(mediaType, "application/vnd.oasis.opendocument."), mediaType == "application/msword",
		mediaType == "text/html", mediaType == "message/rfc822", mediaType == "application/rtf":
		return domain.PartDocument
	}
	return domain.PartFile
}
