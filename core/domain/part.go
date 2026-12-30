package domain

import (
	"strings"
	"time"
)

// Multimodal content (ADR-0014). Non-text parts of a message are turned into
// text once, by Extractor plugins, before detection; every detector then
// inspects the extracted text like any other text.

// PartKind classifies a non-text part.
type PartKind string

// Part kinds.
const (
	PartImage    PartKind = "image"
	PartAudio    PartKind = "audio"
	PartDocument PartKind = "document" // PDF, Office, HTML, e-mail
	PartFile     PartKind = "file"     // anything else
)

// Part is one non-text part of a message: an image, audio clip or file.
type Part struct {
	// Index orders parts within one message exchange; evidence refers to it.
	Index     int
	Direction Direction
	Role      string // role of the message the part belongs to (user, tool, ...)
	Kind      PartKind
	// MediaType is the declared type until extraction sniffs the bytes; the
	// sniffed type then wins over a mismatched declaration.
	MediaType string
	Name      string // optional file name (format hint only)
	// Data holds inline bytes. It is nil for a remote reference.
	Data []byte
	// Ref is a remote URL. Cigua never fetches it (SEC-05): a part with
	// only a Ref is unresolved.
	Ref string
	// Read reports that the detectors get all of the part's own bytes as
	// text, decoded as its reader decodes them. An adapter sets it only on
	// HTML whose charset it could decode (HTMLUnchecked).
	Read bool
}

// ExtractedSegment is text recovered from a part.
type ExtractedSegment struct {
	Text string
	// Locator says where in the part the text came from, e.g. "page:3",
	// "t:12.5-14.0", "metadata:Author".
	Locator string
	// Hidden is true for text that is invisible when rendered (white or tiny
	// text, off-page, hidden layers, comments, metadata).
	Hidden bool
}

// Extraction is the result of extracting one part.
type Extraction struct {
	Part      Part // with the sniffed MediaType and no Data
	Extractor string
	Segments  []ExtractedSegment
	Truncated bool
	// Unresolved explains why the part could not be extracted ("remote
	// reference not fetched", "no extractor for image/tiff", "over budget",
	// an extractor error). Unresolved parts follow MultimodalPolicy.Unresolved.
	Unresolved string
	// Unserved is true when the part is unresolved because no configured
	// extractor reads its media type, and for no other reason: not a budget,
	// not an extractor that failed or has not said yet what it reads.
	Unserved bool
	// Failed is true when the part is unresolved because its extractor failed,
	// timed out or has not said yet what it reads.
	Failed bool
}

// HTMLUnchecked reports an HTML part no extractor serves whose raw markup
// (tags, attributes, comments and the text of hidden elements) the detectors
// read: only the check that tells hidden text from visible is missing.
func (e Extraction) HTMLUnchecked() bool {
	return e.Unserved && e.Part.Read && IsHTML(e.Part.MediaType)
}

// IsHTML reports a sniffed media type that is HTML.
func IsHTML(mediaType string) bool {
	return mediaType == "text/html" || mediaType == "application/xhtml+xml"
}

// MultimodalLimits bound extraction per part (ADR-0012 SEC-04).
type MultimodalLimits struct {
	MaxBytes     int64         // largest part accepted (default 10 MiB)
	MaxPages     int           // documents (default 50)
	MaxFrames    int           // animated images (default 10)
	MaxSeconds   int           // audio (default 120)
	MaxTextBytes int64         // extracted text kept per part (default 256 KiB)
	Timeout      time.Duration // per part (default 10s)
}

// WithDefaults fills unset limits.
func (l MultimodalLimits) WithDefaults() MultimodalLimits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = 10 << 20
	}
	if l.MaxPages <= 0 {
		l.MaxPages = 50
	}
	if l.MaxFrames <= 0 {
		l.MaxFrames = 10
	}
	if l.MaxSeconds <= 0 {
		l.MaxSeconds = 120
	}
	if l.MaxTextBytes <= 0 {
		l.MaxTextBytes = 256 << 10
	}
	if l.Timeout <= 0 {
		l.Timeout = 10 * time.Second
	}
	return l
}

// MultimodalPolicy is the multimodal part of a SecurityProfile.
type MultimodalPolicy struct {
	Limits MultimodalLimits
	// Unresolved is the action for parts that cannot be inspected in PROMPT
	// and RESPONSE (default flag). TOOL_CALL and TOOL_RESULT parts that
	// cannot be inspected are always blocked (SEC-01); HTML inspected as raw
	// markup is flagged there while Unresolved is flag, and blocked under any
	// stricter action (HTMLUncheckedAction).
	Unresolved Action
}

// HTMLUncheckedAction returns the action for an HTML part whose raw markup
// was inspected but which no extractor checked for hidden elements
// (Extraction.HTMLUnchecked). In a tool call or result only the flag setting
// lets it through: nothing can be redacted in it or approved.
func (m MultimodalPolicy) HTMLUncheckedAction(d Direction) Action {
	if act := m.UnresolvedAction(DirectionPrompt); act == ActionFlag {
		return act
	}
	return m.UnresolvedAction(d)
}

// UnresolvedAction returns the action for an unresolved part in direction d.
func (m MultimodalPolicy) UnresolvedAction(d Direction) Action {
	if d == DirectionToolResult || d == DirectionToolCall {
		return ActionBlock
	}
	if m.Unresolved == ActionAllow {
		return ActionFlag // never silently pass content nobody inspected
	}
	return Stricter(ActionFlag, m.Unresolved)
}

// MediaTypeMatches reports whether a media-type pattern ("image/png",
// "image/*" or "*/*", parameters and case ignored) covers mediaType.
func MediaTypeMatches(pattern, mediaType string) bool {
	norm := func(t string) string {
		t, _, _ = strings.Cut(t, ";")
		return strings.ToLower(strings.TrimSpace(t))
	}
	pattern, mediaType = norm(pattern), norm(mediaType)
	major, _, _ := strings.Cut(mediaType, "/")
	return pattern == mediaType || pattern == major+"/*" || pattern == "*/*"
}
