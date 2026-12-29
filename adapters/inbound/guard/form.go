package guard

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/url"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Uploads on routes the guard reads as text. A form body is split
// into what its upstream reads: every field and file of a multipart body
// (RFC 7578) and every pair of a urlencoded body. Text is inspected as text,
// with the strings a JSON reader decodes from it (a JSONL batch file, a
// field that holds JSON); anything else is a part for the extractors
// (ADR-0014). A raw binary body (octet-stream, an image) is one such part.
// Provider routes read only JSON, so a form sent to one stays refused as
// malformed JSON.

// MaxFormParts bounds the fields and parts of one form body (SEC-04). A body
// with more is refused whatever the failure mode: what the guard does not
// split it cannot inspect, and no upload API needs as many. The size of
// each file part is bounded by the extractor budget (multimodal limits).
const MaxFormParts = 256

var (
	errFormParts = fmt.Errorf("more than %d fields or parts in one form body", MaxFormParts)
	errForm      = errors.New("malformed form body")
)

const formURLEncoded = "application/x-www-form-urlencoded"

// mediaTypeOf returns the lower-cased media type of a Content-Type value and
// its parameters. A value mime cannot parse still names a type to its
// upstream: the part before ";" is returned, with no parameters.
func mediaTypeOf(contentType string) (string, map[string]string) {
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt, _, _ = strings.Cut(contentType, ";")
		return strings.ToLower(strings.TrimSpace(mt)), nil
	}
	return mt, params
}

// parseUpload reads a request body on a route the guard reads as text.
func parseUpload(contentType string, body []byte) (*parsed, error) {
	mt, params := mediaTypeOf(contentType)
	switch {
	case strings.HasPrefix(mt, "multipart/"):
		return parseMultipart(params["boundary"], body)
	case mt == formURLEncoded:
		return parseURLEncoded(body)
	case len(body) == 0:
		return textDoc(domain.DirectionPrompt, body)
	}
	p := &parsed{format: FormatText}
	return p, p.addPayload(contentType, body)
}

// parseMultipart splits a multipart body. A body the guard cannot split the
// way a server does (no boundary, cut short, a part it cannot read) is
// refused: the server might read text from it the guard did not inspect.
func parseMultipart(boundary string, body []byte) (*parsed, error) {
	if boundary == "" {
		return nil, fmt.Errorf("%w: multipart without a boundary", errForm)
	}
	p := &parsed{format: FormatText, fields: map[string]bool{}}
	r := multipart.NewReader(bytes.NewReader(body), boundary)
	for n := 0; ; n++ {
		part, err := r.NextRawPart()
		if err == io.EOF {
			// Only the final boundary returns a bare io.EOF; a body cut
			// short (or with no boundary at all) returns it wrapped.
			return p, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errForm, err)
		}
		if n >= MaxFormParts {
			return nil, errFormParts
		}
		raw, err := io.ReadAll(part)
		if err != nil {
			return nil, fmt.Errorf("%w: part %d: %v", errForm, n, err)
		}
		// The name and file name are shown to the server, and file names
		// often to the model: inspected unless they are identifiers.
		_, disp, _ := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		p.fields[strings.ToLower(disp["name"])] = true
		p.formText(disp["name"])
		p.formText(disp["filename"])
		data := raw
		// RFC 7578 §4.7 deprecates Content-Transfer-Encoding, but servers
		// that still decode it would read the decoded bytes.
		switch strings.ToLower(strings.TrimSpace(part.Header.Get("Content-Transfer-Encoding"))) {
		case "quoted-printable":
			if d, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw))); err == nil {
				data = d
				if !bytes.Equal(d, raw) && isText(raw) {
					p.segments = append(p.segments, segment{dir: domain.DirectionPrompt, text: string(raw)})
				}
			}
		case "base64":
			clean := bytes.Map(func(r rune) rune {
				if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
					return -1
				}
				return r
			}, raw)
			if d, err := base64.StdEncoding.DecodeString(string(clean)); err == nil {
				data = d
			}
		}
		if err := p.addPayload(part.Header.Get("Content-Type"), data); err != nil {
			return nil, err
		}
	}
}

// parseURLEncoded splits a urlencoded body into its pairs. The raw body is
// inspected too: it is text, and a reader that splits pairs only on "&"
// keeps text across a ";" that formPairs splits on.
func parseURLEncoded(body []byte) (*parsed, error) {
	pairs := formPairs(string(body))
	if len(pairs) > MaxFormParts {
		return nil, errFormParts
	}
	p := &parsed{format: FormatText, fields: map[string]bool{}}
	p.segments = append(p.segments, segment{dir: domain.DirectionPrompt, text: string(body)})
	for _, kv := range pairs {
		p.fields[strings.ToLower(kv.name)] = true
		if kv.badName || kv.badValue {
			continue // the raw body holds it as a lenient reader keeps it
		}
		p.formText(kv.name)
		if err := p.addPayload("", []byte(kv.value)); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// formText inspects a field name or file name unless it is an identifier,
// as tool names are (claimToolName).
func (p *parsed) formText(s string) {
	if s != "" && !isIdentifier(s) {
		p.segments = append(p.segments, segment{dir: domain.DirectionPrompt, text: s})
	}
}

// addPayload adds one uploaded value as decoded bytes (addDecoded): text,
// with the strings a JSON reader decodes from it, a part, or both. Bytes
// that are not text but neither a binary format a sniffer knows nor
// declared as one (text padded with bytes that are not UTF-8, protobuf or
// msgpack framing around strings) are inspected as text too, besides the
// part: the upstream gets the bytes themselves, and a lenient reader reads
// the text in them. A declaration counts as the sniffer reads it
// (app.SniffMediaType): text padded under image/png is not a PNG, so its
// label hides nothing. Nothing here can be written back, so a
// redaction of an upload blocks.
func (p *parsed) addPayload(mediaType string, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	mediaType = strings.ToLower(mediaType) // as sent: its charset says how HTML is read
	if !p.addDecoded(domain.DirectionPrompt, "", mediaType, data) {
		if binaryMedia(app.SniffMediaType(data, mediaType)) || knownFormat(data) {
			return nil // a file: the extractors read it
		}
		p.segments = append(p.segments, segment{dir: domain.DirectionPrompt, text: string(data), ofPart: len(p.parts)})
	}
	return p.addJSONText(domain.DirectionPrompt, data)
}

// formPair is one pair of a query string or a urlencoded form.
type formPair struct {
	name, value       string
	badName, badValue bool // does not percent-decode
}

// formPairs splits a query string or urlencoded form the way the most
// lenient upstream reads it: "&" and ";" both separate pairs (WHATWG URL
// splits on "&" only; older servers also on ";"), and names and values are
// percent-decoded with "+" as a space.
func formPairs(raw string) []formPair {
	var out []formPair
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' }) {
		k, v, _ := strings.Cut(part, "=")
		var fp formPair
		var err error
		if fp.name, err = url.QueryUnescape(k); err != nil {
			fp.name, fp.badName = k, true
		}
		if fp.value, err = url.QueryUnescape(v); err != nil {
			fp.value, fp.badValue = v, true
		}
		out = append(out, fp)
	}
	return out
}

// bodyToken reports a form body that carries an access_token field, the
// RFC 6750 §2.2 way of sending a bearer token. A urlencoded body is read as
// a form whatever it looks like, since that is how a server that trusts the
// Content-Type reads it.
func bodyToken(contentType string, body []byte, p *parsed) bool {
	if mt, _ := mediaTypeOf(contentType); mt == formURLEncoded {
		for _, kv := range formPairs(string(body)) {
			if strings.EqualFold(strings.TrimSpace(kv.name), "access_token") {
				return true
			}
		}
	}
	return p != nil && p.fields["access_token"]
}
