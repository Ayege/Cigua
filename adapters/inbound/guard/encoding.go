package guard

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Content-Encoding handling (expansion plan 10.A, threat T100).
//
// A compressed body that the guard inspects as raw bytes hides its payload
// from every detector while the upstream decompresses and acts on it. The
// guard therefore decodes before it inspects, and refuses what it cannot
// decode: an uninspectable body always fails closed, because the guard cannot
// tell whether it carries tool calls (SEC-01). Only the Go standard library
// decoders run in process (gzip, deflate); brotli and zstd are decoded by
// Envoy's decompressor filter in front of ext_proc, or refused (SEC-02).

// DecodeLimits bounds decompression (SEC-04).
type DecodeLimits struct {
	// MaxBytes is the largest decoded body accepted (default 8 MiB).
	MaxBytes int64
	// MaxRatio is the largest decoded/encoded size ratio accepted once the
	// decoded body passes RatioFloor (default 100).
	MaxRatio int64
	// RatioFloor is the decoded size below which the ratio is not checked
	// (default 1 MiB): small, highly repetitive JSON is legitimate.
	RatioFloor int64
}

// defaultMaxBytes is DecodeLimits.MaxBytes when none is set.
const defaultMaxBytes = 8 << 20

func (l DecodeLimits) withDefaults() DecodeLimits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = defaultMaxBytes
	}
	if l.MaxRatio <= 0 {
		l.MaxRatio = 100
	}
	if l.RatioFloor <= 0 {
		l.RatioFloor = 1 << 20
	}
	return l
}

// bound refuses n bytes over MaxBytes (l has its defaults).
func (l DecodeLimits) bound(n int) error {
	if int64(n) > l.MaxBytes {
		return fmt.Errorf("%w: more than %d bytes", ErrDecodeLimit, l.MaxBytes)
	}
	return nil
}

// MaxReply is the largest reply Response inspects, as received or decoded
// (Decode.MaxBytes). An adapter that buffers a reply need read only one byte
// more: Response refuses a longer reply, so the rest is never read (B64).
func (e *Engine) MaxReply() int64 { return e.Decode.withDefaults().MaxBytes }

// Decoding errors. Each maps to an HTTP status in DecodeStatus.
var (
	ErrUnsupportedEncoding = errors.New("unsupported content-encoding")
	ErrDecodeLimit         = errors.New("decoded body exceeds limits")
	ErrCorruptEncoding     = errors.New("corrupt encoded body")
)

// DecodeStatus is the HTTP status for a decoding error.
func DecodeStatus(err error) int {
	switch {
	case errors.Is(err, ErrUnsupportedEncoding):
		return http.StatusUnsupportedMediaType
	case errors.Is(err, ErrDecodeLimit):
		return http.StatusRequestEntityTooLarge
	default:
		return http.StatusBadRequest
	}
}

// Decode returns body decoded per the Content-Encoding header value. decoded
// is false when the body was already identity-encoded. Stacked encodings
// ("gzip, gzip") are refused: no legitimate client needs them and they defeat
// the ratio check.
func Decode(contentEncoding string, body []byte, lim DecodeLimits) (out []byte, decoded bool, err error) {
	var encs []string
	for _, e := range strings.Split(contentEncoding, ",") {
		e = strings.ToLower(strings.TrimSpace(e))
		if e != "" && e != "identity" {
			encs = append(encs, e)
		}
	}
	if len(encs) == 0 {
		return body, false, nil
	}
	if len(encs) > 1 {
		return nil, false, fmt.Errorf("%w: stacked encodings %q", ErrUnsupportedEncoding, contentEncoding)
	}
	lim = lim.withDefaults()
	var r io.ReadCloser
	switch encs[0] {
	case "gzip", "x-gzip":
		if r, err = gzip.NewReader(bytes.NewReader(body)); err != nil {
			return nil, false, fmt.Errorf("%w: %v", ErrCorruptEncoding, err)
		}
	case "deflate":
		// RFC 9110 "deflate" is zlib-wrapped; some clients send raw DEFLATE.
		if r, err = zlib.NewReader(bytes.NewReader(body)); err != nil {
			r = flate.NewReader(bytes.NewReader(body))
		}
	default:
		return nil, false, fmt.Errorf("%w: %q", ErrUnsupportedEncoding, encs[0])
	}
	defer func() { _ = r.Close() }()
	out, err = io.ReadAll(io.LimitReader(r, lim.MaxBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrCorruptEncoding, err)
	}
	if err := lim.bound(len(out)); err != nil {
		return nil, false, err
	}
	if n := int64(len(out)); n > lim.RatioFloor && n > lim.MaxRatio*int64(max(len(body), 1)) {
		return nil, false, fmt.Errorf("%w: ratio above %d:1", ErrDecodeLimit, lim.MaxRatio)
	}
	return out, true, nil
}
