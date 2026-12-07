package extproc

import "strings"

// SPIFFEFromXFCC returns the client SPIFFE id in Envoy's
// x-forwarded-client-cert header, or "" (B189). The grammar is Envoy's
// (configuration/http/http_conn_man/headers, v1.40.2): elements are
// separated by ",", the key=value pairs of an element by ";"; a value that
// holds ",", ";" or "=" is double-quoted, and a quote inside it is written
// \". The last element is the one the nearest proxy appended, so it
// describes the client of that proxy. Its URI keys are the client
// certificate's URI SANs, one pair each: exactly one of them must be a
// SPIFFE id, as an X.509-SVID carries exactly one. A header that does not
// parse gives no identity.
//
// The guard reads XFCC only from an authenticated gateway (ADR-0042), so
// the parser is defence in depth; it still never lets a quoted value move
// an element or pair boundary.
func SPIFFEFromXFCC(xfcc string) string {
	elements, ok := splitXFCC(xfcc)
	if !ok || len(elements) == 0 {
		return ""
	}
	id := ""
	for _, kv := range elements[len(elements)-1] {
		if !strings.EqualFold(kv[0], "URI") || !strings.HasPrefix(kv[1], "spiffe://") {
			continue
		}
		if id != "" {
			return "" // two SPIFFE ids: not one client
		}
		id = kv[1]
	}
	return id
}

// splitXFCC parses an XFCC header into elements of key/value pairs, with
// quotes removed and \" unescaped. ok is false when the header does not
// follow the grammar: an unterminated quote, text after a closing quote, a
// quote inside a bare value, or a pair without "=".
func splitXFCC(s string) (elements [][][2]string, ok bool) {
	var (
		pairs  [][2]string
		key    string
		val    strings.Builder
		inKey  = true
		quoted bool // the value started with a quote
		closed bool // ... and its closing quote has been read
		tok    strings.Builder
	)
	endPair := func() bool {
		if inKey {
			if strings.TrimSpace(tok.String()) == "" {
				tok.Reset()
				return true // empty pair: ";;" or a trailing ";"
			}
			return false
		}
		if quoted && !closed {
			return false
		}
		v := val.String()
		if !quoted {
			v = strings.TrimSpace(v)
		}
		pairs = append(pairs, [2]string{strings.TrimSpace(key), v})
		key, inKey, quoted, closed = "", true, false, false
		val.Reset()
		tok.Reset()
		return true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inKey:
			switch c {
			case '=':
				key, inKey = tok.String(), false
				tok.Reset()
			case ',', ';':
				if !endPair() {
					return nil, false
				}
				if c == ',' {
					elements, pairs = append(elements, pairs), nil
				}
			case '"':
				return nil, false
			default:
				tok.WriteByte(c)
			}
		case quoted && !closed:
			switch {
			case c == '\\' && i+1 < len(s) && s[i+1] == '"':
				val.WriteByte('"')
				i++
			case c == '"':
				closed = true
			default:
				val.WriteByte(c)
			}
		default:
			switch {
			case c == ',' || c == ';':
				if !endPair() {
					return nil, false
				}
				if c == ',' {
					elements, pairs = append(elements, pairs), nil
				}
			case closed:
				if c != ' ' && c != '\t' {
					return nil, false // text after the closing quote
				}
			case c == '"':
				if strings.TrimSpace(val.String()) != "" {
					return nil, false // a quote inside a bare value
				}
				val.Reset()
				quoted = true
			default:
				val.WriteByte(c)
			}
		}
	}
	if !endPair() {
		return nil, false
	}
	return append(elements, pairs), true
}
