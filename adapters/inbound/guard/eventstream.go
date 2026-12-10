package guard

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// AWS event stream (application/vnd.amazon.eventstream), the binary framing
// of Bedrock ConverseStream and InvokeModelWithResponseStream replies.
//
// Each message is: total length (4), headers length (4), prelude CRC (4),
// headers, payload, message CRC (4); big-endian, CRC-32 (IEEE). A frame that
// does not check out is an error: the reply is refused rather than forwarded
// uninspected (SEC-01).

var (
	errEventStream    = errors.New("malformed AWS event stream")
	errAmbiguousChunk = errors.New("ambiguous AWS event stream chunk: more than one bytes key")
)

// maxEventFrame bounds one message (AWS caps payloads at 16 MiB).
const maxEventFrame = 16<<20 + 1<<16

// eventPreludeLen is the size of a message's prelude: total length, headers
// length and their CRC.
const eventPreludeLen = 12

// isEventStream reports an AWS event-stream content type.
func isEventStream(contentType string) bool {
	return strings.Contains(strings.ToLower(contentType), "application/vnd.amazon.eventstream")
}

// bedrockStreamRoute reports a Bedrock streaming operation: its reply is an
// event stream whatever the Content-Type header says.
func bedrockStreamRoute(f Format, path string) bool {
	return (f == FormatBedrockConverse || f == FormatBedrockInvoke) && strings.HasSuffix(normPath(path), "-stream")
}

// hasEventPrelude reports whether body starts with a message prelude whose
// CRC checks out. Text does not: the first byte of a length is 0 or 1.
func hasEventPrelude(body []byte) bool {
	if len(body) < eventPreludeLen {
		return false
	}
	total, hlen := binary.BigEndian.Uint32(body[0:4]), binary.BigEndian.Uint32(body[4:8])
	return total >= 16 && total <= maxEventFrame && hlen <= total-16 &&
		crc32.ChecksumIEEE(body[0:8]) == binary.BigEndian.Uint32(body[8:12])
}

// encodeEventFrame encodes one message with string headers, in order.
func encodeEventFrame(headers [][2]string, payload []byte) []byte {
	hlen := 0
	for _, kv := range headers {
		hlen += 1 + len(kv[0]) + 3 + len(kv[1])
	}
	total := eventPreludeLen + hlen + len(payload) + 4
	b := make([]byte, 0, total)
	b = binary.BigEndian.AppendUint32(b, uint32(total))
	b = binary.BigEndian.AppendUint32(b, uint32(hlen))
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	for _, kv := range headers {
		b = append(b, byte(len(kv[0])))
		b = append(b, kv[0]...)
		b = append(b, 7) // string
		b = binary.BigEndian.AppendUint16(b, uint16(len(kv[1])))
		b = append(b, kv[1]...)
	}
	b = append(b, payload...)
	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
}

// parseEventStream reads every message into the stream parser:
//   - an event {":event-type": T} with payload P is read as {T: P}, so
//     ConverseStream events read as {"contentBlockDelta": {...}};
//   - an InvokeModel "chunk" event {"bytes": base64} is read as the decoded
//     model-native chunk (for example an Anthropic stream event), and its
//     other fields as a {"chunk": {...}} document;
//   - an exception or error message is read as {T: P} too: its text reaches
//     the client, so it is inspected, and so is the text in its headers.
func parseEventStream(f Format, body []byte) (*parsed, error) {
	s := newStream(f)
	for n := 0; len(body) > 0; n++ {
		if n == maxStreamEvents {
			return nil, errStreamEvents
		}
		headers, payload, rest, err := nextEventFrame(body)
		if err != nil {
			return nil, err
		}
		body = rest
		kind := headers[":event-type"]
		if mt := headers[":message-type"]; mt == "exception" || mt == "error" {
			kind = headers[":exception-type"]
			if kind == "" {
				kind = headers[":error-code"]
			}
			if kind == "" {
				kind = mt
			}
		}
		if kind == "" {
			kind = "event"
		}
		if err := s.frame(kind, headers[":content-type"], payload); err != nil {
			return nil, err
		}
		s.headerText(kind, headers)
	}
	return s.finish()
}

// nextEventFrame reads the message at the start of body, both CRCs checked:
// its headers, its payload and the bytes after it.
func nextEventFrame(body []byte) (headers map[string]string, payload, rest []byte, err error) {
	if !hasEventPrelude(body) {
		return nil, nil, nil, errEventStream
	}
	total, hlen := binary.BigEndian.Uint32(body[0:4]), binary.BigEndian.Uint32(body[4:8])
	if uint64(total) > uint64(len(body)) {
		return nil, nil, nil, errEventStream
	}
	msg := body[:total]
	if crc32.ChecksumIEEE(msg[:total-4]) != binary.BigEndian.Uint32(msg[total-4:]) {
		return nil, nil, nil, errEventStream
	}
	if headers, err = eventHeaders(msg[eventPreludeLen : eventPreludeLen+hlen]); err != nil {
		return nil, nil, nil, err
	}
	return headers, msg[eventPreludeLen+hlen : total-4], body[total:], nil
}

// frame adds the payload of one message of the given event type.
func (s *stream) frame(kind, contentType string, payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	// Decoded as the non-streaming path decodes a reply: a repeated key
	// is one the client could read differently, and nesting past the budget
	// is not walked, so the reply is refused.
	doc, err := decodeJSON(payload)
	switch {
	case fatalJSON(err):
		return err
	case err != nil && isText(payload):
		// Not JSON: kept as text under the event type, still inspected.
		doc = string(payload)
	case err != nil:
		// Not text either: a part for the extractor, never escaped into text.
		s.p.addPart(domain.Part{Direction: s.dir(), MediaType: strings.ToLower(contentType), Data: payload})
		return nil
	}
	if env := obj(doc); kind == "chunk" && env != nil {
		inner, err := chunkBytes(env)
		if err != nil {
			return err
		}
		if inner != nil {
			if err := s.data(inner); err != nil {
				return err
			}
			if delete(env, "bytes"); len(env) == 0 {
				return nil
			}
		}
	}
	s.event(map[string]any{kind: doc})
	return nil
}

// eventRouting are the headers that hold protocol constants.
var eventRouting = map[string]bool{":message-type": true, ":event-type": true, ":exception-type": true, ":content-type": true, ":error-code": true}

// headerText inspects what a header shows the client: the text of an error
// frame (":error-message"), a header the guard does not know, and a routing
// header whose value does not read like a constant.
func (s *stream) headerText(kind string, headers map[string]string) {
	var text map[string]any
	for name, v := range headers {
		if eventRouting[name] && isConstant("type", v) {
			continue
		}
		if text == nil {
			text = map[string]any{}
		}
		text[name] = v
	}
	if text != nil {
		s.event(map[string]any{kind: text})
	}
}

// chunkBytes returns the model-native document of an InvokeModel chunk
// envelope {"bytes": base64}, or nil when it has none. The key is matched
// exactly, as clients do; an envelope that a case-insensitive client would
// read differently is refused.
func chunkBytes(env map[string]any) ([]byte, error) {
	for k := range env {
		if k != "bytes" && strings.EqualFold(k, "bytes") {
			return nil, errAmbiguousChunk
		}
	}
	s, _ := str(env["bytes"])
	if s == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errEventStream
	}
	return b, nil
}

// eventHeaders decodes the headers of one message; only string values are
// kept (the :event-type family), others are skipped by their size.
func eventHeaders(b []byte) (map[string]string, error) {
	h := map[string]string{}
	for len(b) > 0 {
		n := int(b[0])
		if len(b) < 1+n+1 {
			return nil, errEventStream
		}
		name := string(b[1 : 1+n])
		typ := b[1+n]
		b = b[2+n:]
		var size int
		switch typ {
		case 0, 1: // bool true / false: no value bytes
		case 2:
			size = 1
		case 3:
			size = 2
		case 4:
			size = 4
		case 5, 8: // long, timestamp
			size = 8
		case 9: // uuid
			size = 16
		case 6, 7: // byte array, string: 2-byte length prefix
			if len(b) < 2 {
				return nil, errEventStream
			}
			l := int(binary.BigEndian.Uint16(b[:2]))
			if len(b) < 2+l {
				return nil, errEventStream
			}
			if typ == 7 {
				h[name] = string(b[2 : 2+l])
			}
			b = b[2+l:]
			continue
		default:
			return nil, errEventStream
		}
		if len(b) < size {
			return nil, errEventStream
		}
		b = b[size:]
	}
	return h, nil
}
