package guard

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"strings"
)

// AWS event stream (application/vnd.amazon.eventstream), the binary framing
// of Bedrock ConverseStream and InvokeModelWithResponseStream replies.
//
// Each message is: total length (4), headers length (4), prelude CRC (4),
// headers, payload, message CRC (4); big-endian, CRC-32 (IEEE). A frame that
// does not check out is an error: the reply is refused rather than forwarded
// uninspected (SEC-01).

var errEventStream = errors.New("malformed AWS event stream")

// maxEventFrame bounds one message (AWS caps payloads at 16 MiB).
const maxEventFrame = 16<<20 + 1<<16

// isEventStream reports an AWS event-stream content type.
func isEventStream(contentType string) bool {
	return strings.Contains(strings.ToLower(contentType), "application/vnd.amazon.eventstream")
}

// eventStreamEvents decodes every message into a JSON document for the
// stream parser:
//   - an event {":event-type": T} with payload P becomes {T: P}, so
//     ConverseStream events read as {"contentBlockDelta": {...}};
//   - an InvokeModel "chunk" event {"bytes": base64} becomes the decoded
//     model-native chunk (for example an Anthropic stream event);
//   - an exception or error message becomes {T: P} too: its text reaches
//     the client, so it is inspected.
func eventStreamEvents(body []byte) ([][]byte, error) {
	var out [][]byte
	for len(body) > 0 {
		if len(body) < 16 {
			return nil, errEventStream
		}
		total := binary.BigEndian.Uint32(body[0:4])
		hlen := binary.BigEndian.Uint32(body[4:8])
		if total < 16 || total > maxEventFrame || uint64(total) > uint64(len(body)) || uint64(hlen) > uint64(total-16) {
			return nil, errEventStream
		}
		if crc32.ChecksumIEEE(body[0:8]) != binary.BigEndian.Uint32(body[8:12]) {
			return nil, errEventStream
		}
		msg := body[:total]
		if crc32.ChecksumIEEE(msg[:total-4]) != binary.BigEndian.Uint32(msg[total-4:]) {
			return nil, errEventStream
		}
		headers, err := eventHeaders(msg[12 : 12+hlen])
		if err != nil {
			return nil, err
		}
		payload := msg[12+hlen : total-4]
		body = body[total:]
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
		if kind == "chunk" {
			var c struct {
				Bytes string `json:"bytes"`
			}
			if json.Unmarshal(payload, &c) == nil && c.Bytes != "" {
				b, err := base64.StdEncoding.DecodeString(c.Bytes)
				if err != nil {
					return nil, errEventStream
				}
				out = append(out, b)
				continue
			}
		}
		var doc any
		if len(payload) == 0 || json.Unmarshal(payload, &doc) != nil {
			// Not JSON: kept as text under the event type, still inspected.
			doc = string(payload)
		}
		b, err := json.Marshal(map[string]any{kind: doc})
		if err != nil {
			return nil, errEventStream
		}
		out = append(out, b)
	}
	return out, nil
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
