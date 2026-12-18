package guard

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Windowed streaming inspection (ADR-0031).
//
// In buffered mode the gateway holds a streamed response until it ends and
// the guard inspects it once. In windowed mode the guard receives the stream
// in chunks and releases it in windows:
//
//   - Only complete events are released (SSE events, AWS event-stream
//     messages, NDJSON lines); a partial event stays pending.
//   - Once the pending complete events reach two windows, they are inspected
//     together with the tail of what was already released (look-back).
//   - Allow and flag release the older events and hold back the newest
//     window, so text is released only after at least one window of what
//     follows it was inspected with it: an attack shorter than a window is
//     seen whole before any part of it reaches the client. Block replaces it with a
//     protocol-correct error event and drops the rest of the stream.
//   - Tool-call fragments and redaction are never released early: the rest
//     of the stream is held and decided at the end, as in buffered mode.
//   - The stream is kept for the final pass, up to the maximum body size
//     (DecodeLimits.MaxBytes): a longer stream ends with an error event.
//   - At the end, the whole stream goes through Engine.Response once: usage
//     and cost are recorded, tool calls are authorized, and a detection that
//     only the whole text shows still ends the stream with an error event.
//
// The trade-off is stated in ADR-0031: text released before a late
// detection has reached the client. Profiles that cannot accept that keep
// the default, buffered.

// StreamLookback is how many bytes of released events are inspected again
// with the next window.
const StreamLookback = 512

// StreamChunk is what the caller forwards for one received chunk.
type StreamChunk struct {
	// Body replaces the received chunk (possibly empty: held back).
	Body []byte
	// Done reports that the stream was ended by the guard: drop later chunks.
	Done bool
	// Outcome is the decision of the window or final pass that produced
	// Body, when one ran.
	Outcome *Outcome
}

// streamState is where a windowed stream is:
//
//	windowing -> holding   a tool call or a redaction: nothing more is
//	                       released until the final pass
//	windowing -> done      a window blocked: the stream ended with an error
//	windowing | holding -> done   the last chunk: the final pass ran; or the
//	                       stream passed the body size limit and was refused
//
// done is final: later chunks are dropped.
type streamState uint8

const (
	streamWindowing streamState = iota
	streamHolding
	streamDone
)

// Stream is the windowed inspector of one streamed response.
type Stream struct {
	e           *Engine
	m           Meta
	format      Format
	contentType string
	route       Route // resolved once, for every window and the final pass
	window      int

	pending []byte // received, not released
	base    int    // stream offset of pending[0]
	frames  framer
	ends    []int // stream offsets just past each complete pending event
	// released is the look-back: the newest released events, whole, at
	// most StreamLookback bytes. tailEnds are the stream offsets where its
	// events end.
	released []byte
	tailEnds []int
	all      []byte // every received byte, for the final pass (at most Decode.MaxBytes)
	state    streamState
}

// NewStream starts windowed inspection of one streamed response, or
// returns nil when the response is inspected whole: the route's profile
// does not ask for windows, the body is encoded (m.ResponseEncoding: it
// cannot be decoded chunk by chunk), or it is not a token stream of an LLM
// API (streamFramer: MCP and A2A streams carry whole JSON-RPC messages and
// keep buffered inspection). Every window and the final pass read one
// route: the exchange's (Meta.Config, B553), or one resolved here (B366).
func (e *Engine) NewStream(m Meta, f Format, contentType string) *Stream {
	rt := e.routeOf(m)
	if !rt.Profile.Streaming.Windowed() {
		return nil
	}
	if enc := strings.TrimSpace(strings.ToLower(m.ResponseEncoding)); enc != "" && enc != "identity" {
		return nil
	}
	fr := streamFramer(f, contentType)
	if fr == nil {
		return nil
	}
	return &Stream{e: e, m: m, format: f, contentType: contentType, route: rt, window: rt.Profile.Streaming.Window(), frames: fr}
}

// streamFramer returns the framer of a token stream in this format and
// content type, or nil for a stream that is not windowed: SSE for Chat
// Completions, Responses, Anthropic, Gemini (alt=sse) and Cohere, the AWS
// event stream for Bedrock (B276), NDJSON lines for a route of no known
// format, which is where Ollama and Cohere v1 sit (B440). A Gemini stream
// without alt=sse is one JSON array, which only the final pass can read.
func streamFramer(f Format, contentType string) framer {
	switch f {
	case FormatJSON:
		if isNDJSONType(contentType) {
			return &ndjsonFramer{}
		}
	case FormatChatCompletions, FormatResponses, FormatAnthropic, FormatGemini, FormatCohere:
		if isSSEType(contentType) {
			return &sseFramer{}
		}
	case FormatBedrockConverse, FormatBedrockInvoke:
		if isEventStream(contentType) {
			return &eventFramer{}
		}
	}
	return nil
}

// Write takes the next chunk of the stream; end marks the last one.
func (s *Stream) Write(ctx context.Context, chunk []byte, end bool) StreamChunk {
	if s.state == streamDone {
		return StreamChunk{Done: true}
	}
	// The whole stream is kept for the final pass, so it is bounded.
	if lim := s.e.MaxReply(); int64(len(s.all)+len(chunk)) > lim {
		return s.refuse("uninspectable upstream body: stream exceeds " + strconv.FormatInt(lim, 10) + " bytes")
	}
	s.pending = append(s.pending, chunk...)
	s.all = append(s.all, chunk...)
	if end {
		return s.finish(ctx)
	}
	if s.state == streamHolding {
		return StreamChunk{}
	}
	// Inspect every complete event, but release only those followed by at
	// least one window of newer events (hold-back): an attack shorter than
	// the window is seen whole before any of it is released.
	ends, err := s.frames.feed(s.ends, chunk)
	if err != nil {
		return s.refuse("uninspectable upstream body: " + err.Error())
	}
	s.ends = ends
	if len(ends) == 0 || ends[len(ends)-1]-s.base < 2*s.window {
		return StreamChunk{}
	}
	last := ends[len(ends)-1]
	cut := last - s.base
	n := sort.SearchInts(ends, last-s.window+1) // the events that end a window before the last
	if n == 0 {
		return StreamChunk{}
	}
	rel := ends[n-1] - s.base
	ctxBytes := append(append([]byte(nil), s.released...), s.pending[:cut]...)
	p, err := s.frames.parse(s.format, ctxBytes)
	if err != nil {
		return s.refuse("uninspectable upstream body: " + err.Error())
	}
	if len(p.calls) > 0 {
		s.state = streamHolding // a tool call is decided whole, at the end
		return StreamChunk{}
	}
	if out, ok := s.e.quarantined(s.m, domain.DirectionResponse); ok {
		return s.block(p, out)
	}
	out := Outcome{Format: s.format, Stream: true, Model: p.model}
	quiet := *s.e
	quiet.Metrics = nil // the final pass records the stream once
	quiet.inspect(app.PartialInspection(ctx), s.m, s.route.Profile, p, protocolOf(s.format), &out)
	switch out.Action {
	case domain.ActionBlock, domain.ActionRequireApproval:
		for _, v := range out.Verdicts {
			s.e.observe(s.m.Route, protocolOf(s.format), domain.DirectionResponse, v)
		}
		return s.block(p, out)
	case domain.ActionRedact:
		s.state = streamHolding // redaction needs the whole stream: decided at the end
		return StreamChunk{}
	}
	body := append([]byte(nil), s.pending[:rel]...)
	s.pending = append([]byte(nil), s.pending[rel:]...)
	s.lookBack(body, ends[:n])
	s.base += rel
	s.ends = ends[n:]
	return StreamChunk{Body: body, Outcome: &out}
}

// lookBack adds released events that end at the stream offsets ends to the
// look-back, and keeps the newest of them, whole, within StreamLookback
// bytes: the look-back starts at an event boundary.
func (s *Stream) lookBack(body []byte, ends []int) {
	end := s.base + len(body)
	start := end - len(s.released) - len(body) // stream offset of released[0]
	s.released = append(s.released, body...)
	s.tailEnds = append(s.tailEnds, ends...)
	from, k := start, 0
	for end-from > StreamLookback && k < len(s.tailEnds) {
		from = s.tailEnds[k]
		k++
	}
	s.released = append([]byte(nil), s.released[from-start:]...)
	s.tailEnds = s.tailEnds[k:]
}

// finish runs the final pass over the whole stream and releases what is
// still pending, or ends the stream with an error event.
//
// The final pass redacts only a stream it reads as one document (a label
// with no events, B146; one NDJSON line): one it reads as events blocks
// instead. Nothing of such a stream was released, so the redacted body
// goes in its place; were anything released, the stream is refused.
func (s *Stream) finish(ctx context.Context) StreamChunk {
	out := s.e.response(ctx, s.m, s.route, s.format, s.contentType, s.all)
	s.state = streamDone
	switch {
	case out.Action == domain.ActionBlock, out.Action == domain.ActionRequireApproval:
		return StreamChunk{Body: s.errorEvent(out), Done: true, Outcome: &out}
	case out.Mutated && s.base > 0:
		return s.refuse("redaction of a stream already partly released is not supported")
	case out.Mutated:
		return StreamChunk{Body: out.Body, Done: true, Outcome: &out}
	}
	return StreamChunk{Body: s.pending, Done: true, Outcome: &out}
}

// refuse ends a stream the guard cannot inspect with an error event.
func (s *Stream) refuse(reason string) StreamChunk {
	out := s.e.refuse(s.m, s.format, domain.DirectionResponse, http.StatusBadGateway, reason)
	out.Stream = true
	s.state = streamDone
	s.pending, s.released, s.all = nil, nil, nil
	return StreamChunk{Body: s.errorEvent(out), Done: true, Outcome: &out}
}

func (s *Stream) block(p *parsed, out Outcome) StreamChunk {
	s.state = streamDone
	out.Action = domain.Stricter(out.Action, domain.ActionBlock)
	out.Status, out.Body = blockReply(p, &out)
	return StreamChunk{Body: s.errorEvent(out), Done: true, Outcome: &out}
}

// framer finds where complete events end as a stream arrives, reading each
// byte once (B68: scanning all pending bytes for every chunk cost time
// quadratic in the size of one event), and reads whole events.
type framer interface {
	// feed reads the next bytes of the stream and appends to ends the
	// stream offset just past each event they complete. An error is
	// framing no client reads past: the stream is refused.
	feed(ends []int, chunk []byte) ([]int, error)
	// parse reads bytes that hold whole events, as the final pass does.
	parse(f Format, events []byte) (*parsed, error)
}

// sseFramer frames SSE. A line ends with CRLF, LF or a bare CR (WHATWG), as
// in sseLines, and an empty line ends an event. A CR is a line end only
// once the next byte shows whether a LF belongs to it, so an event never
// ends between the two.
type sseFramer struct {
	read      int  // stream offset of the next byte
	lineStart int  // stream offset where the current line starts
	cr        bool // the last byte read was a CR
}

func (f *sseFramer) feed(ends []int, chunk []byte) ([]int, error) {
	for _, c := range chunk {
		at := f.read
		f.read++
		if f.cr {
			f.cr = false
			if c == '\n' {
				ends = f.lineEnd(ends, at-1, at+1) // CRLF
				continue
			}
			ends = f.lineEnd(ends, at-1, at) // a bare CR
		}
		switch c {
		case '\r':
			f.cr = true
		case '\n':
			ends = f.lineEnd(ends, at, at+1)
		}
	}
	return ends, nil
}

// lineEnd ends the current line: its line end starts at term, and the next
// line starts at next.
func (f *sseFramer) lineEnd(ends []int, term, next int) []int {
	if term == f.lineStart {
		ends = append(ends, next) // an empty line ends an event
	}
	f.lineStart = next
	return ends
}

func (f *sseFramer) parse(fm Format, events []byte) (*parsed, error) {
	return parseStream(fm, sseEvents(events))
}

// eventFramer frames an AWS event stream: a message starts with a prelude
// that gives its total length, so only the prelude is read and the rest is
// counted. A prelude that does not check out is refused, as the final pass
// would refuse it.
type eventFramer struct {
	read    int                   // stream offset of the next byte
	prelude [eventPreludeLen]byte // the current message's prelude
	have    int                   // bytes of it read
	left    int                   // bytes of the current message after its prelude still to come
}

func (f *eventFramer) feed(ends []int, chunk []byte) ([]int, error) {
	for len(chunk) > 0 {
		var k int
		if f.left == 0 {
			k = copy(f.prelude[f.have:], chunk)
			if f.have += k; f.have == eventPreludeLen {
				if !hasEventPrelude(f.prelude[:]) {
					return ends, errEventStream
				}
				f.left = int(binary.BigEndian.Uint32(f.prelude[:4])) - eventPreludeLen
				f.have = 0
			}
		} else {
			k = min(f.left, len(chunk))
			if f.left -= k; f.left == 0 {
				ends = append(ends, f.read+k)
			}
		}
		f.read += k
		chunk = chunk[k:]
	}
	return ends, nil
}

func (f *eventFramer) parse(fm Format, events []byte) (*parsed, error) {
	return parseEventStream(fm, events)
}

// ndjsonFramer frames NDJSON: a line ends at a newline, as ndjsonEvents
// splits it. A line with nothing on it is no event: the final pass skips it,
// and it ends none here, so blank lines cost no event.
type ndjsonFramer struct {
	read    int  // stream offset of the next byte
	content bool // the current line has a byte besides spaces, tabs and CRs
}

func (f *ndjsonFramer) feed(ends []int, chunk []byte) ([]int, error) {
	for _, c := range chunk {
		f.read++
		switch c {
		case '\n':
			if f.content {
				ends = append(ends, f.read)
			}
			f.content = false
		case ' ', '\t', '\r':
		default:
			f.content = true
		}
	}
	return ends, nil
}

// parse reads whole lines as the final pass does. A line that is not JSON
// refuses the stream: a reply that starts like JSON never falls back to
// text (SEC-22), and a window would release what the final pass refuses.
func (f *ndjsonFramer) parse(fm Format, events []byte) (*parsed, error) {
	lines := ndjsonLines(events)
	if !allJSON(lines) {
		return nil, fmt.Errorf("%w: a line of the stream is not JSON", errMalformed)
	}
	return parseStream(fm, lines)
}

// errorEvent renders a block as the error event the client reads in this
// stream: its protocol's (streamError), or for NDJSON the error line that
// Ollama's clients raise.
func (s *Stream) errorEvent(out Outcome) []byte {
	if _, ok := s.frames.(*ndjsonFramer); ok {
		d, _ := json.Marshal(map[string]string{"error": blockMessage(out)})
		return append(d, '\n')
	}
	return streamError(s.format, out)
}

// blockMessage is the text of the error event of a blocked stream.
func blockMessage(out Outcome) string {
	msg := "Blocked by Cigua security policy"
	if ids := detectionIDs(out.Verdicts); len(ids) > 0 {
		msg += " (" + strings.Join(ids, ", ") + ")"
	}
	return msg
}

// streamError renders a block as the error event of the stream's protocol,
// so clients end the stream the way they end an upstream error.
func streamError(f Format, out Outcome) []byte {
	msg := blockMessage(out)
	switch f {
	case FormatAnthropic:
		return sseEvent("error", map[string]any{"type": "error", "error": map[string]any{"type": "permission_error", "message": msg}})
	case FormatResponses:
		return sseEvent("error", map[string]any{"type": "error", "code": "cigua_policy_violation", "message": msg})
	case FormatCohere:
		// The stream's last event, with the error finish reason.
		return sseEvent("message-end", map[string]any{"type": "message-end", "delta": map[string]any{"finish_reason": "ERROR", "error": msg}})
	case FormatGemini:
		// The error object in place of a chunk, which the Gemini SDKs raise.
		return sseEvent("", json.RawMessage(out.Body))
	case FormatBedrockConverse, FormatBedrockInvoke:
		// An exception message, which both stream operations model and the
		// AWS SDKs raise as ModelStreamErrorException.
		d, _ := json.Marshal(map[string]any{"message": msg})
		return encodeEventFrame([][2]string{{":message-type", "exception"}, {":exception-type", "modelStreamErrorException"}, {":content-type", contentTypeJSON}}, d)
	default:
		// Chat Completions: an error object, then the end marker.
		return append(sseEvent("", json.RawMessage(out.Body)), "data: [DONE]\n\n"...)
	}
}

// sseEvent renders one SSE event of the given type ("": none) and data.
func sseEvent(event string, data any) []byte {
	d, _ := json.Marshal(data)
	var b bytes.Buffer
	if event != "" {
		b.WriteString("event: " + event + "\n")
	}
	b.WriteString("data: ")
	b.Write(d)
	b.WriteString("\n\n")
	return b.Bytes()
}
