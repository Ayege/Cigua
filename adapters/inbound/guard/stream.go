package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Windowed streaming inspection (ADR-0031).
//
// In buffered mode the gateway holds a streamed (SSE) response until it ends
// and the guard inspects it once. In windowed mode the guard receives the
// stream in chunks and releases it in windows:
//
//   - Only complete SSE events are released; a partial event stays pending.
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
	window      int

	pending []byte // received, not released
	base    int    // stream offset of pending[0]
	events  sseFramer
	// released is the look-back: the newest released events, whole, at
	// most StreamLookback bytes. tailEnds are the stream offsets where its
	// events end.
	released []byte
	tailEnds []int
	all      []byte // every received byte, for the final pass (at most Decode.MaxBytes)
	state    streamState
}

// StreamWindowed reports whether a response on route with this format,
// content type and encoding is inspected in windows. Only token streams of
// LLM APIs are windowed: MCP and A2A streams carry whole JSON-RPC messages
// and keep buffered inspection, and an encoded body cannot be decoded
// chunk by chunk.
func (e *Engine) StreamWindowed(route string, f Format, contentType, encoding string) bool {
	if !e.profile(route).Streaming.Windowed() {
		return false
	}
	switch f {
	case FormatChatCompletions, FormatResponses, FormatAnthropic:
	default:
		return false
	}
	if enc := strings.TrimSpace(strings.ToLower(encoding)); enc != "" && enc != "identity" {
		return false
	}
	return strings.Contains(strings.ToLower(contentType), "text/event-stream")
}

// NewStream starts windowed inspection of one streamed response.
func (e *Engine) NewStream(m Meta, f Format, contentType string) *Stream {
	return &Stream{e: e, m: m, format: f, contentType: contentType, window: e.profile(m.Route).Streaming.Window()}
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
	s.events.feed(chunk)
	ends := s.events.ends
	if len(ends) == 0 || ends[len(ends)-1]-s.base < 2*s.window {
		return StreamChunk{}
	}
	cut := ends[len(ends)-1] - s.base
	n := sort.SearchInts(ends, s.base+cut-s.window+1) // the events that end a window before cut
	if n == 0 {
		return StreamChunk{}
	}
	rel := ends[n-1] - s.base
	ctxBytes := append(append([]byte(nil), s.released...), s.pending[:cut]...)
	p, err := parseStream(s.format, sseEvents(ctxBytes))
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
	quiet.inspect(app.PartialInspection(ctx), s.m, quiet.profile(s.m.Route), p, protocolOf(s.format), &out)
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
	s.events.ends = ends[n:]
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
func (s *Stream) finish(ctx context.Context) StreamChunk {
	out := s.e.Response(ctx, s.m, s.format, s.contentType, s.all)
	s.state = streamDone
	switch out.Action {
	case domain.ActionBlock, domain.ActionRequireApproval:
		return StreamChunk{Body: streamError(s.format, out), Done: true, Outcome: &out}
	}
	return StreamChunk{Body: s.pending, Done: true, Outcome: &out}
}

// refuse ends a stream the guard cannot inspect with an error event.
func (s *Stream) refuse(reason string) StreamChunk {
	out := s.e.refuse(s.m, s.format, domain.DirectionResponse, http.StatusBadGateway, reason)
	out.Stream = true
	s.state = streamDone
	s.pending, s.released, s.all = nil, nil, nil
	return StreamChunk{Body: streamError(s.format, out), Done: true, Outcome: &out}
}

func (s *Stream) block(p *parsed, out Outcome) StreamChunk {
	s.state = streamDone
	out.Action = domain.Stricter(out.Action, domain.ActionBlock)
	out.Status, out.Body = blockReply(p, &out)
	return StreamChunk{Body: streamError(s.format, out), Done: true, Outcome: &out}
}

// sseFramer finds where complete SSE events end as a stream arrives,
// reading each byte once (B68: scanning all pending bytes for every chunk
// cost time quadratic in the size of one event). Offsets count from the
// start of the stream. A line ends with CRLF, LF or a bare CR (WHATWG), as
// in sseLines, and an empty line ends an event. A CR is a line end only
// once the next byte shows whether a LF belongs to it, so an event never
// ends between the two.
type sseFramer struct {
	read      int   // stream offset of the next byte
	lineStart int   // stream offset where the current line starts
	cr        bool  // the last byte read was a CR
	ends      []int // stream offsets just past each complete event, ascending
}

// feed reads the next bytes of the stream.
func (f *sseFramer) feed(chunk []byte) {
	for _, c := range chunk {
		at := f.read
		f.read++
		if f.cr {
			f.cr = false
			if c == '\n' {
				f.lineEnd(at-1, at+1) // CRLF
				continue
			}
			f.lineEnd(at-1, at) // a bare CR
		}
		switch c {
		case '\r':
			f.cr = true
		case '\n':
			f.lineEnd(at, at+1)
		}
	}
}

// lineEnd ends the current line: its line end starts at term, and the next
// line starts at next.
func (f *sseFramer) lineEnd(term, next int) {
	if term == f.lineStart {
		f.ends = append(f.ends, next) // an empty line ends an event
	}
	f.lineStart = next
}

// streamError renders a block as the error event of the stream's protocol,
// so clients end the stream the way they end an upstream error.
func streamError(f Format, out Outcome) []byte {
	msg := "Blocked by Cigua security policy"
	if ids := detectionIDs(out.Verdicts); len(ids) > 0 {
		msg += " (" + strings.Join(ids, ", ") + ")"
	}
	var b bytes.Buffer
	switch f {
	case FormatAnthropic:
		d, _ := json.Marshal(map[string]any{"type": "error", "error": map[string]any{"type": "permission_error", "message": msg}})
		b.WriteString("event: error\ndata: ")
		b.Write(d)
		b.WriteString("\n\n")
	case FormatResponses:
		d, _ := json.Marshal(map[string]any{"type": "error", "code": "cigua_policy_violation", "message": msg})
		b.WriteString("event: error\ndata: ")
		b.Write(d)
		b.WriteString("\n\n")
	default:
		// Chat Completions: an error object, then the end marker.
		b.WriteString("data: ")
		b.Write(out.Body)
		b.WriteString("\n\ndata: [DONE]\n\n")
	}
	return b.Bytes()
}
