package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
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

	pending  []byte // received, not released
	released []byte // tail of released bytes (look-back)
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
	if lim := s.e.Decode.withDefaults().MaxBytes; int64(len(s.all)+len(chunk)) > lim {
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
	cut := lastEventEnd(s.pending)
	if cut < 2*s.window {
		return StreamChunk{}
	}
	rel := lastEventEnd(s.pending[:cut-s.window])
	if rel == 0 {
		return StreamChunk{}
	}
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
	s.released = append(s.released, body...)
	if n := len(s.released); n > StreamLookback {
		tail := s.released[n-StreamLookback:]
		if i := bytes.Index(tail, []byte("\n\n")); i >= 0 {
			tail = tail[i+2:] // start at an event boundary
		}
		s.released = append([]byte(nil), tail...)
	}
	return StreamChunk{Body: body, Outcome: &out}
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

// lastEventEnd returns the length of the prefix of b made of complete SSE
// events (ending with a blank line), or 0. A line ends with CRLF, LF or a
// bare CR (WHATWG), as in sseLines.
func lastEventEnd(b []byte) int {
	end, lineStart := 0, 0
	for i := 0; i < len(b); i++ {
		if b[i] != '\n' && b[i] != '\r' {
			continue
		}
		next := i + 1
		if b[i] == '\r' && next < len(b) && b[next] == '\n' {
			next++
		}
		if i == lineStart { // an empty line ends an event
			end = next
		}
		lineStart = next
		i = next - 1
	}
	return end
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
