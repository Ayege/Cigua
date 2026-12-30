// Package proxy is the local guard: a reverse proxy that inspects traffic
// between an AI coding assistant or agent (e.g. goose) and its LLM / MCP
// upstream with the same engine and SecurityProfile as the cluster.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Proxy inspects and forwards HTTP traffic to Upstream.
type Proxy struct {
	Engine           *guard.Engine
	Upstream         *url.URL
	IDs              ports.IDGen
	Route            string
	Agent            string // identity to attribute local traffic to
	InspectResponses bool
}

type ctxKey struct{}

type state struct {
	meta   guard.Meta
	format guard.Format
	action domain.Action // the request's action, kept for guard.ActionHeader
}

// Handler returns the proxy handler.
func (p *Proxy) Handler() http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(p.Upstream)
			pr.Out.Host = p.Upstream.Host
		},
		ModifyResponse: p.modifyResponse,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			// The client shows the body and little else, so it says that the
			// guard is up and what behind it is not.
			slog.Warn("the upstream did not answer", "upstream", p.Upstream.Host, "err", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
				"message": "Cigua: the upstream " + p.Upstream.Host + " did not answer", "type": "upstream_error", "code": "upstream_unreachable"}})
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every line of a list header is read, as the upstream reads them
		// (RFC 9110 §5.3): Header.Get would see only the first.
		m := guard.Meta{RequestID: p.IDs.NewID(), Path: r.URL.RequestURI(), Method: r.Method, Route: p.Route, Agent: p.Agent, Peer: p.Upstream.Host,
			RequestEncoding: guard.HeaderList(r.Header.Values("Content-Encoding")), ContentType: r.Header.Get("Content-Type"),
			SignedBody: guard.SignsBody(r.URL.RequestURI(), r.Header.Values("Authorization")), BodyDigests: guard.BodyDigests(maps.Keys(r.Header)),
			PromptOrigin: guard.PromptOrigin(r.Header.Values(guard.PromptOriginHeader)...)}
		// One configuration for the request and its reply.
		p.Engine.Resolve(&m)
		// The session and its parent come from a signed claim, or from the
		// client's headers only where its policy accepts them (ADR-0044);
		// the claim is for the guard, not the upstream.
		s, err := p.Engine.Session(p.Agent, app.SessionSources{
			Claim: r.Header.Get(guard.SessionClaimHeader), Client: r.Header.Get(guard.ClientSessionHeader),
			ParentClient: r.Header.Get(guard.ClientParentHeader)})
		if err != nil {
			writeBlock(w, p.Engine.RefuseSession(m, err))
			return
		}
		m.SetSession(s)
		r.Header.Del(guard.SessionClaimHeader)
		if auth := p.Engine.AuthorizeHeaders(m, r.Method, r.Host, guard.HeaderList(r.Header.Values("Authorization"))); auth.Refused {
			for k, v := range auth.Headers {
				w.Header().Set(k, v)
			}
			w.WriteHeader(auth.Status)
			_, _ = w.Write(auth.Body)
			return
		} else if auth.StripAuthorization {
			r.Header.Del("Authorization")
		}
		// ReverseProxy would splice an upgraded connection to the upstream
		// and forward its bytes uninspected.
		if out, refused := p.Engine.RefuseTunnel(m, guard.HeaderList(r.Header.Values("Upgrade")), guard.HeaderList(r.Header.Values(":protocol"))); refused {
			writeBlock(w, out)
			return
		}
		// One byte past the request limit is enough for Request to refuse
		// a longer body: the rest is never read.
		body, err := io.ReadAll(io.LimitReader(r.Body, p.Engine.MaxRequest()+1))
		if err != nil {
			http.Error(w, "request body unreadable", http.StatusBadRequest)
			return
		}
		out := p.Engine.Request(r.Context(), m, body)
		if out.Action == domain.ActionBlock || out.Action == domain.ActionRequireApproval {
			writeBlock(w, out)
			return
		}
		if out.Mutated {
			body = out.Body
		}
		if out.DropContentEncoding() {
			r.Header.Del("Content-Encoding")
		}
		for _, h := range out.RemoveHeaders {
			r.Header.Del(h)
		}
		for k, v := range out.SetHeaders {
			r.Header.Set(k, v)
		}
		m.System = out.System
		m.Query = out.Query
		m.Conversation = out.Conversation
		m.Listing, m.Called = out.Listing, out.Called
		m.Model = out.Model // reasoning items of the reply bind to it
		if r.Header.Get("X-Cigua-Grounding") == "prompt" {
			m.Grounding = out.Prompt
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		if p.InspectResponses {
			r.Header.Del("Accept-Encoding") // keep upstream responses inspectable (as ext_proc does)
		}
		r = r.WithContext(contextWith(r, &state{meta: m, format: out.Format, action: out.Action}))
		rp.ServeHTTP(w, r)
	})
}

func (p *Proxy) modifyResponse(resp *http.Response) error {
	if resp.Request == nil {
		return nil
	}
	st, _ := resp.Request.Context().Value(ctxKey{}).(*state)
	if st == nil {
		return nil
	}
	if !p.InspectResponses {
		resp.Header.Set(guard.ActionHeader, st.action.String())
		return nil
	}
	meta := st.meta
	meta.ResponseEncoding = guard.HeaderList(resp.Header.Values("Content-Encoding"))
	meta.ReplyDigests = guard.BodyDigests(maps.Keys(resp.Header))
	if s := p.Engine.NewStream(meta, st.format, resp.Header.Get("Content-Type")); s != nil {
		// Windowed streaming (ADR-0031): release inspected windows as they
		// arrive. ReverseProxy flushes a body of unknown length at once,
		// SSE or an AWS event stream. The headers leave before a
		// block can change the body: its length and digests go.
		resp.Body = &streamBody{ctx: resp.Request.Context(), up: resp.Body, s: s}
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
		for _, h := range meta.ReplyDigests {
			resp.Header.Del(h)
		}
		// The reply's verdict is not known when the headers go out.
		resp.Header.Set(guard.ActionHeader, guard.StreamedAction(st.action))
		return nil
	}
	// One byte past the limit is enough for Response to refuse a longer
	// reply, as it refuses one that decodes past it: the rest is
	// never read.
	body, err := io.ReadAll(io.LimitReader(resp.Body, p.Engine.MaxReply()+1))
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	out := p.Engine.Response(resp.Request.Context(), meta, st.format, resp.Header.Get("Content-Type"), body)
	switch {
	case out.Action == domain.ActionBlock || out.Action == domain.ActionRequireApproval:
		body = out.Body
		resp.StatusCode = out.Status
		resp.Header.Set("Content-Type", "application/json")
	case out.Mutated:
		body = out.Body
	}
	if out.DropContentEncoding() {
		resp.Header.Del("Content-Encoding")
	}
	for _, h := range out.RemoveHeaders {
		resp.Header.Del(h)
	}
	resp.Header.Set(guard.ActionHeader, guard.ReplyAction(st.action, out.Action))
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

func writeBlock(w http.ResponseWriter, out guard.Outcome) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(guard.ActionHeader, out.Action.String())
	w.WriteHeader(out.Status)
	_, _ = w.Write(out.Body)
}

// streamBody reads the upstream stream and returns only what the windowed
// inspector releases.
type streamBody struct {
	ctx  context.Context
	up   io.ReadCloser
	s    *guard.Stream
	buf  []byte
	done bool
}

func (b *streamBody) Read(p []byte) (int, error) {
	chunk := make([]byte, 4096)
	for len(b.buf) == 0 {
		if b.done {
			return 0, io.EOF
		}
		n, err := b.up.Read(chunk)
		end := err != nil
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err // the client sees a cut stream, never unreleased text
		}
		if n == 0 && !end {
			continue
		}
		c := b.s.Write(b.ctx, chunk[:n], end)
		b.buf = append(b.buf, c.Body...)
		b.done = c.Done || end
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}

func (b *streamBody) Close() error { return b.up.Close() }
