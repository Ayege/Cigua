// Package proxy is the local guard: a reverse proxy that inspects traffic
// between an AI coding assistant or agent (e.g. goose) and its LLM / MCP
// upstream with the same engine and SecurityProfile as the cluster.
package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"

	"github.com/thureon/thureon/adapters/inbound/guard"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// Proxy inspects and forwards HTTP traffic to Upstream.
type Proxy struct {
	Engine           *guard.Engine
	Upstream         *url.URL
	IDs              ports.IDGen
	Route            string
	Agent            string // identity to attribute local traffic to
	InspectResponses bool
	MaxBody          int64
}

type ctxKey struct{}

type state struct {
	meta   guard.Meta
	format guard.Format
}

// Handler returns the proxy handler.
func (p *Proxy) Handler() http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(p.Upstream)
			pr.Out.Host = p.Upstream.Host
		},
		ModifyResponse: p.modifyResponse,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		max := p.MaxBody
		if max == 0 {
			max = 16 << 20
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, max+1))
		if err != nil || int64(len(body)) > max {
			http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		m := guard.Meta{RequestID: p.IDs.NewID(), Path: r.URL.Path, Route: p.Route, Agent: p.Agent, Peer: p.Upstream.Host,
			RequestEncoding: r.Header.Get("Content-Encoding")}
		out := p.Engine.Request(r.Context(), m, body)
		if out.Action == domain.ActionBlock || out.Action == domain.ActionRequireApproval {
			writeBlock(w, out)
			return
		}
		if out.Mutated {
			body = out.Body
			if out.Decoded {
				r.Header.Del("Content-Encoding") // the redacted body is identity-encoded
			}
		}
		if r.Header.Get("X-Thureon-Grounding") == "prompt" {
			m.Grounding = out.Prompt
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		r.Header.Del("Accept-Encoding") // keep upstream responses inspectable
		r = r.WithContext(contextWith(r, &state{meta: m, format: out.Format}))
		rp.ServeHTTP(w, r)
	})
}

func (p *Proxy) modifyResponse(resp *http.Response) error {
	if !p.InspectResponses || resp.Request == nil {
		return nil
	}
	st, _ := resp.Request.Context().Value(ctxKey{}).(*state)
	if st == nil {
		return nil
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	meta := st.meta
	meta.ResponseEncoding = resp.Header.Get("Content-Encoding")
	out := p.Engine.Response(resp.Request.Context(), meta, st.format, resp.Header.Get("Content-Type"), body)
	switch {
	case out.Action == domain.ActionBlock || out.Action == domain.ActionRequireApproval:
		body = out.Body
		resp.StatusCode = out.Status
		resp.Header.Set("Content-Type", "application/json")
		resp.Header.Del("Content-Encoding")
	case out.Mutated:
		body = out.Body
		if out.Decoded {
			resp.Header.Del("Content-Encoding")
		}
	}
	resp.Header.Set("X-Thureon-Action", out.Action.String())
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

func writeBlock(w http.ResponseWriter, out guard.Outcome) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Thureon-Action", out.Action.String())
	w.WriteHeader(out.Status)
	_, _ = w.Write(out.Body)
}
