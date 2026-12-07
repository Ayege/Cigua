// Package extproc implements the Envoy External Processing (ext_proc v3) gRPC
// server: the network-intercept mode of the runtime guard. Any Envoy-based
// gateway works unchanged: Envoy Gateway, Istio ambient waypoints,
// agentgateway and Agent Router (AAIF).
//
// Envoy must send request and response bodies in BUFFERED mode
// (see deploy/gateway for EnvoyExtensionPolicy / filter config). For routes
// whose SecurityProfile sets streaming.mode=windowed, the server switches an
// SSE response to STREAMED mode with a per-response mode override (ADR-0031);
// that needs allow_mode_override on the ext_proc filter.
package extproc

import (
	"context"
	"errors"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Server is the ext_proc server.
type Server struct {
	extprocv3.UnimplementedExternalProcessorServer
	Engine *guard.Engine
	IDs    ports.IDGen
	// InspectResponses toggles response inspection (default true via New).
	InspectResponses bool
	// IdentityHeader names a header carrying the caller identity when the
	// gateway authenticates callers itself (e.g. JWT claim -> header). Only
	// enable it when the gateway strips the header from client input.
	IdentityHeader string
	// SessionHeader names a header carrying the session id when the gateway
	// asserts it (a JWT sid claim it verified, ADR-0044). Only enable it when
	// the gateway strips the header from client input.
	SessionHeader string
}

// New returns a server inspecting requests and responses.
func New(e *guard.Engine, ids ports.IDGen) *Server {
	return &Server{Engine: e, IDs: ids, InspectResponses: true}
}

// phase is where one HTTP exchange is in Envoy's ext_proc message order:
// request headers, request body (absent when the request has none),
// response headers, response body.
type phase uint8

const (
	phaseStart           phase = iota // nothing received yet
	phaseRequestHeaders               // headers seen (authorized); a body may follow
	phaseRequestDone                  // request body inspected
	phaseResponseHeaders              // response headers seen
)

type exchange struct {
	phase       phase
	meta        guard.Meta
	format      guard.Format
	contentType string
	groundingOn bool
	stream      *guard.Stream // windowed inspection of a streamed response
	sessionErr  error         // the session claim or id was refused (ADR-0044)
}

// inspectRequest runs request inspection on the body and records what the
// response phase needs from it.
func (s *Server) inspectRequest(ctx context.Context, x *exchange, body []byte) guard.Outcome {
	out := s.Engine.Request(ctx, x.meta, body)
	x.phase = phaseRequestDone
	x.format = out.Format
	x.meta.System = out.System
	x.meta.Conversation = out.Conversation
	if x.groundingOn {
		x.meta.Grounding = out.Prompt
	}
	return out
}

// Process implements the bidirectional ext_proc stream for one HTTP exchange.
func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	ctx := stream.Context()
	x := &exchange{}
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if status.Code(err) == codes.Canceled {
				return nil
			}
			return err
		}
		var resp *extprocv3.ProcessingResponse
		switch r := req.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			resp = s.onRequestHeaders(ctx, x, r.RequestHeaders)
		case *extprocv3.ProcessingRequest_RequestBody:
			resp = bodyResponse(s.inspectRequest(ctx, x, r.RequestBody.GetBody()), true)
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			if x.phase != phaseRequestDone {
				// No RequestBody message came (a GET, an MCP stream open):
				// take the format from the path, as Engine.Request does for
				// an empty body, rather than inspect the response with none.
				// (Quarantine and MCP authorization already ran at headers.)
				x.format = guard.DetectFormat(x.meta.Path, nil)
			}
			x.phase = phaseResponseHeaders
			x.contentType = header(r.ResponseHeaders.GetHeaders(), "content-type")
			x.meta.ResponseEncoding = headerList(r.ResponseHeaders.GetHeaders(), "content-encoding")
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extprocv3.HeadersResponse{}}}
			if s.InspectResponses && s.Engine.StreamWindowed(x.meta.Route, x.format, x.contentType, x.meta.ResponseEncoding) {
				x.stream = s.Engine.NewStream(x.meta, x.format, x.contentType)
				resp = streamedHeaders()
			}
		case *extprocv3.ProcessingRequest_ResponseBody:
			if !s.InspectResponses {
				resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{}}}
				break
			}
			if x.stream != nil {
				c := x.stream.Write(ctx, r.ResponseBody.GetBody(), r.ResponseBody.GetEndOfStream())
				resp = chunkResponse(c.Body)
				break
			}
			out := s.Engine.Response(ctx, x.meta, x.format, x.contentType, r.ResponseBody.GetBody())
			resp = bodyResponse(out, false)
		default:
			// Trailers and unknown messages: continue unchanged.
			resp = &extprocv3.ProcessingResponse{}
		}
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

// onRequestHeaders decides what it can before a body arrives: quarantine and
// MCP authorization, tunnels (refused), and the credential of a credential
// route. A request with no body gets no body message in BUFFERED mode, so
// this is the only decision it gets on the way up.
func (s *Server) onRequestHeaders(ctx context.Context, x *exchange, h *extprocv3.HttpHeaders) *extprocv3.ProcessingResponse {
	hm := h.GetHeaders()
	s.requestHeaders(x, hm)
	x.phase = phaseRequestHeaders
	if x.sessionErr != nil {
		return bodyResponse(s.Engine.RefuseSession(x.meta, x.sessionErr), true)
	}
	// Every Authorization line is read: two lines are refused, never one
	// checked while the server reads the other (B165).
	auth := s.Engine.AuthorizeHeaders(x.meta, x.meta.Method, header(hm, ":authority"), headerList(hm, "authorization"))
	if auth.Refused {
		return immediate(auth.Status, auth.Body, auth.Headers, "cigua_mcp_auth")
	}
	if out, refused := s.Engine.RefuseTunnel(x.meta, headerList(hm, "upgrade"), headerList(hm, ":protocol")); refused {
		return bodyResponse(out, true)
	}
	cred := s.Engine.CredentialHeaders(ctx, x.meta, h.GetEndOfStream())
	if cred.Action == domain.ActionBlock {
		return bodyResponse(cred, true)
	}
	remove := sessionClaimRemoval(hm)
	if s.InspectResponses {
		// Ask the upstream for identity-encoded responses so they stay
		// inspectable; gzip/deflate are still decoded if sent (T100).
		remove = append(remove, "accept-encoding")
	}
	if auth.StripAuthorization {
		// The client's MCP token never reaches the server (no passthrough).
		remove = append(remove, "authorization")
	}
	for _, name := range cred.RemoveHeaders {
		if !slices.Contains(remove, name) {
			remove = append(remove, name)
		}
	}
	// A header set in this mutation is not also removed (the minted
	// credential replaces the client's): Envoy does not fix the order of
	// the two lists.
	remove = slices.DeleteFunc(remove, func(name string) bool { _, set := cred.SetHeaders[name]; return set })
	hr := &extprocv3.HeadersResponse{}
	if len(remove) > 0 || len(cred.SetHeaders) > 0 {
		hr.Response = &extprocv3.CommonResponse{HeaderMutation: &extprocv3.HeaderMutation{RemoveHeaders: remove, SetHeaders: headerOptions(cred.SetHeaders)}}
	}
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: hr}}
}

func (s *Server) requestHeaders(x *exchange, hm *corev3.HeaderMap) {
	x.meta.Path = header(hm, ":path")
	x.meta.Method = header(hm, ":method")
	x.meta.RequestID = header(hm, "x-request-id")
	if x.meta.RequestID == "" && s.IDs != nil {
		x.meta.RequestID = s.IDs.NewID()
	}
	x.meta.Route = header(hm, "x-cigua-route")
	if x.meta.Route == "" {
		x.meta.Route = header(hm, ":authority")
	}
	x.meta.Agent = SPIFFEFromXFCC(header(hm, "x-forwarded-client-cert"))
	if x.meta.Agent == "" && s.IdentityHeader != "" {
		x.meta.Agent = header(hm, s.IdentityHeader)
	}
	x.meta.Session, x.meta.SessionSource, x.sessionErr = s.Engine.Session(x.meta.Agent, s.sessionSources(hm))
	x.meta.ParentSession = header(hm, "x-cigua-parent-session")
	x.meta.Peer = header(hm, "x-cigua-peer")
	if x.meta.Peer == "" {
		x.meta.Peer = header(hm, ":authority")
	}
	x.groundingOn = strings.EqualFold(header(hm, "x-cigua-grounding"), "prompt")
	x.meta.RequestEncoding = headerList(hm, "content-encoding")
	x.meta.ContentType = header(hm, "content-type")
}

// SPIFFEFromXFCC extracts the client SPIFFE id from Envoy's
// x-forwarded-client-cert header (URI=spiffe://...).
func SPIFFEFromXFCC(xfcc string) string {
	// Multiple certs are comma-separated; the last one is the immediate client.
	certs := strings.Split(xfcc, ",")
	last := certs[len(certs)-1]
	for _, kv := range strings.Split(last, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if ok && strings.EqualFold(k, "URI") && strings.HasPrefix(strings.Trim(v, `"`), "spiffe://") {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

// header returns the first line of a header. Use headerList for a header
// whose lines the upstream joins (RFC 9110 §5.3).
func header(hm *corev3.HeaderMap, name string) string {
	for _, h := range hm.GetHeaders() {
		if strings.EqualFold(h.GetKey(), name) {
			return headerValue(h)
		}
	}
	return ""
}

// headerList returns every line of a header joined into one field value
// (guard.HeaderList): Envoy passes repeated lines as repeated entries (B152).
func headerList(hm *corev3.HeaderMap, name string) string {
	var lines []string
	for _, h := range hm.GetHeaders() {
		if strings.EqualFold(h.GetKey(), name) {
			lines = append(lines, headerValue(h))
		}
	}
	return guard.HeaderList(lines)
}

func headerValue(h *corev3.HeaderValue) string {
	if v := h.GetValue(); v != "" {
		return v
	}
	return string(h.GetRawValue())
}

// headerOptions turns a header map into sorted (deterministic) Envoy header
// options that overwrite any value the request already carries.
func headerOptions(h map[string]string) []*corev3.HeaderValueOption {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*corev3.HeaderValueOption, 0, len(keys))
	for _, k := range keys {
		out = append(out, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: k, RawValue: []byte(h[k])},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		})
	}
	return out
}

// immediate builds a reply Envoy sends without contacting the upstream.
func immediate(status int, body []byte, headers map[string]string, details string) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{ImmediateResponse: &extprocv3.ImmediateResponse{
		Status: &typev3.HttpStatus{Code: typev3.StatusCode(status)}, Body: body,
		Headers: &extprocv3.HeaderMutation{SetHeaders: headerOptions(headers)}, Details: details,
	}}}
}

// streamedHeaders switches this response's body to STREAMED mode and drops
// content-length, since released windows change the body's size.
func streamedHeaders() *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extprocv3.HeadersResponse{
			Response: &extprocv3.CommonResponse{HeaderMutation: &extprocv3.HeaderMutation{RemoveHeaders: []string{"content-length"}}},
		}},
		ModeOverride: &filterv3.ProcessingMode{
			ResponseHeaderMode:  filterv3.ProcessingMode_SEND,
			ResponseBodyMode:    filterv3.ProcessingMode_STREAMED,
			ResponseTrailerMode: filterv3.ProcessingMode_SKIP,
		},
	}
}

// chunkResponse replaces one streamed chunk with what the guard releases.
func chunkResponse(body []byte) *extprocv3.ProcessingResponse {
	m := &extprocv3.BodyMutation{Mutation: &extprocv3.BodyMutation_ClearBody{ClearBody: true}}
	if len(body) > 0 {
		m.Mutation = &extprocv3.BodyMutation_Body{Body: body}
	}
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{
		Response: &extprocv3.CommonResponse{BodyMutation: m},
	}}}
}

func bodyResponse(out guard.Outcome, request bool) *extprocv3.ProcessingResponse {
	if out.Action == domain.ActionBlock || out.Action == domain.ActionRequireApproval {
		return immediate(out.Status, out.Body, map[string]string{"content-type": "application/json", "x-cigua-action": out.Action.String()},
			"cigua_"+out.Action.String())
	}
	set := map[string]string{}
	for k, v := range out.SetHeaders {
		set[k] = v
	}
	remove := append([]string(nil), out.RemoveHeaders...)
	common := &extprocv3.CommonResponse{}
	if out.Mutated && out.Body != nil {
		common.BodyMutation = &extprocv3.BodyMutation{Mutation: &extprocv3.BodyMutation_Body{Body: out.Body}}
		set["content-length"], set["x-cigua-action"] = strconv.Itoa(len(out.Body)), out.Action.String()
		if out.DropContentEncoding() {
			remove = append(remove, "content-encoding")
		}
	}
	if len(set) > 0 || len(remove) > 0 {
		common.HeaderMutation = &extprocv3.HeaderMutation{SetHeaders: headerOptions(set), RemoveHeaders: remove}
	}
	br := &extprocv3.BodyResponse{Response: common}
	if request {
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: br}}
	}
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: br}}
}
