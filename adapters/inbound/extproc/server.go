// Package extproc implements the Envoy External Processing (ext_proc v3) gRPC
// server: the network-intercept mode of the runtime guard. Any Envoy-based
// gateway works unchanged: Envoy Gateway, Istio ambient waypoints,
// agentgateway and Agent Router (AAIF).
//
// Envoy must send request and response bodies in BUFFERED mode
// (see deploy/gateway for EnvoyExtensionPolicy / filter config).
package extproc

import (
	"errors"
	"io"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/thureon/thureon/adapters/inbound/guard"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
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
}

// New returns a server inspecting requests and responses.
func New(e *guard.Engine, ids ports.IDGen) *Server {
	return &Server{Engine: e, IDs: ids, InspectResponses: true}
}

type exchange struct {
	meta        guard.Meta
	format      guard.Format
	contentType string
	groundingOn bool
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
			s.requestHeaders(x, r.RequestHeaders.GetHeaders())
			hr := &extprocv3.HeadersResponse{}
			if s.InspectResponses {
				// Ask the upstream for identity-encoded responses so they stay
				// inspectable; gzip/deflate are still decoded if sent (T100).
				hr.Response = &extprocv3.CommonResponse{HeaderMutation: &extprocv3.HeaderMutation{RemoveHeaders: []string{"accept-encoding"}}}
			}
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: hr}}
		case *extprocv3.ProcessingRequest_RequestBody:
			out := s.Engine.Request(ctx, x.meta, r.RequestBody.GetBody())
			x.format = out.Format
			if x.groundingOn {
				x.meta.Grounding = out.Prompt
			}
			resp = bodyResponse(out, true)
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			x.contentType = header(r.ResponseHeaders.GetHeaders(), "content-type")
			x.meta.ResponseEncoding = header(r.ResponseHeaders.GetHeaders(), "content-encoding")
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extprocv3.HeadersResponse{}}}
		case *extprocv3.ProcessingRequest_ResponseBody:
			if !s.InspectResponses {
				resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{}}}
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

func (s *Server) requestHeaders(x *exchange, hm *corev3.HeaderMap) {
	x.meta.Path = header(hm, ":path")
	x.meta.RequestID = header(hm, "x-request-id")
	if x.meta.RequestID == "" && s.IDs != nil {
		x.meta.RequestID = s.IDs.NewID()
	}
	x.meta.Route = header(hm, "x-thureon-route")
	if x.meta.Route == "" {
		x.meta.Route = header(hm, ":authority")
	}
	x.meta.Agent = SPIFFEFromXFCC(header(hm, "x-forwarded-client-cert"))
	if x.meta.Agent == "" && s.IdentityHeader != "" {
		x.meta.Agent = header(hm, s.IdentityHeader)
	}
	x.meta.Peer = header(hm, "x-thureon-peer")
	if x.meta.Peer == "" {
		x.meta.Peer = header(hm, ":authority")
	}
	x.groundingOn = strings.EqualFold(header(hm, "x-thureon-grounding"), "prompt")
	x.meta.RequestEncoding = header(hm, "content-encoding")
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

func header(hm *corev3.HeaderMap, name string) string {
	for _, h := range hm.GetHeaders() {
		if strings.EqualFold(h.GetKey(), name) {
			if v := h.GetValue(); v != "" {
				return v
			}
			return string(h.GetRawValue())
		}
	}
	return ""
}

func bodyResponse(out guard.Outcome, request bool) *extprocv3.ProcessingResponse {
	if out.Action == domain.ActionBlock || out.Action == domain.ActionRequireApproval {
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{ImmediateResponse: &extprocv3.ImmediateResponse{
			Status: &typev3.HttpStatus{Code: typev3.StatusCode(out.Status)},
			Body:   out.Body,
			Headers: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{
				{Header: &corev3.HeaderValue{Key: "content-type", RawValue: []byte("application/json")}},
				{Header: &corev3.HeaderValue{Key: "x-thureon-action", RawValue: []byte(out.Action.String())}},
			}},
			Details: "thureon_" + out.Action.String(),
		}}}
	}
	common := &extprocv3.CommonResponse{}
	if out.Mutated && out.Body != nil {
		common.BodyMutation = &extprocv3.BodyMutation{Mutation: &extprocv3.BodyMutation_Body{Body: out.Body}}
		common.HeaderMutation = &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{
			{Header: &corev3.HeaderValue{Key: "content-length", RawValue: []byte(strconv.Itoa(len(out.Body)))}},
			{Header: &corev3.HeaderValue{Key: "x-thureon-action", RawValue: []byte(out.Action.String())}},
		}}
		if out.Decoded {
			// The rewritten body is identity-encoded.
			common.HeaderMutation.RemoveHeaders = []string{"content-encoding"}
		}
	}
	br := &extprocv3.BodyResponse{Response: common}
	if request {
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: br}}
	}
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: br}}
}
