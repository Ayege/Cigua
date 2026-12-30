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
	"iter"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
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
	// SessionFromConnection takes the gateway's downstream connection as
	// the session where no claim and no session header gave one (ADR-0044
	// amendment 4). It needs the request attributes connection.id,
	// source.address and source.port.
	SessionFromConnection bool
	// Gateway reports whether a stream's peer is the authenticated gateway
	// (PeerTrust.Gateway, ADR-0042). Identity headers (XFCC,
	// IdentityHeader) and x-cigua-* headers are read only from it; another
	// peer's request has no identity. Nil trusts no peer.
	Gateway func(context.Context) bool
	// TrustGatewayHeaders lets the authenticated gateway name the route and
	// the MCP server with x-cigua-route and x-cigua-peer where Envoy sends
	// no xds attribute for them (ADR-0043). Off, those headers are
	// recorded as untrusted and never matched.
	TrustGatewayHeaders bool
}

// Envoy's request attributes (request_attributes on the ext_proc filter):
// one Struct under the filter's name, keyed by attribute name (Envoy
// 1.40.2, source/extensions/filters/http/ext_proc/ext_proc.cc).
const (
	attributesKey   = "envoy.filters.http.ext_proc"
	attrRouteName   = "xds.route_name"
	attrClusterName = "xds.cluster_name"
	attrVirtualHost = "xds.virtual_host_name"
	// maxUntrusted bounds the headers one decision records as untrusted.
	maxUntrusted = 8
)

// New returns a server inspecting requests and responses.
func New(e *guard.Engine, ids ports.IDGen) *Server {
	return &Server{Engine: e, IDs: ids, InspectResponses: true}
}

// messageRoom is the room a ProcessingRequest has besides the body it
// carries: its framing, and request headers, which come in a message of
// their own and are far smaller than the reply limit.
const messageRoom = 1 << 20

// ServerOptions are the gRPC server options the ext_proc server needs
// with engine e. In BUFFERED mode Envoy sends a whole body in one
// ProcessingRequest, so the server must accept a message as large as the
// largest request or reply e inspects. gRPC's default of 4 MiB refused a
// larger body with RESOURCE_EXHAUSTED, and Envoy, failing closed, answered
// 500 before the guard saw it.
func ServerOptions(e *guard.Engine) []grpc.ServerOption {
	n := min(max(e.MaxRequest(), e.MaxReply())+messageRoom, math.MaxInt32)
	return []grpc.ServerOption{grpc.MaxRecvMsgSize(int(n))}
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
	gateway     bool   // the stream's peer is the authenticated gateway
	instance    string // the gateway instance the stream comes from, for a connection session
	phase       phase
	meta        guard.Meta
	format      guard.Format
	contentType string
	groundingOn bool
	action      domain.Action // the request's: the reply reports the stricter of it and its own
	stream      *guard.Stream // windowed inspection of a streamed response
	sessionErr  error         // the session claim or id was refused (ADR-0044)
}

// inspectRequest runs request inspection on the body and records what the
// response phase needs from it.
func (s *Server) inspectRequest(ctx context.Context, x *exchange, body []byte) guard.Outcome {
	out := s.Engine.Request(ctx, x.meta, body)
	x.phase = phaseRequestDone
	x.action = out.Action
	x.format = out.Format
	x.meta.System = out.System
	x.meta.Query = out.Query
	x.meta.Conversation = out.Conversation
	x.meta.Listing, x.meta.Called = out.Listing, out.Called
	x.meta.Model = out.Model // reasoning items of the reply bind to it
	if x.groundingOn {
		x.meta.Grounding = out.Prompt
	}
	return out
}

// Process implements the bidirectional ext_proc stream for one HTTP exchange.
func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	ctx := stream.Context()
	// One stream is one HTTP exchange on one connection: whether its peer
	// is the gateway is decided once.
	x := &exchange{gateway: s.Gateway != nil && s.Gateway(ctx)}
	if s.SessionFromConnection && x.gateway {
		x.instance = envoyInstance(ctx)
	}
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
			resp = s.onRequestHeaders(ctx, x, r.RequestHeaders, req.GetAttributes())
		case *extprocv3.ProcessingRequest_RequestBody:
			resp = requestBodyResponse(s.inspectRequest(ctx, x, r.RequestBody.GetBody()))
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
			x.meta.ReplyDigests = guard.BodyDigests(headerNames(r.ResponseHeaders.GetHeaders()))
			// The reply reports the request's action until its body is
			// inspected; a reply with no body, or one not inspected, keeps it.
			resp = responseHeaders(x.action.String())
			if s.InspectResponses {
				if x.stream = s.Engine.NewStream(x.meta, x.format, x.contentType); x.stream != nil {
					resp = streamedHeaders(guard.StreamedAction(x.action), x.meta.ReplyDigests)
				}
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
			resp = responseBodyResponse(out, x.action)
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
func (s *Server) onRequestHeaders(ctx context.Context, x *exchange, h *extprocv3.HttpHeaders, attrs map[string]*structpb.Struct) *extprocv3.ProcessingResponse {
	hm := h.GetHeaders()
	s.requestHeaders(x, hm, attrs, x.gateway)
	// One configuration for every phase of the exchange.
	s.Engine.Resolve(&x.meta)
	x.phase = phaseRequestHeaders
	if x.sessionErr != nil {
		return requestBodyResponse(s.Engine.RefuseSession(x.meta, x.sessionErr))
	}
	// Every Authorization line is read: two lines are refused, never one
	// checked while the server reads the other.
	auth := s.Engine.AuthorizeHeaders(x.meta, x.meta.Method, header(hm, ":authority"), headerList(hm, "authorization"))
	if auth.Refused {
		return immediate(auth.Status, auth.Body, auth.Headers, "cigua_mcp_auth")
	}
	if out, refused := s.Engine.RefuseTunnel(x.meta, headerList(hm, "upgrade"), headerList(hm, ":protocol")); refused {
		return requestBodyResponse(out)
	}
	if h.GetEndOfStream() {
		// No body message follows, so Request never counts this one.
		if out, refused := s.Engine.RefuseRate(x.meta); refused {
			return requestBodyResponse(out)
		}
	}
	cred := s.Engine.CredentialHeaders(ctx, x.meta, h.GetEndOfStream())
	if cred.Action == domain.ActionBlock {
		return requestBodyResponse(cred)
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

// requestHeaders reads the request's metadata. gateway says whether the
// stream's peer is the authenticated gateway: only then are identity and
// x-cigua-* headers read (ADR-0042). The route and the MCP server come from
// Envoy's xds attributes (ADR-0043); headers fill in for a missing
// attribute only with TrustGatewayHeaders. A header the guard does not
// read is recorded as untrusted in the decision.
func (s *Server) requestHeaders(x *exchange, hm *corev3.HeaderMap, attrs map[string]*structpb.Struct, gateway bool) {
	x.meta.Path = header(hm, ":path")
	x.meta.Method = header(hm, ":method")
	x.meta.RequestID = header(hm, "x-request-id")
	if x.meta.RequestID == "" && s.IDs != nil {
		x.meta.RequestID = s.IDs.NewID()
	}
	x.meta.RequestEncoding = headerList(hm, "content-encoding")
	x.meta.ContentType = header(hm, "content-type")
	x.meta.SignedBody = guard.SignsBody(x.meta.Path, headerLines(hm, "authorization"))
	x.meta.BodyDigests = guard.BodyDigests(headerNames(hm))

	// Attributes are Envoy's own routing result. They select a profile
	// and name a server, never an identity, so they are read from any
	// peer: another peer's request has no identity, and no identity gets
	// no agent policy, approval, grant or credential.
	a := attrs[attributesKey].GetFields()
	x.meta.Route = routeKey(a[attrRouteName].GetStringValue())
	if x.meta.Route == "" {
		x.meta.Route = routeKey(a[attrVirtualHost].GetStringValue())
	}
	x.meta.Peer = routeKey(a[attrClusterName].GetStringValue())

	// It only lowers the trust in the prompt, so any peer may send it.
	x.meta.PromptOrigin = guard.PromptOrigin(headerLines(hm, guard.PromptOriginHeader)...)
	read := map[string]bool{strings.ToLower(guard.PromptOriginHeader): true} // headers whose value the guard used
	var sessions app.SessionSources
	if gateway {
		if lines := headerLines(hm, "x-forwarded-client-cert"); len(lines) == 1 {
			x.meta.Agent = SPIFFEFromXFCC(lines[0])
		}
		read["x-forwarded-client-cert"] = true
		if x.meta.Agent == "" && s.IdentityHeader != "" {
			if lines := headerLines(hm, s.IdentityHeader); len(lines) == 1 {
				x.meta.Agent = lines[0]
			}
		}
		read[strings.ToLower(s.IdentityHeader)] = true
		// The session's sources (ADR-0044) are read from the gateway's
		// stream only, like the identity they belong to.
		sessions = s.sessionSources(hm)
		sessions.Connection = connectionSession(x.instance, a)
		x.groundingOn = strings.EqualFold(header(hm, "x-cigua-grounding"), "prompt")
		read["x-cigua-session"], read["x-cigua-parent-session"], read["x-cigua-grounding"] = true, true, true
		read[strings.ToLower(guard.SessionClaimHeader)] = true
		if s.SessionHeader != "" {
			read[strings.ToLower(s.SessionHeader)] = true
		}
		if s.TrustGatewayHeaders {
			// Read where an attribute is missing; where Envoy sent one, the
			// gateway's header is not used but was not a client's either.
			if x.meta.Route == "" {
				x.meta.Route = header(hm, "x-cigua-route")
			}
			if x.meta.Peer == "" {
				x.meta.Peer = header(hm, "x-cigua-peer")
			}
			read["x-cigua-route"], read["x-cigua-peer"] = true, true
		}
	}
	sess, err := s.Engine.Session(x.meta.Agent, sessions)
	x.meta.SetSession(sess)
	x.sessionErr = err
	if x.meta.Peer == "" {
		// The upstream Envoy routes to names the server; without a cluster
		// (Envoy Gateway sends only xds.route_* attributes) the route does.
		x.meta.Peer = x.meta.Route
	}
	x.meta.Untrusted = untrustedHeaders(hm, s.IdentityHeader, read)
}

// untrustedHeaders lists, as "name=value", the identity and x-cigua-*
// headers of a request that the guard did not read (at most maxUntrusted).
// They are recorded in the decision so a client's attempt to name an
// identity, route or server is visible, and are never matched.
func untrustedHeaders(hm *corev3.HeaderMap, identityHeader string, read map[string]bool) []string {
	var out []string
	for _, h := range hm.GetHeaders() {
		name := strings.ToLower(h.GetKey())
		if read[name] || !policyInput(name, identityHeader) {
			continue
		}
		if len(out) == maxUntrusted {
			break
		}
		out = append(out, name+"="+headerValue(h))
	}
	return out
}

// policyInput reports whether a header (lower case) is one a client could
// use to name an identity, a route or a server.
func policyInput(name, identityHeader string) bool {
	return strings.HasPrefix(name, "x-cigua-") || name == "x-forwarded-client-cert" ||
		(identityHeader != "" && strings.EqualFold(name, identityHeader))
}

// routeKey is the name the guard matches for an xds route or cluster name.
// Envoy Gateway generates "<kind>route/<ns>/<name>/rule/<i>[/match/<j>/<host>]"
// for routes and "<kind>route/<ns>/<name>/rule/<i>" for clusters
// (internal/gatewayapi/helpers.go, v1.10.0): both become "<ns>/<name>", the
// HTTPRoute a GatewayPolicy targets. Any other name is used as it is.
func routeKey(name string) string {
	parts := strings.SplitN(name, "/", 5)
	if len(parts) >= 4 && strings.HasSuffix(parts[0], "route") && parts[1] != "" && parts[2] != "" && parts[3] == "rule" {
		return parts[1] + "/" + parts[2]
	}
	return name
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
// (guard.HeaderList): Envoy passes repeated lines as repeated entries.
func headerList(hm *corev3.HeaderMap, name string) string {
	return guard.HeaderList(headerLines(hm, name))
}

// headerLines returns each line of a header. A header that names one
// identity must have one line: two name no single caller.
func headerLines(hm *corev3.HeaderMap, name string) []string {
	var lines []string
	for _, h := range hm.GetHeaders() {
		if strings.EqualFold(h.GetKey(), name) {
			lines = append(lines, headerValue(h))
		}
	}
	return lines
}

// headerNames yields the name of each header line.
func headerNames(hm *corev3.HeaderMap) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, h := range hm.GetHeaders() {
			if !yield(h.GetKey()) {
				return
			}
		}
	}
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
		out = append(out, headerOption(k, h[k]))
	}
	return out
}

// headerOption sets header k to v, overwriting any value it has.
func headerOption(k, v string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: k, RawValue: []byte(v)},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}
}

// immediate builds a reply Envoy sends without contacting the upstream.
func immediate(status int, body []byte, headers map[string]string, details string) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{ImmediateResponse: &extprocv3.ImmediateResponse{
		Status: &typev3.HttpStatus{Code: typev3.StatusCode(status)}, Body: body,
		Headers: &extprocv3.HeaderMutation{SetHeaders: headerOptions(headers)}, Details: details,
	}}}
}

// actionHeader is guard.ActionHeader as Envoy's header maps hold it.
var actionHeader = strings.ToLower(guard.ActionHeader)

// responseHeaders answers the reply's headers with actionHeader set to
// action. In BUFFERED mode the body response replaces it with the stricter
// of both legs' actions (responseBodyResponse): Envoy holds the headers
// until the body is answered.
func responseHeaders(action string) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extprocv3.HeadersResponse{
		Response: &extprocv3.CommonResponse{HeaderMutation: &extprocv3.HeaderMutation{
			SetHeaders: []*corev3.HeaderValueOption{headerOption(actionHeader, action)}}},
	}}}
}

// streamedHeaders is responseHeaders that also switches this response's
// body to STREAMED mode and drops content-length and the reply's digests,
// since released windows change the body's size and a block changes its
// bytes. The headers go out before the reply is inspected: they
// report action (guard.StreamedAction).
func streamedHeaders(action string, digests []string) *extprocv3.ProcessingResponse {
	r := responseHeaders(action)
	r.GetResponseHeaders().GetResponse().GetHeaderMutation().RemoveHeaders = append([]string{"content-length"}, digests...)
	r.ModeOverride = &filterv3.ProcessingMode{
		ResponseHeaderMode:  filterv3.ProcessingMode_SEND,
		ResponseBodyMode:    filterv3.ProcessingMode_STREAMED,
		ResponseTrailerMode: filterv3.ProcessingMode_SKIP,
	}
	return r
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

// requestBodyResponse answers the request: a block or a held call at once,
// a rewrite as a body mutation. A rewrite does not set actionHeader: on the
// request it would go upstream, not to the client.
func requestBodyResponse(out guard.Outcome) *extprocv3.ProcessingResponse {
	if r := refusal(out); r != nil {
		return r
	}
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: &extprocv3.BodyResponse{
		Response: bodyMutation(out, map[string]string{})}}}
}

// responseBodyResponse answers a buffered reply. actionHeader reports the
// stricter of its action and the request's, as the local guard does.
func responseBodyResponse(out guard.Outcome, request domain.Action) *extprocv3.ProcessingResponse {
	if r := refusal(out); r != nil {
		return r
	}
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{
		Response: bodyMutation(out, map[string]string{actionHeader: guard.ReplyAction(request, out.Action)})}}}
}

// refusal is the immediate reply to a block or a held call; nil otherwise.
func refusal(out guard.Outcome) *extprocv3.ProcessingResponse {
	if out.Action != domain.ActionBlock && out.Action != domain.ActionRequireApproval {
		return nil
	}
	return immediate(out.Status, out.Body, map[string]string{"content-type": "application/json", actionHeader: out.Action.String()},
		"cigua_"+out.Action.String())
}

// bodyMutation applies out's rewrite and header changes, and sets the
// headers in set.
func bodyMutation(out guard.Outcome, set map[string]string) *extprocv3.CommonResponse {
	maps.Copy(set, out.SetHeaders)
	remove := slices.Clone(out.RemoveHeaders)
	common := &extprocv3.CommonResponse{}
	if out.Mutated && out.Body != nil {
		common.BodyMutation = &extprocv3.BodyMutation{Mutation: &extprocv3.BodyMutation_Body{Body: out.Body}}
		set["content-length"] = strconv.Itoa(len(out.Body))
		if out.DropContentEncoding() {
			remove = append(remove, "content-encoding")
		}
	}
	if len(set) > 0 || len(remove) > 0 {
		common.HeaderMutation = &extprocv3.HeaderMutation{SetHeaders: headerOptions(set), RemoveHeaders: remove}
	}
	return common
}
