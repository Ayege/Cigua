package guard

import (
	"net/url"
	"path"
	"strings"

	"github.com/ayege/cigua/catalog"
)

// Vendor wire formats (Phase 11, ADR-0037). Their bodies are inspected by
// the same inspect-by-default walk as every other format; the format decides
// tool-result roles, the model name, usage fields and the block reply.
const (
	FormatBedrockConverse Format = "bedrock.converse" // POST /model/{id}/converse[-stream]
	FormatBedrockInvoke   Format = "bedrock.invoke"   // POST /model/{id}/invoke[-with-response-stream]
	FormatGemini          Format = "gemini"           // POST .../models/{id}:generateContent (Gemini API, Vertex AI)
	FormatCohere          Format = "cohere"           // POST /v2/chat, /v2/embed
	FormatEmbeddings      Format = "embeddings"       // POST .../embeddings (OpenAI-compatible)
)

// route maps a path pattern to a format.
type route struct {
	pattern string
	format  Format
}

// routes is the path table from catalog/providers.yaml, in file order.
var routes = func() []route {
	var out []route
	for _, p := range catalog.Providers() {
		for _, pat := range p.Paths {
			out = append(out, route{pattern: pat, format: Format(p.Format)})
		}
	}
	return out
}()

// pathSegments splits a request path the way an upstream reads it: without
// query and fragment, each segment without its path parameters (";x=1")
// and percent-decoded.
func pathSegments(p string) []string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		s, _, _ = strings.Cut(s, ";")
		segs[i] = unescape(s)
	}
	return segs
}

// normPath returns the path routes are matched against: pathSegments in
// lower case, without dot segments and repeated or trailing slashes.
func normPath(p string) string {
	p = strings.ToLower(strings.Join(pathSegments(p), "/"))
	if p == "" {
		return ""
	}
	return strings.TrimRight(path.Clean(p), "/")
}

// routeFormat returns the format of a provider path, if one matches.
func routeFormat(p string) (Format, bool) {
	p = normPath(p)
	for _, r := range routes {
		if catalog.MatchPath(r.pattern, p) {
			return r.format, true
		}
	}
	return "", false
}

// modelFromPath returns the model a provider names in the path rather than
// the body: Bedrock /model/{id}/..., Gemini and Vertex .../models/{id}:verb,
// Azure OpenAI /openai/deployments/{name}/... Only a provider path names a
// model: on any other path the segment is whatever the client typed.
func modelFromPath(p string) string {
	if f, ok := routeFormat(p); !ok || f == FormatJSON {
		return ""
	}
	segs := pathSegments(p)
	for i := 0; i < len(segs)-1; i++ {
		switch strings.ToLower(segs[i]) {
		case "model", "deployments":
			return segs[i+1]
		case "models":
			name, _, _ := strings.Cut(segs[i+1], ":")
			return name
		}
	}
	return ""
}

// streamPath reports a provider path whose last segment asks for a stream:
// Bedrock .../converse-stream and .../invoke-with-response-stream, Gemini
// and Vertex ...:streamGenerateContent and ...:streamRawPredict.
func streamPath(p string) bool {
	if f, ok := routeFormat(p); !ok || f == FormatJSON {
		return false
	}
	p = normPath(p)
	last := p[strings.LastIndex(p, "/")+1:]
	if i := strings.LastIndex(last, ":"); i >= 0 {
		return strings.HasPrefix(last[i+1:], "stream")
	}
	return strings.HasSuffix(last, "-stream")
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}
