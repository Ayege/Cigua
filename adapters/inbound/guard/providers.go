package guard

import (
	"net/url"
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

// normPath lower-cases a path and drops its query, fragment and trailing /.
func normPath(path string) string {
	p := strings.ToLower(path)
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	return strings.TrimRight(p, "/")
}

// routeFormat returns the format of a provider path, if one matches.
func routeFormat(path string) (Format, bool) {
	p := normPath(path)
	for _, r := range routes {
		if catalog.MatchPath(r.pattern, p) {
			return r.format, true
		}
	}
	return "", false
}

// modelFromPath returns the model a provider names in the path rather than
// the body: Bedrock /model/{id}/..., Gemini and Vertex .../models/{id}:verb,
// Azure OpenAI /openai/deployments/{name}/...
func modelFromPath(path string) string {
	p := path
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	segs := strings.Split(p, "/")
	for i := 0; i < len(segs)-1; i++ {
		switch segs[i] {
		case "model", "deployments":
			return unescape(segs[i+1])
		case "models":
			name, _, _ := strings.Cut(segs[i+1], ":")
			return unescape(name)
		}
	}
	return ""
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}
