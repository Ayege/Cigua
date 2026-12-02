package inventory

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/thureon/thureon/core/domain"
)

// OTLP discovers LLM usage from OpenTelemetry spans (zero-code traffic
// discovery): OBI (OpenTelemetry eBPF Instrumentation) or SDK spans exported
// by the OTel Collector file exporter as OTLP JSON lines. GenAI semantic
// conventions are used when present (enrichment only, ADR-0002).
type OTLP struct {
	Files []string
	// GatewayHosts are hosts of the Thureon gateway; calls through them are governed.
	GatewayHosts []string
}

// Name implements ports.InventorySource.
func (o *OTLP) Name() string { return "traffic" }

var llmHosts = []string{"api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.mistral.ai",
	"api.cohere.com", "api.groq.com", "api.together.xyz", "openrouter.ai", "api.deepseek.com"}

var llmPaths = []string{"/chat/completions", "/responses", "/messages", "/embeddings", "/completions", ":generateContent", "/invoke"}

type kv struct {
	Key   string `json:"key"`
	Value struct {
		StringValue string `json:"stringValue"`
		IntValue    any    `json:"intValue"`
	} `json:"value"`
}

type otlpDoc struct {
	ResourceSpans []struct {
		Resource struct {
			Attributes []kv `json:"attributes"`
		} `json:"resource"`
		ScopeSpans []struct {
			Spans []struct {
				Name       string `json:"name"`
				Attributes []kv   `json:"attributes"`
			} `json:"spans"`
		} `json:"scopeSpans"`
	} `json:"resourceSpans"`
}

func attrs(kvs []kv) map[string]string {
	m := map[string]string{}
	for _, a := range kvs {
		v := a.Value.StringValue
		if v == "" && a.Value.IntValue != nil {
			v = fmt.Sprint(a.Value.IntValue)
		}
		m[a.Key] = v
	}
	return m
}

// Discover implements ports.InventorySource.
func (o *OTLP) Discover(context.Context) ([]domain.Asset, error) {
	type agg struct {
		service, host, system string
		models                map[string]bool
		calls                 int
	}
	seen := map[string]*agg{}
	for _, f := range o.Files {
		fh, err := os.Open(f) // #nosec G304 -- user-provided export file
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 64<<20)
		for sc.Scan() {
			var doc otlpDoc
			if json.Unmarshal(sc.Bytes(), &doc) != nil {
				continue
			}
			for _, rs := range doc.ResourceSpans {
				svc := attrs(rs.Resource.Attributes)["service.name"]
				for _, ss := range rs.ScopeSpans {
					for _, sp := range ss.Spans {
						a := attrs(sp.Attributes)
						host, p := a["server.address"], a["url.path"]
						if full := firstNonEmpty(a["url.full"], a["http.url"]); full != "" {
							if u, err := url.Parse(full); err == nil {
								host, p = firstNonEmpty(host, u.Hostname()), firstNonEmpty(p, u.Path)
							}
						}
						system := a["gen_ai.system"]
						if system == "" && !isLLM(host, p) {
							continue
						}
						key := svc + "|" + host
						g := seen[key]
						if g == nil {
							g = &agg{service: svc, host: host, system: system, models: map[string]bool{}}
							seen[key] = g
						}
						g.calls++
						if m := firstNonEmpty(a["gen_ai.request.model"], a["gen_ai.response.model"]); m != "" {
							g.models[m] = true
						}
					}
				}
			}
		}
		_ = fh.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	var out []domain.Asset
	for _, g := range seen {
		var models []string
		for m := range g.models {
			models = append(models, m)
		}
		sort.Strings(models)
		via := "false"
		for _, gh := range o.GatewayHosts {
			if g.host == gh {
				via = "true"
			}
		}
		out = append(out, domain.Asset{Kind: domain.AssetEndpoint, Name: g.service + " -> " + g.host, Location: "traffic://" + g.service + "/" + g.host,
			Properties: map[string]string{"service": g.service, "provider_host": g.host, "provider": g.system, "models": strings.Join(models, ","),
				"calls": fmt.Sprint(g.calls), "via_gateway": via}})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Location < out[j].Location })
	return out, nil
}

func isLLM(host, p string) bool {
	for _, h := range llmHosts {
		if host == h {
			return true
		}
	}
	if strings.HasSuffix(host, ".openai.azure.com") || strings.HasPrefix(host, "bedrock-runtime.") || strings.HasSuffix(host, "aiplatform.googleapis.com") {
		return true
	}
	for _, lp := range llmPaths {
		if strings.HasSuffix(p, lp) {
			return true
		}
	}
	return false
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}
