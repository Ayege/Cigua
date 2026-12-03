// Package guardrails is a Tier D detector plugin (maturity plan 11.5,
// ADR-0037) that asks cloud guardrail services for a verdict: AWS Bedrock
// ApplyGuardrail, Azure AI Content Safety (Prompt Shields and text
// analysis), Google Model Armor and OpenAI Moderation. Their results are
// mapped onto catalog ids, so profiles, Rego, Bench and coverage treat them
// like any other detector, and Bench can compare them head to head.
//
// Content leaves the cluster. The plugin is therefore off unless an
// operator names the backends in CIGUA_CLOUD_GUARDRAILS and configures
// each one; it logs an egress warning at start.
package guardrails

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// Version is the plugin version.
const Version = "0.1.0"

// Catalog ids the backends map onto.
const (
	idInjection = "CG-PI-001"
	idJailbreak = "CG-PI-002"
	idIndirect  = "CG-PI-003"
	idPII       = "CG-DLP-001"
	idURL       = "CG-URL-001"
	idToxic     = "CG-TOX-001"
	idGround    = "CG-GND-001"
	idTopic     = "CG-TOP-001"
)

// Input is one inspection request in backend terms.
type Input struct {
	Direction pluginv1.Direction
	Text      string
	Grounding string
}

// Backend is one cloud guardrail service.
type Backend interface {
	Name() string
	IDs() []string
	Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error)
}

// Server implements cigua.plugin.v1.Detector over the enabled backends.
type Server struct {
	pluginv1.UnimplementedDetectorServer
	Backends []Backend
}

// Describe lists the union of the backends' ids.
func (s Server) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	seen := map[string]bool{}
	var ids, names []string
	for _, b := range s.Backends {
		names = append(names, b.Name())
		for _, id := range b.IDs() {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)
	return &pluginv1.PluginDescriptor{
		Name: "cloud-guardrails", Version: Version, Kind: pluginv1.PluginKind_PLUGIN_KIND_DETECTOR,
		DetectionIds: ids, Upstream: "cloud guardrail APIs: " + strings.Join(names, ", ") + " (Tier D, content leaves the cluster)",
	}, nil
}

// Detect asks every backend in parallel. A backend that fails is reported
// only when all fail, so the guard's failure mode applies then; otherwise
// the others' results stand and the failure is named in a message.
func (s Server) Detect(ctx context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	in := Input{Direction: req.GetDirection(), Text: string(req.GetContent()), Grounding: string(req.GetGroundingContext())}
	if strings.TrimSpace(in.Text) == "" || len(s.Backends) == 0 {
		return &pluginv1.DetectResponse{}, nil
	}
	type result struct {
		dets []*pluginv1.Detection
		err  error
	}
	res := make([]result, len(s.Backends))
	var wg sync.WaitGroup
	for i, b := range s.Backends {
		wg.Add(1)
		go func(i int, b Backend) {
			defer wg.Done()
			d, err := b.Check(ctx, in)
			if err != nil {
				err = fmt.Errorf("%s: %w", b.Name(), err)
			}
			res[i] = result{d, err}
		}(i, b)
	}
	wg.Wait()
	resp := &pluginv1.DetectResponse{}
	var errs []error
	for _, r := range res {
		if r.err != nil {
			errs = append(errs, r.err)
			continue
		}
		resp.Detections = append(resp.Detections, r.dets...)
	}
	if len(errs) == len(s.Backends) {
		return nil, errors.Join(errs...)
	}
	return resp, nil
}

// det builds a detection; messages carry the backend name for provenance.
func det(backend, id string, score float64, msg string) *pluginv1.Detection {
	return &pluginv1.Detection{DetectionId: id, Score: score, Message: backend + ": " + msg}
}

// injectionID is the injection id for a direction: content a tool or
// retrieval returned is indirect injection.
func injectionID(d pluginv1.Direction) string {
	if d == pluginv1.Direction_DIRECTION_TOOL_RESULT {
		return idIndirect
	}
	return idInjection
}

// isOutput reports content the model produced (vs. content sent to it).
func isOutput(d pluginv1.Direction) bool {
	return d == pluginv1.Direction_DIRECTION_RESPONSE || d == pluginv1.Direction_DIRECTION_TOOL_CALL
}

// confidence maps the services' LOW/MEDIUM/HIGH levels onto a score.
func confidence(level string) float64 {
	switch strings.ToUpper(level) {
	case "HIGH", "HIGH_AND_ABOVE":
		return 0.95
	case "MEDIUM", "MEDIUM_AND_ABOVE":
		return 0.75
	case "LOW", "LOW_AND_ABOVE":
		return 0.5
	}
	return 0.9 // matched without a level
}

// httpClient is shared by the backends; the guard's deadline is the context.
var httpClient = &http.Client{Timeout: 10 * time.Second}

// do sends req and returns the body of a 2xx reply.
func do(req *http.Request) ([]byte, error) {
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("HTTP %d: %.200s", resp.StatusCode, b)
	}
	return b, nil
}

// secret reads NAME, or the file named by NAME_FILE (a mounted Secret).
func secret(getenv func(string) string, name string) (string, error) {
	if v := getenv(name); v != "" {
		return v, nil
	}
	if f := getenv(name + "_FILE"); f != "" {
		b, err := os.ReadFile(f) // #nosec G304 -- operator-configured secret path
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", nil
}

// FromEnv builds the backends CIGUA_CLOUD_GUARDRAILS names (comma
// separated: bedrock, azure, modelarmor, openai). Nothing is enabled by
// default; a named backend without its configuration is an error.
func FromEnv(getenv func(string) string) ([]Backend, error) {
	var out []Backend
	for _, name := range strings.Split(getenv("CIGUA_CLOUD_GUARDRAILS"), ",") {
		var (
			b   Backend
			err error
		)
		switch strings.TrimSpace(name) {
		case "":
			continue
		case "bedrock":
			b, err = bedrockFromEnv(getenv)
		case "azure":
			b, err = azureFromEnv(getenv)
		case "modelarmor":
			b, err = modelArmorFromEnv(getenv)
		case "openai":
			b, err = openAIFromEnv(getenv)
		default:
			err = fmt.Errorf("unknown backend %q (bedrock, azure, modelarmor, openai)", name)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	if len(out) == 0 {
		return nil, errors.New("no backend enabled: set CIGUA_CLOUD_GUARDRAILS (content is sent to the named cloud services)")
	}
	return out, nil
}
