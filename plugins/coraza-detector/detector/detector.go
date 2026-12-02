// Package detector wraps OWASP Coraza with the OWASP Core Rule Set as a
// Thureon Detector: SQL injection (CRS 942xxx) -> TH-SQL-001; command, code
// and script injection (CRS 932/933/934/941/944xxx) -> TH-CODE-001.
package detector

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	pluginv1 "github.com/thureon/thureon/contracts/gen/go/thureon/plugin/v1"
)

// ruleFamilies maps CRS rule id prefixes to catalog ids.
var ruleFamilies = []struct {
	prefix, id, label string
}{
	{"942", "TH-SQL-001", "SQL injection"},
	{"932", "TH-CODE-001", "remote command execution"},
	{"933", "TH-CODE-001", "PHP injection"},
	{"934", "TH-CODE-001", "generic/Node.js code injection"},
	{"941", "TH-CODE-001", "cross-site scripting"},
	{"944", "TH-CODE-001", "Java code injection"},
}

// Server implements thureon.plugin.v1.Detector.
type Server struct {
	pluginv1.UnimplementedDetectorServer
	waf coraza.WAF
}

// New builds the WAF with CRS at the given paranoia level (1-4).
func New(paranoia int) (*Server, error) {
	if paranoia < 1 || paranoia > 4 {
		paranoia = 1
	}
	cfg := coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives(fmt.Sprintf(`
Include @coraza.conf-recommended
Include @crs-setup.conf.example
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"
SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=5"
Include @owasp_crs/*.conf
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecResponseBodyAccess Off
`, paranoia))
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, err
	}
	return &Server{waf: waf}, nil
}

// Describe lists the catalog ids this plugin implements.
func (s *Server) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{
		Name: "coraza-crs", Version: "0.1.0", Kind: pluginv1.PluginKind_PLUGIN_KIND_DETECTOR,
		DetectionIds: []string{"TH-SQL-001", "TH-CODE-001"},
		Upstream:     "corazawaf/coraza v3 + coreruleset/coreruleset v4 (OWASP)",
	}, nil
}

// Detect runs the content through CRS as a request argument.
func (s *Server) Detect(_ context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	resp := &pluginv1.DetectResponse{}
	body := req.GetContent()
	if len(body) == 0 {
		return resp, nil
	}
	tx := s.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()
	tx.ProcessConnection("127.0.0.1", 50000, "127.0.0.1", 80)
	tx.ProcessURI("/thureon/inspect", "POST", "HTTP/1.1")
	tx.AddRequestHeader("Host", "thureon.local")
	tx.AddRequestHeader("User-Agent", "thureon-guard")
	tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
	tx.ProcessRequestHeaders()
	tx.AddPostRequestArgument("content", string(body))
	if _, err := tx.ProcessRequestBody(); err != nil {
		return nil, err
	}
	hits := map[string][]string{}
	for _, mr := range tx.MatchedRules() {
		id := fmt.Sprint(mr.Rule().ID())
		// Paranoia-level gating rules (e.g. 942013) carry no message: skip them.
		if mr.Message() == "" || mr.Rule().Severity() > types.RuleSeverityWarning {
			continue
		}
		for _, f := range ruleFamilies {
			if strings.HasPrefix(id, f.prefix) {
				hits[f.id] = append(hits[f.id], id+" "+f.label)
			}
		}
	}
	ids := make([]string, 0, len(hits))
	for id := range hits {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rules := hits[id]
		score := 0.75
		if len(rules) > 1 {
			score = 0.9
		}
		resp.Detections = append(resp.Detections, &pluginv1.Detection{
			DetectionId: id, Score: score,
			Message: "OWASP CRS: " + strings.Join(uniq(rules), ", "),
		})
	}
	return resp, nil
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	if len(out) > 5 {
		out = append(out[:5], fmt.Sprintf("+%d more", len(out)-5))
	}
	return out
}
