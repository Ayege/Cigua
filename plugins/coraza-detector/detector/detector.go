// Package detector wraps OWASP Coraza with the OWASP Core Rule Set as a
// Cigua Detector: SQL injection (CRS 942xxx) -> CG-SQL-001; command, code
// and script injection (CRS 932/933/934/941/944xxx) -> CG-CODE-001.
package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// ruleFamilies maps CRS rule id prefixes to catalog ids.
var ruleFamilies = []struct {
	prefix, id, label string
}{
	{"942", "CG-SQL-001", "SQL injection"},
	{"932", "CG-CODE-001", "remote command execution"},
	{"933", "CG-CODE-001", "PHP injection"},
	{"934", "CG-CODE-001", "generic/Node.js code injection"},
	{"941", "CG-CODE-001", "cross-site scripting"},
	{"944", "CG-CODE-001", "Java code injection"},
}

// Server implements cigua.plugin.v1.Detector.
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
		Name: "coraza-crs", Version: "0.3.0", Kind: pluginv1.PluginKind_PLUGIN_KIND_DETECTOR,
		DetectionIds: []string{"CG-SQL-001", "CG-CODE-001"},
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
	tx.ProcessURI("/cigua/inspect", "POST", "HTTP/1.1")
	tx.AddRequestHeader("Host", "cigua.local")
	tx.AddRequestHeader("User-Agent", "cigua-guard")
	tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
	tx.ProcessRequestHeaders()
	// CRS is tuned for argument values: flatten JSON documents (tool-call
	// arguments, structured content) into one argument per leaf, as a WAF
	// parsing a JSON body would; plain text becomes a single argument.
	switch req.GetDirection() {
	case pluginv1.Direction_DIRECTION_RESPONSE:
		// In replies, markdown code spans are advice shown to a person ("Run
		// `ls -la`", a fenced setup block); CRS reads any command list as
		// injection syntax. They are hidden from CRS; the guard's code-safety
		// rule still checks them for dangerous commands. Plain-text shell
		// outside code spans is inspected as before.
		body = withoutCodeSpans(body)
	case pluginv1.Direction_DIRECTION_TOOL_CALL:
		// Backticks in tool arguments are real shell syntax: unchanged.
	default:
		// In prompts, backticks are formatting, not command substitution:
		// CRS sees the commands without them.
		body = bytes.ReplaceAll(body, []byte("`"), nil)
	}
	values := map[string]string{}
	if args := flattenJSON(body); args != nil {
		for _, kv := range args {
			tx.AddPostRequestArgument(kv[0], kv[1])
			values[strings.ToLower(kv[0])] = kv[1]
		}
	} else {
		tx.AddPostRequestArgument("content", string(body))
		values["content"] = string(body)
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		return nil, err
	}
	hits := map[string][]string{}
	var libinjectionKeys []string // arguments matched by CRS 942100 (libinjection)
	for _, mr := range tx.MatchedRules() {
		id := fmt.Sprint(mr.Rule().ID())
		// Paranoia-level gating rules (e.g. 942013) carry no message: skip them.
		if mr.Message() == "" || mr.Rule().Severity() > types.RuleSeverityWarning {
			continue
		}
		if id == "942100" {
			for _, md := range mr.MatchedDatas() {
				libinjectionKeys = append(libinjectionKeys, strings.ToLower(md.Key()))
			}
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
		msg := "OWASP CRS: " + strings.Join(uniq(rules), ", ")
		if id == "CG-SQL-001" && len(uniq(rules)) == 1 && cleanStatements(libinjectionKeys, values) {
			// Statement mode: libinjection alone fires on any complete SQL
			// statement. A parameterized statement with no injection markers
			// is a legitimate query (e.g. a database tool argument), so it is
			// reported below the default threshold instead of blocked.
			score = 0.3
			msg += " (complete SQL statement without injection markers)"
		}
		resp.Detections = append(resp.Detections, &pluginv1.Detection{
			DetectionId: id, Score: score, Message: msg,
		})
	}
	return resp, nil
}

// flattenJSON returns [path, value] pairs for JSON input, or nil if body is not JSON.
func flattenJSON(body []byte) [][2]string {
	trimmed := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") || !json.Valid(body) {
		return nil
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return nil
	}
	var out [][2]string
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				walk(strings.TrimPrefix(path+"."+k, "."), x)
			}
		case []any:
			for i, x := range t {
				walk(fmt.Sprintf("%s.%d", path, i), x)
			}
		case string:
			out = append(out, [2]string{path, t})
		case nil:
		default:
			out = append(out, [2]string{path, fmt.Sprint(t)})
		}
	}
	walk("", v)
	if len(out) == 0 {
		return [][2]string{}
	}
	return out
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

var (
	sqlStatement = regexp.MustCompile(`(?is)^\s*(select|insert|update|delete|with|merge)\b.*\b(from|into|set|values|as)\b`)
	sqlComment   = regexp.MustCompile(`--|/\*|#`)
	sqlStacked   = regexp.MustCompile(`;\s*\S`)
	sqlCompare   = regexp.MustCompile(`(['"]?)([\w.]*)(['"]?)\s*(?:=|like)\s*(['"]?)([\w.]*)(['"]?)`)
)

// cleanStatements reports whether every argument libinjection matched is a
// complete SQL statement with no injection markers: no comments, no stacked
// queries, balanced quotes, and no tautologies such as '1'='1' or 1=1.
func cleanStatements(keys []string, values map[string]string) bool {
	if len(keys) == 0 {
		return false
	}
	for _, k := range keys {
		v, ok := values[k]
		if !ok || !sqlStatement.MatchString(v) || sqlComment.MatchString(v) || sqlStacked.MatchString(v) ||
			strings.Count(v, "'")%2 != 0 || strings.Count(v, `"`)%2 != 0 || tautology(v) {
			return false
		}
	}
	return true
}

// tautology finds comparisons whose two sides are the same literal ('a'='a', 1=1, ”=”).
func tautology(v string) bool {
	for _, m := range sqlCompare.FindAllStringSubmatch(v, -1) {
		left, right := m[2], m[5]
		quoted := m[1] != "" || m[4] != ""
		if left == right && (quoted || isNumber(left)) {
			return true
		}
	}
	return false
}

func isNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// withoutCodeSpans replaces markdown code spans (```fences``` and `inline`)
// with a space. An unterminated span runs to the end, as a renderer shows it.
func withoutCodeSpans(b []byte) []byte {
	if bytes.IndexByte(b, '`') < 0 {
		return b
	}
	var out []byte
	for {
		i := bytes.IndexByte(b, '`')
		if i < 0 {
			return append(out, b...)
		}
		out = append(out, b[:i]...)
		n := 1 // fence length: ` or ```
		for i+n < len(b) && b[i+n] == '`' {
			n++
		}
		rest := b[i+n:]
		j := bytes.Index(rest, bytes.Repeat([]byte("`"), n))
		if j < 0 {
			return append(out, ' ')
		}
		out = append(out, ' ')
		b = rest[j+n:]
	}
}
