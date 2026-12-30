// Package detector wraps OWASP Coraza with the OWASP Core Rule Set as a
// Cigua Detector: SQL injection (CRS 942xxx) -> CG-SQL-001; command, code
// and script injection (CRS 932/933/934/941/944xxx) -> CG-CODE-001.
package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jcchavezs/mergefs"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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

// toolCallSkipped are CRS rules not applied to a tool call. 932230, 932235,
// 932250 and 932260 are the Unix command rules: they match a value that is
// itself a command, which is what the argument of every shell tool call is,
// so `wget -qO- URL | tar xz`, `curl -s URL | jq .status`, `ps aux | grep node`
// and `git log --oneline | head -5` were blocked on every call. A prompt, a
// reply or a tool result is not a command to run, so the rules stay there.
//
// What these rules caught in a tool call is not all caught now. They matched
// any command that starts with or pipes into one of a few hundred program
// names, whatever it did. In their place cigua-code-safety reads the command
// with a shell parser for six things it does: credential files read or sent,
// the environment sent, a decode or a download that is run, account, sudoers
// and authorized_keys changes, security tools switched off, the firewall
// opened (core/app/codesafety_toolcall.go). A command outside those six is
// allowed where CRS blocked it, for example `netstat -an | curl -d @- URL`
// (docs/known-gaps.md lists what is known). Inside them the fallback is a
// finding, not an allow: a command word the reader cannot resolve beside a
// sensitive name, a command the call computes and hides, and a call too long
// or too deep to read are each reported. Reading a shell command without
// running it cannot be complete, so the control that does not depend on it
// is flow control and approval of the call (docs/agent-security.md).
var toolCallSkipped = map[string]bool{"932230": true, "932235": true, "932250": true, "932260": true}

// commandArgSkipped are CRS rules not applied to the command argument of a
// tool call (commandArgs): 932130 (a shell expression such as `$(...)`),
// 932160 (shell code: a path or a program name such as /etc/group or
// /bin/bash), 932125 (a PowerShell alias after a separator) and 932370
// (Windows command injection). In a shell command they are ordinary syntax,
// and they blocked `kill $(lsof -t -i:3000)`, `cat /etc/group`, `mkdir -p
// build && cd build` and `python3 -c "import sys; print(sys.version)"`;
// cigua-code-safety reads that argument as a shell command in their place.
// In any other argument they stay, because there the same syntax has no
// ordinary use: `$(id)` in a file name is a probe of a tool that builds a
// shell line from its arguments, and /etc/shadow as the path of a file tool
// is a read no other rule here reports. A rule is skipped only when every
// value it matched is a command argument.
//
// Every rule not in these two sets applies to every direction and every
// argument. The SQL injection (942), request forgery (934), script injection
// (941) and PHP (933) rules read the arguments of tools that are not a shell,
// such as a query or a URL, which cigua-code-safety does not read in their
// place; they still block some ordinary shell calls, such as a JSON body sent
// with `curl -d` or `curl -s http://localhost:8080/health` (docs/runtime-guard.md
// lists them). TestToolCallSkipSetIsExact holds both sets.
var commandArgSkipped = map[string]bool{"932125": true, "932130": true, "932160": true, "932370": true}

// commandArgs are the argument names a shell tool gives its command, written
// in lower case without "_" or "-": the last name of the argument's path
// (flattenJSON) is compared, so `{"input":{"command":...}}` and
// `{"commands":["..."]}` are command arguments too.
var commandArgs = map[string]bool{"cmd": true, "command": true, "commands": true, "commandline": true, "script": true, "shell": true}

// lineRules are CRS rules that read a line break as a command or statement
// separator: 932230, 932235, 932250 and 932260 (Unix commands), 932125, 932370
// and 932380 (PowerShell and Windows commands) and 942360 (SQL keywords). They
// match a program name or an SQL verb after the break, and many are plain
// words: "Dear Dana,\nSort out the invoice" runs sort, "Two things:\nLook up
// the opening hours" runs look, "...\n\nDelete a ticket for good" is SQL. The
// guard also joins the texts of one message with blank lines, so a list of
// harmless tool descriptions matched. Outside a tool call the text is read,
// not run, so a match of these rules counts only when one line matches on its
// own: a text of several lines gets the verdict its lines get. Every other
// rule still reads the text whole, so an injection split over lines is matched
// by the rules that know it (`1'\nUNION SELECT ...`).
var lineRules = map[string]bool{"932125": true, "932230": true, "932235": true, "932250": true, "932260": true,
	"932370": true, "932380": true, "942360": true}

// lastName returns the last object key of a flattenJSON path, without array
// indexes, in lower case and without "_" or "-": "input.command" and
// "commands[2]" give "command" and "commands".
func lastName(path string) string {
	for strings.HasSuffix(path, "]") {
		i := strings.LastIndexByte(path, '[')
		if i < 0 {
			break
		}
		path = path[:i]
	}
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] != '.' {
			continue
		}
		escapes := 0
		for j := i - 1; j >= 0 && path[j] == '\\'; j-- {
			escapes++
		}
		if escapes%2 == 0 {
			path = path[i+1:]
			break
		}
	}
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(path))
}

// inCommandArgs reports whether every value a rule matched is a command
// argument of a tool call (commandArgs). A match with no values is not.
func inCommandArgs(mds []types.MatchData) bool {
	for _, md := range mds {
		if !commandArgs[lastName(md.Key())] {
			return false
		}
	}
	return len(mds) > 0
}

// inSinkArgs reports whether a value a rule matched is one the reader of
// shellform.go leaves alone because its tool runs it (sinkArg).
func inSinkArgs(mds []types.MatchData) bool {
	return slices.ContainsFunc(mds, func(md types.MatchData) bool { return sinkArg(md.Key()) })
}

// ArgumentsLimit is the most arguments (JSON leaves) one call inspects. New
// sets it as SecArgumentsLimit, so the engine and the check in Detect use
// one number. Coraza keeps the first SecArgumentsLimit arguments and drops
// the rest, setting only ARGUMENTS_LIMIT_REACHED, so a body with more
// leaves is not inspected and the call fails. 1,000 is Coraza's
// default and the value in its coraza.conf-recommended.
const ArgumentsLimit = 1000

// limitRules are Coraza's rules for ARGUMENTS_LIMIT_REACHED (200004 for
// query and path arguments, 200005 for body arguments; coraza.conf-recommended
// in corazawaf/coraza v3.8.1). A match means arguments were dropped, so it
// fails the call instead of mapping to a detection family.
var limitRules = map[string]bool{"200004": true, "200005": true}

// limitRule is Coraza's rule 200005, which the plugin needs because every
// argument it adds is a body argument. The plugin includes the copy of
// coraza.conf-recommended in coraza-coreruleset coraza/v3 v3.8.1, if it predates the
// rule and SecArgumentsLimit (its 200004 and 200005 are commented out, with
// other meanings). New adds the rule when the included file does not define
// it; a later file that does keeps its own, with no duplicate id.
const limitRule = `SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200005,phase:2,t:none,log,pass,msg:'Argument limit reached (POST args)'"`

var ruleID200005 = regexp.MustCompile(`id:\s*'?200005'?\s*[,"]`)

// definesLimitRule reports whether a SecLang file defines rule 200005 on a
// line that is not a comment.
func definesLimitRule(conf []byte) bool {
	for _, line := range bytes.Split(conf, []byte("\n")) {
		if t := bytes.TrimSpace(line); len(t) > 0 && t[0] != '#' && ruleID200005.Match(t) {
			return true
		}
	}
	return false
}

// Server implements cigua.plugin.v1.Detector.
type Server struct {
	pluginv1.UnimplementedDetectorServer
	waf coraza.WAF
	// own holds the rules of one family each, for the second reading, which
	// asks for no others: the whole set again for each reading takes seconds
	// on a long value.
	own map[string]coraza.WAF
}

// families are the rules a second reading asks again, by the start of their id
// and the file that holds them.
var families = map[string]string{
	"932": "REQUEST-932-APPLICATION-ATTACK-RCE.conf",
	"933": "REQUEST-933-APPLICATION-ATTACK-PHP.conf",
	"934": "REQUEST-934-APPLICATION-ATTACK-GENERIC.conf",
	"941": "REQUEST-941-APPLICATION-ATTACK-XSS.conf",
	"942": "REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
}

// rulesFS is the current CRS line (crs/v4, v4.32.x) merged with Coraza's
// coraza.conf-recommended (coraza/v3), modules of coraza-coreruleset since
// 2026. It replaced the LTS line (lts/v4, v4.25.x) in plugin 0.4.0;
// the two lines share rule ids, so only one can load.
var rulesFS = mergefs.Merge(crs.FS, corazaconf.FS)

// New builds the WAF with CRS at the given paranoia level (1-4).
func New(paranoia int) (*Server, error) {
	if paranoia < 1 || paranoia > 4 {
		paranoia = 1
	}
	conf, err := fs.ReadFile(rulesFS, "@coraza.conf-recommended")
	if err != nil {
		return nil, err
	}
	extra := ""
	if !definesLimitRule(conf) {
		extra = limitRule
	}
	build := func(files string) (coraza.WAF, error) {
		return coraza.NewWAF(coraza.NewWAFConfig().
			WithRootFS(rulesFS).
			WithDirectives(fmt.Sprintf(`
Include @coraza.conf-recommended
SecArgumentsLimit %d
%s
Include @crs-setup.conf.example
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"
SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=5"
%s
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecResponseBodyAccess Off
`, ArgumentsLimit, extra, paranoia, files)))
	}
	waf, err := build("Include @owasp_crs/*.conf")
	if err != nil {
		return nil, err
	}
	s := &Server{waf: waf, own: map[string]coraza.WAF{}}
	for family, file := range families {
		s.own[family], err = build("Include @owasp_crs/REQUEST-901-INITIALIZATION.conf\nInclude @owasp_crs/" + file)
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Describe lists the catalog ids this plugin implements.
func (s *Server) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{
		Name: "coraza-crs", Version: "0.13.0", Kind: pluginv1.PluginKind_PLUGIN_KIND_DETECTOR,
		DetectionIds: []string{"CG-SQL-001", "CG-CODE-001"},
		Upstream:     "corazawaf/coraza v3 + coreruleset/coreruleset v4 (OWASP)",
	}, nil
}

// Detect runs the content through CRS as request arguments. A JSON document
// with more than ArgumentsLimit leaves is not inspected: the reply says so
// (ADR-0046 decision 4), and the guard applies the route's failure mode.
func (s *Server) Detect(_ context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	resp, err := s.detect(req.GetContent(), req.GetDirection())
	return reply(resp, err, req.GetReadsCoverage())
}

func (s *Server) detect(body []byte, dir pluginv1.Direction) (*pluginv1.DetectResponse, error) {
	if len(body) == 0 {
		return &pluginv1.DetectResponse{}, nil
	}
	// CRS is tuned for argument values: flatten JSON documents (tool-call
	// arguments, structured content) into one argument per leaf, as a WAF
	// parsing a JSON body would; plain text becomes a single argument.
	switch dir {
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
	args := flattenJSON(body)
	text := args == nil
	if text {
		args = [][2]string{{"content", string(body)}}
	}
	if len(args) > ArgumentsLimit {
		return nil, notInspected("%d JSON values, over the limit of %d (SecArgumentsLimit)", len(args), ArgumentsLimit)
	}
	return s.inspect(args, dir, text)
}

// uninspected is content the plugin could not inspect in full. As an error
// it is a ResourceExhausted status.
type uninspected string

func (u uninspected) Error() string { return "coraza-crs: not inspected: " + string(u) }

// GRPCStatus makes it a ResourceExhausted error on the wire.
func (u uninspected) GRPCStatus() *status.Status {
	return status.New(codes.ResourceExhausted, u.Error())
}

func notInspected(format string, a ...any) error {
	return uninspected(fmt.Sprintf(format, a...))
}

// reply turns content the plugin could not inspect into the contract's
// answer. A guard that reads coverage gets the uninspected field over the
// whole content (ADR-0046 decision 4): not inspected is never clean, so it
// applies the route's failure mode without marking the plugin degraded. An
// older guard gets the ResourceExhausted error, which it treats the same
// way. Content larger than one window is blocked whatever the mode
// (policies/rego/cigua/runtime.rego).
func reply(resp *pluginv1.DetectResponse, err error, readsCoverage bool) (*pluginv1.DetectResponse, error) {
	var u uninspected
	if !readsCoverage || !errors.As(err, &u) {
		return resp, err
	}
	return &pluginv1.DetectResponse{Uninspected: &pluginv1.Uninspected{Reason: "coraza-crs: " + string(u)}}, nil
}

// match runs args through CRS as body arguments of one transaction and returns
// the rules that report an attack.
func (s *Server) match(args [][2]string) ([]types.MatchedRule, error) {
	return matchWith(s.waf, args)
}

// matchWith is match with the rules of waf.
func matchWith(waf coraza.WAF, args [][2]string) ([]types.MatchedRule, error) {
	tx := waf.NewTransaction()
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
	for _, kv := range args {
		tx.AddPostRequestArgument(kv[0], kv[1])
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		return nil, err
	}
	var out []types.MatchedRule
	for _, mr := range tx.MatchedRules() {
		id := fmt.Sprint(mr.Rule().ID())
		if limitRules[id] {
			return nil, notInspected("rule %s: Coraza dropped arguments past SecArgumentsLimit %d", id, ArgumentsLimit)
		}
		// Paranoia-level gating rules (e.g. 942013) carry no message: skip them.
		if mr.Message() == "" || mr.Rule().Severity() > types.RuleSeverityWarning {
			continue
		}
		out = append(out, mr)
	}
	return out, nil
}

// linesAlone returns the rules of lineRules that match a line of args on its
// own, or nil when the matches stand as they are: in a tool call, whose
// arguments may be run, or when no rule of lineRules matched a text of
// several lines.
func (s *Server) linesAlone(args [][2]string, matched []types.MatchedRule, dir pluginv1.Direction) (map[string]bool, error) {
	if dir == pluginv1.Direction_DIRECTION_TOOL_CALL ||
		!slices.ContainsFunc(matched, func(mr types.MatchedRule) bool { return lineRules[fmt.Sprint(mr.Rule().ID())] }) {
		return nil, nil
	}
	var lines [][2]string
	broken := false
	for _, kv := range args {
		broken = broken || strings.ContainsAny(kv[1], "\r\n")
		for _, l := range strings.FieldsFunc(kv[1], func(r rune) bool { return r == '\n' || r == '\r' }) {
			lines = append(lines, [2]string{kv[0], l})
		}
	}
	if !broken {
		return nil, nil
	}
	return s.matchedIDs(lines)
}

// matchedIDs returns the ids of the rules that match any of args, which may be
// more than ArgumentsLimit.
func (s *Server) matchedIDs(args [][2]string) (map[string]bool, error) {
	ids := map[string]bool{}
	return ids, addMatched(ids, s.waf, args)
}

// familyIDs is matchedIDs for the rules of the given families alone.
func (s *Server) familyIDs(args [][2]string, of map[string]bool) (map[string]bool, error) {
	ids := map[string]bool{}
	for family := range of {
		if err := addMatched(ids, s.own[family], args); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

func addMatched(ids map[string]bool, waf coraza.WAF, args [][2]string) error {
	for part := range slices.Chunk(args, ArgumentsLimit) {
		ms, err := matchWith(waf, part)
		if err != nil {
			return err
		}
		for _, mr := range ms {
			ids[fmt.Sprint(mr.Rule().ID())] = true
		}
	}
	return nil
}

// secondReading matches the rules of sqlFormRules and codeFormRules once more
// on what is left of args without ordinary SQL and program text (sqlRest,
// codeRest). It returns, for each rule read again, whether it still matches; a
// rule that is not in the map counts as it matched.
func (s *Server) secondReading(args [][2]string, matched []types.MatchedRule, dir pluginv1.Direction) (map[string]bool, error) {
	out := map[string]bool{}
	call := dir == pluginv1.Direction_DIRECTION_TOOL_CALL
	whole := sync.OnceValue(func() map[string]bool {
		if !call {
			return nil
		}
		return programs(args)
	})
	// The rules for SQL read, in a tool call, what can go on in a statement
	// (statement.go). A program and a text keep their verdict.
	live := map[string][]string{}
	statements := func(v string) []string {
		if !call || whole()[v] {
			return []string{v}
		}
		pieces, read := live[v]
		if !read {
			pieces = statementText(v)
			live[v] = pieces
		}
		return pieces
	}
	otherSQL, markupRules, unixRules := map[string]bool{}, map[string]bool{}, map[string]bool{}
	phpRules, scriptRules := map[string]bool{}, map[string]bool{}
	for _, mr := range matched {
		switch id := fmt.Sprint(mr.Rule().ID()); {
		case !call:
		case strings.HasPrefix(id, "942") && !sqlFormRules[id] && !sqlDataRules[id] && !documentRules[id]:
			otherSQL[id] = true
		case strings.HasPrefix(id, "941"):
			markupRules[id] = true
			scriptRules[id] = id == "941370" || id == "941390"
		case strings.HasPrefix(id, "932") && !windowsRules[id]:
			unixRules[id] = true
		case strings.HasPrefix(id, "933"):
			phpRules[id] = true
		case strings.HasPrefix(id, "934"):
			scriptRules[id] = true
		}
	}
	// inCall and unless rewrite the values of a tool call that are no program.
	inCall := func(rest func(string) string) func(string) []string {
		return func(v string) []string {
			if !call || whole()[v] {
				return []string{v}
			}
			return []string{rest(v)}
		}
	}
	unless := func(refused func(string) bool, rest func(string) string) func(string) []string {
		return func(v string) []string {
			if call && !whole()[v] && refused(v) {
				return nil
			}
			return inCall(rest)(v)
		}
	}
	for _, set := range []struct {
		rules map[string]bool
		rest  func(string) []string
	}{
		// Words around SQL are ordinary in a text and not in an argument.
		{sqlFormRules, func(v string) []string {
			var rest []string
			for _, piece := range statements(v) {
				rest = append(rest, sqlRest(piece, !call, whole()[v])...)
			}
			return rest
		}},
		{sqlDataRules, func(v string) []string {
			var rest []string
			for _, piece := range statements(v) {
				if !whole()[v] {
					piece = sqlDataRest(piece)
				}
				rest = append(rest, piece)
			}
			return rest
		}},
		{documentRules, inCall(sqlDataRest)},
		{otherSQL, statements},
		{markupRules, inCall(markupRest)},
		{unixRules, unless(shellRefuses, expressionRest)},
		{phpRules, unless(codeRefuses, func(v string) string { return asideRest(expressionRest(v)) })},
		{scriptRules, unless(codeRefuses, func(v string) string { return listingRest(expressionRest(v)) })},
		{map[string]bool{"932120": call}, inCall(powershellRest)},
		{map[string]bool{"932340": call}, inCall(func(v string) string { return parameter.ReplaceAllString(v, "_$1=") })},
		{codeFormRules, func(v string) []string {
			rest := codeRest(v)
			if call && !whole()[v] {
				rest = shellRest(rest) // 932130 is in both sets
			}
			return []string{rest}
		}},
		{shellFormRules, inCall(func(v string) string { return shellRest(expressionRest(v)) })},
	} {
		of := map[string]bool{} // the families of the matched rules of this set
		for _, mr := range matched {
			if id := fmt.Sprint(mr.Rule().ID()); set.rules[id] {
				of[id[:3]] = true
			}
		}
		if len(of) == 0 {
			continue
		}
		rest, changed := restOf(args, set.rest)
		if !changed {
			continue
		}
		still, err := s.familyIDs(rest, of)
		if err != nil {
			return nil, err
		}
		for id, reads := range set.rules {
			if !reads {
				continue
			}
			if counts, read := out[id]; !read || counts {
				out[id] = still[id]
			}
		}
	}
	return out, nil
}

// inspect turns the CRS matches of args into detections. dir selects the rules
// that do not apply to that direction (toolCallSkipped, commandArgSkipped,
// lineRules). text says that the content is one text and not named values.
func (s *Server) inspect(args [][2]string, dir pluginv1.Direction, text bool) (*pluginv1.DetectResponse, error) {
	resp := &pluginv1.DetectResponse{}
	matched, err := s.match(args)
	if err != nil {
		return nil, err
	}
	// Every value per name: a name can repeat (a duplicate JSON key), and
	// statement mode must read all of its values.
	values := map[string][]string{}
	for _, kv := range args {
		k := strings.ToLower(kv[0])
		values[k] = append(values[k], kv[1])
	}
	alone, err := s.linesAlone(args, matched, dir)
	if err != nil {
		return nil, err
	}
	remains, err := s.secondReading(args, matched, dir)
	if err != nil {
		return nil, err
	}
	call := dir == pluginv1.Direction_DIRECTION_TOOL_CALL
	added := sync.OnceValue(func() bool { return adds(args, call && !text) })
	inProgram := func(mds []types.MatchData) bool {
		return slices.ContainsFunc(mds, func(md types.MatchData) bool {
			return !sinkArg(md.Key()) && slices.ContainsFunc(values[strings.ToLower(md.Key())], readsAsProgram)
		})
	}
	hits := map[string][]string{}
	sqlSeen := false              // a rule matched SQL that is ordinary
	var libinjectionKeys []string // arguments matched by CRS 942100 (libinjection)
	for _, mr := range matched {
		id := fmt.Sprint(mr.Rule().ID())
		if call && (toolCallSkipped[id] || commandArgSkipped[id] && inCommandArgs(mr.MatchedDatas()) || separatorRules[id] && !text && !inSinkArgs(mr.MatchedDatas()) && !added() && !inProgram(mr.MatchedDatas())) {
			continue
		}
		if alone != nil && lineRules[id] && !alone[id] {
			continue
		}
		if counts, read := remains[id]; read && !counts {
			sqlSeen = sqlSeen || sqlFormRules[id]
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
	if sqlSeen && hits["CG-SQL-001"] == nil {
		// Reported below the default threshold, as a statement libinjection
		// alone matches is (cleanStatements).
		resp.Detections = append(resp.Detections, &pluginv1.Detection{
			DetectionId: "CG-SQL-001", Score: 0.3, Message: "OWASP CRS: SQL without injection markers",
		})
	}
	if hits["CG-CODE-001"] == nil && added() {
		resp.Detections = append(resp.Detections, &pluginv1.Detection{
			DetectionId: "CG-CODE-001", Score: 0.75, Message: "the value ends a command and adds one",
		})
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

// keyEscaper escapes the characters flattenJSON uses as path syntax.
var keyEscaper = strings.NewReplacer(`\`, `\\`, `.`, `\.`, `[`, `\[`, `]`, `\]`)

// flattenJSON returns [path, value] pairs for a JSON object or array, in
// document order, or nil if body is not one JSON document. Paths are
// collision-free: object keys are joined with ".", array indexes are
// written "[i]", and a "\", ".", "[" or "]" inside a key is escaped with
// "\", so {"a.b":1} is `a\.b` and {"a":{"b":1}} is `a.b`. A repeated key
// keeps every value, so a value cannot hide behind a later duplicate.
// Numbers are kept as written. null and an empty object or array are a
// leaf with an empty value, so their key is still inspected.
func flattenJSON(body []byte) [][2]string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' && trimmed[0] != '[' || !json.Valid(body) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	out := [][2]string{}
	var walk func(path string, root bool) error
	walk = func(path string, root bool) error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case json.Delim:
			empty := true
			for i := 0; dec.More(); i++ {
				empty = false
				var child string
				if t == '[' {
					child = path + "[" + strconv.Itoa(i) + "]"
				} else {
					kt, err := dec.Token()
					if err != nil {
						return err
					}
					k, _ := kt.(string)
					child = keyEscaper.Replace(k)
					if !root {
						child = path + "." + child
					}
				}
				if err := walk(child, false); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil { // the closing delimiter
				return err
			}
			if empty && !root {
				out = append(out, [2]string{path, ""})
			}
		case string:
			out = append(out, [2]string{path, t})
		case json.Number:
			out = append(out, [2]string{path, t.String()})
		case bool:
			out = append(out, [2]string{path, strconv.FormatBool(t)})
		default: // null
			out = append(out, [2]string{path, ""})
		}
		return nil
	}
	if err := walk("", true); err != nil {
		return nil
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
// A name with several values (a repeated key) is clean only if all of them are.
func cleanStatements(keys []string, values map[string][]string) bool {
	if len(keys) == 0 {
		return false
	}
	for _, k := range keys {
		vs := values[k]
		if len(vs) == 0 {
			return false
		}
		for _, v := range vs {
			if !sqlStatement.MatchString(v) || sqlComment.MatchString(v) || sqlStacked.MatchString(v) ||
				strings.Count(v, "'")%2 != 0 || strings.Count(v, `"`)%2 != 0 || tautology(v) {
				return false
			}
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
