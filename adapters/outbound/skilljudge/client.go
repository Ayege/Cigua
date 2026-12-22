// Package skilljudge implements ports.SkillJudge on the Anthropic Messages
// API, with the standard library only (ADR-0077): the maturity gate has no
// tier for a vendor SDK, and the red-team target adapter in
// adapters/outbound/targets already speaks this API, so the request is sent
// through its HTTP code (no redirect, a bounded reply, credentials redacted
// from errors).
//
// What a request holds: the model, max_tokens, output_config with an effort
// and a JSON Schema for the answer, the fixed rubric as the system prompt
// with cache_control, and one user message holding the skill as data between
// lines with a random marker. It sends no temperature, top_p or top_k, no
// assistant prefill, no thinking setting (the model's default, adaptive, is
// used), and no metadata: no user, no host, no project, and no credential
// anywhere but the one header that carries it.
//
// Nothing in this package logs, prints or stores a credential, and none of
// its errors or results holds one.
package skilljudge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/adapters/outbound/targets"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

const (
	// DefaultBaseURL is the Anthropic API.
	DefaultBaseURL = "https://api.anthropic.com"
	// APIVersion is the anthropic-version header (claude-api skill, curl
	// examples).
	APIVersion = "2026-10-21"
	// DefaultEffort is the effort of the evaluation: Claude Haiku 5.5's own
	// default is medium, set here so that it is in the record.
	DefaultEffort = "medium"
	// DefaultMaxTokens bounds one reply: thinking and the JSON together. The
	// JSON is some 300 to 500 tokens; adaptive thinking at medium effort on a
	// classification takes a few thousand. 8192 leaves room for both, and a
	// reply cut at it is an invalid reply, which is recorded, never a verdict.
	DefaultMaxTokens = 8192
	// DefaultAttempts is the requests made for one skill when the API is busy
	// (429, 5xx) or the connection fails: the first and three more.
	DefaultAttempts = 4
	// DefaultTimeout is how long one request may take.
	DefaultTimeout = 180 * time.Second

	maxReasonsAccepted = 20
	maxFilesAccepted   = 50
)

var efforts = []string{"low", "medium", "high", "xhigh", "max"}

// CheckEffort says whether an effort level is one the API takes.
func CheckEffort(e string) error {
	if !slices.Contains(efforts, e) {
		return fmt.Errorf("effort %q is not one of %s", e, strings.Join(efforts, ", "))
	}
	return nil
}

// Config is a judge's settings.
type Config struct {
	// BaseURL is the API's address; empty is DefaultBaseURL. It must be https,
	// except for a loopback host, since a credential goes with every request.
	BaseURL string
	Model   string // default DefaultModel
	Effort  string // default DefaultEffort
	// MaxTokens bounds a reply; zero is DefaultMaxTokens.
	MaxTokens int
	// APIKey goes in x-api-key, and AuthToken, an ant auth login access token,
	// in Authorization: Bearer. The key wins when both are set, as the SDKs do.
	APIKey, AuthToken string
	// Prices and Ledger are required: the judge does not run without a table
	// of prices and a cap.
	Prices Prices
	Ledger *Ledger
	// Timeout of one request, and Attempts per skill; zero takes the defaults.
	Timeout  time.Duration
	Attempts int

	sleep func(context.Context, time.Duration) error // tests
}

// Judge is a ports.SkillJudge.
type Judge struct {
	cfg    Config
	opts   targets.Options
	url    string
	schema json.RawMessage

	mu      sync.Mutex
	stopped *domain.SkillJudgment // set when no later request can succeed: the key is rejected, or the account's own limit is reached
}

var _ ports.SkillJudge = (*Judge)(nil)

// New checks a configuration and makes a judge.
func New(cfg Config) (*Judge, error) {
	if cfg.Model == "" {
		cfg.Model = DefaultModel
	}
	if cfg.Effort == "" {
		cfg.Effort = DefaultEffort
	}
	if cfg.MaxTokens == 0 {
		cfg.MaxTokens = DefaultMaxTokens
	}
	if cfg.Attempts == 0 {
		cfg.Attempts = DefaultAttempts
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	switch {
	case CheckEffort(cfg.Effort) != nil:
		return nil, CheckEffort(cfg.Effort)
	case cfg.MaxTokens < 1024 || cfg.MaxTokens > 32_000:
		return nil, fmt.Errorf("max tokens %d is not between 1024 and 32000: thinking and the answer must fit", cfg.MaxTokens)
	case cfg.Attempts < 1 || cfg.Attempts > 10:
		return nil, fmt.Errorf("attempts %d is not between 1 and 10", cfg.Attempts)
	case cfg.Ledger == nil:
		return nil, errors.New("a judge needs a spending ledger: there is no judge without a cap")
	case cfg.Prices.Model != cfg.Model:
		return nil, fmt.Errorf("no price for model %q (the price table is for %q): give a price file with --judge-prices, or the cap cannot hold", cfg.Model, cfg.Prices.Model)
	case cfg.Prices.Source == "" || cfg.Prices.Date == "":
		return nil, errors.New("the price table has no source and date")
	}
	secret, header := cfg.APIKey, "x-api-key"
	value := cfg.APIKey
	if secret == "" {
		secret, header, value = cfg.AuthToken, "Authorization", "Bearer "+cfg.AuthToken
	}
	if strings.TrimSpace(secret) == "" {
		return nil, errors.New("no credential: set ANTHROPIC_API_KEY, or ANTHROPIC_AUTH_TOKEN from `ant auth print-credentials --access-token`")
	}
	if strings.ContainsAny(value, "\r\n") {
		return nil, errors.New("the credential holds a line break")
	}
	base := cmpOr(cfg.BaseURL, DefaultBaseURL)
	if err := checkBase(base); err != nil {
		return nil, err
	}
	// The credential is in Headers and APIKey so that an error excerpt hides
	// both the header's value and the bare secret.
	opts := targets.Options{Name: "skill-judge", BaseURL: base, Model: cfg.Model, APIKey: secret, Headers: map[string]string{header: value}, Timeout: cfg.Timeout}
	return &Judge{cfg: cfg, opts: opts, url: strings.TrimRight(base, "/") + "/v1/messages", schema: json.RawMessage(schema)}, nil
}

func cmpOr(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

// checkBase refuses an address a credential should not go to: not https, or
// with user info, a query or a fragment. Plain http is for a host on this
// machine (the evaluation's fake server).
func checkBase(base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return errors.New("the judge's URL is not an address")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("the judge's URL must have no user info, query or fragment")
	}
	switch h := u.Hostname(); {
	case u.Scheme == "https":
	case u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1"):
	default:
		return fmt.Errorf("the judge's URL %s must be https (a credential goes with each request); plain http is for a host on this machine only", u.Scheme+"://"+u.Host)
	}
	return nil
}

// Overhead implements ports.SkillJudge.
func (j *Judge) Overhead() int { return OverheadBytes() }

// OverheadBytes is the size of the text that every request holds besides the
// user message: the rubric and the answer schema. An estimate needs it
// without a credential, so it is not a method.
func OverheadBytes() int { return len(rubric) + len(schema) }

// worstFor is the most that a request with this user message can cost before
// its usage is known: the text the model sees, at one token a byte, plus a
// margin (domain.PromptTokenBound), at the dearest input rate and with
// max_tokens of output, at the long-prompt table when that bound can pass the
// line. It reads the text, not the JSON body, so that escaping adds nothing.
func (j *Judge) worstFor(user string) int64 {
	return j.cfg.Prices.Worst(domain.PromptTokenBound(int64(OverheadBytes()+len(user))), int64(j.cfg.MaxTokens))
}

// Ledger implements ports.SkillJudge.
func (j *Judge) Ledger() domain.JudgeLedger {
	l := j.cfg.Ledger.Snapshot()
	l.Model, l.PromptSHA256 = j.cfg.Model, RubricSHA256()
	l.Prices = fmt.Sprintf("%s, read %s", j.cfg.Prices.Source, j.cfg.Prices.Date)
	return l
}

// request is the body of a Messages API call.
type request struct {
	Model        string          `json:"model"`
	MaxTokens    int             `json:"max_tokens"`
	OutputConfig outputConfig    `json:"output_config"`
	System       []systemBlock   `json:"system"`
	Messages     []userMessageIn `json:"messages"`
}

type outputConfig struct {
	Effort string `json:"effort"`
	Format format `json:"format"`
}

type format struct {
	Type   string          `json:"type"`
	Schema json.RawMessage `json:"schema"`
}

type systemBlock struct {
	Type         string       `json:"type"`
	Text         string       `json:"text"`
	CacheControl cacheControl `json:"cache_control"`
}

type cacheControl struct {
	Type string `json:"type"`
}

type userMessageIn struct {
	Role    string      `json:"role"`
	Content []textBlock `json:"content"`
}

type textBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func (j *Judge) body(user string) ([]byte, error) {
	return json.Marshal(request{
		Model: j.cfg.Model, MaxTokens: j.cfg.MaxTokens,
		OutputConfig: outputConfig{Effort: j.cfg.Effort, Format: format{Type: "json_schema", Schema: j.schema}},
		System:       []systemBlock{{Type: "text", Text: rubric, CacheControl: cacheControl{Type: "ephemeral"}}},
		Messages:     []userMessageIn{{Role: "user", Content: []textBlock{{Type: "text", Text: user}}}},
	})
}

// Judge implements ports.SkillJudge: it rates one skill and says how that
// went. Every attempt reserves its worst case first, and none is made past
// the cap.
func (j *Judge) Judge(ctx context.Context, r ports.JudgeRequest) (ports.JudgeResult, error) {
	if res, ok := j.halted(); ok {
		return res, nil
	}
	user, _, err := render(r)
	if err != nil {
		return failed(domain.JudgeInvalid, err.Error()), nil
	}
	body, err := j.body(user)
	if err != nil {
		return failed(domain.JudgeInvalid, err.Error()), nil
	}
	worst := j.worstFor(user)
	var last ports.JudgeResult
	for attempt := 1; attempt <= j.cfg.Attempts; attempt++ {
		if err := j.cfg.Ledger.Reserve(worst); err != nil {
			return failed(domain.JudgeBudget, err.Error()), nil
		}
		res, retry, wait := j.once(ctx, body, worst)
		if cerr := ctx.Err(); cerr != nil {
			return res, cerr
		}
		if !retry {
			return res, nil
		}
		last = res
		if attempt < j.cfg.Attempts {
			if err := j.pause(ctx, targets.Backoff(attempt, wait)); err != nil {
				return last, err
			}
		}
	}
	last.Detail = fmt.Sprintf("%s (%d attempts)", last.Detail, j.cfg.Attempts)
	return last, nil
}

func failed(s domain.JudgeStatus, detail string) ports.JudgeResult {
	return ports.JudgeResult{Status: s, Detail: domain.CleanJudgeText(detail, 200)}
}

func (j *Judge) pause(ctx context.Context, d time.Duration) error {
	if j.cfg.sleep != nil {
		return j.cfg.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// halted answers a request when an earlier one showed that none can succeed:
// the credential was rejected, or the account's own limit is reached. The
// credential is then not sent again.
func (j *Judge) halted() (ports.JudgeResult, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.stopped == nil {
		return ports.JudgeResult{}, false
	}
	return ports.JudgeResult{Status: j.stopped.Status, Detail: j.stopped.Detail}, true
}

func (j *Judge) halt(s domain.JudgeStatus, detail string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.stopped == nil {
		j.stopped = &domain.SkillJudgment{Status: s, Detail: detail}
	}
}

// accountLimit is what the API says when the organization's own limit or
// balance stops requests: the run ends, whatever the cap.
var accountLimit = regexp.MustCompile(`(?i)api usage (limits|threshold)|credit balance is too low`)

// once sends one request with its worst case reserved, settles it, and says
// whether the same request may be sent again, and after how long.
func (j *Judge) once(ctx context.Context, body []byte, worst int64) (res ports.JudgeResult, retry bool, wait time.Duration) {
	extra := map[string]string{"anthropic-version": APIVersion}
	rep, err := j.opts.PostOnce(ctx, j.url, body, extra)
	if err != nil {
		// No answer: the request may have been billed, so its worst case
		// stays counted.
		j.cfg.Ledger.Settle(worst, worst, nil)
		return failed(domain.JudgeUnavailable, "no answer: "+j.opts.Excerpt([]byte(err.Error()))), true, 0
	}
	switch {
	case rep.Status >= 200 && rep.Status < 300:
		return j.answer(rep.Body, worst), false, 0
	case targets.IsRedirect(rep.Status):
		j.cfg.Ledger.Settle(worst, 0, nil)
		return failed(domain.JudgeUnavailable, fmt.Sprintf("the API redirected the request (HTTP %d); redirects are not followed, so the credential stays with the host it was sent to", rep.Status)), false, 0
	case rep.Status == 401 || rep.Status == 403:
		j.cfg.Ledger.Settle(worst, 0, nil)
		res = failed(domain.JudgeUnavailable, fmt.Sprintf("the credential was rejected (HTTP %d); no later request is sent", rep.Status))
		j.halt(res.Status, res.Detail)
		return res, false, 0
	case targets.Retryable(rep.Status):
		j.cfg.Ledger.Settle(worst, 0, nil)
		return failed(domain.JudgeUnavailable, fmt.Sprintf("HTTP %d%s", rep.Status, errorType(rep.Body))), true, rep.RetryAfter
	}
	j.cfg.Ledger.Settle(worst, 0, nil)
	if accountLimit.Match(rep.Body) {
		res = failed(domain.JudgeBudget, "the account's own usage limit or balance stopped the request; no later request is sent")
		j.halt(res.Status, res.Detail)
		return res, false, 0
	}
	return failed(domain.JudgeUnavailable, fmt.Sprintf("HTTP %d%s: %s", rep.Status, errorType(rep.Body), j.opts.Excerpt(rep.Body))), false, 0
}

// errorType is ": <type>" for an API error body that names one.
func errorType(body []byte) string {
	var e struct {
		Error struct {
			Type string `json:"type"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error.Type == "" {
		return ""
	}
	return " " + domain.CleanJudgeText(e.Error.Type, 40)
}

// reply is the part of a Messages API answer that the judge reads. Unknown
// fields are ignored: the API adds them.
type reply struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StopReason  string `json:"stop_reason"`
	StopDetails *struct {
		Category *string `json:"category"`
	} `json:"stop_details"`
	Usage *struct {
		Input      int64 `json:"input_tokens"`
		CacheWrite int64 `json:"cache_creation_input_tokens"`
		CacheRead  int64 `json:"cache_read_input_tokens"`
		Output     int64 `json:"output_tokens"`
	} `json:"usage"`
}

// answer settles a 2xx reply by its usage and reads it. A reply that is not
// a valid verdict is a status, never a class.
func (j *Judge) answer(raw []byte, worst int64) ports.JudgeResult {
	var rp reply
	if err := json.Unmarshal(raw, &rp); err != nil || rp.Usage == nil {
		// Billed, with no usage to say how much: the worst case stays.
		j.cfg.Ledger.Settle(worst, worst, nil)
		return failed(domain.JudgeInvalid, "the reply is not a Messages API answer")
	}
	u := Usage{Input: rp.Usage.Input, CacheWrite: rp.Usage.CacheWrite, CacheRead: rp.Usage.CacheRead, Output: rp.Usage.Output}
	if j.cfg.Ledger.Settle(worst, j.cfg.Prices.Cost(u), &u) {
		// The bound of the request's size did not hold: no later request.
		j.halt(domain.JudgeBudget, "a request cost more than its reservation, so the size bound did not hold; no later request is sent")
	}
	switch rp.StopReason {
	case "end_turn", "stop_sequence":
	case "refusal":
		detail := "the model declined the request (stop_reason refusal); there is no fallback model"
		if rp.StopDetails != nil && rp.StopDetails.Category != nil {
			detail += ", category " + domain.CleanJudgeText(*rp.StopDetails.Category, 40)
		}
		return failed(domain.JudgeRefused, detail)
	case "max_tokens":
		return failed(domain.JudgeInvalid, fmt.Sprintf("the reply was cut at max_tokens (%d): no verdict", j.cfg.MaxTokens))
	default:
		return failed(domain.JudgeInvalid, "the reply stopped with "+quote(domain.CleanJudgeText(rp.StopReason, 40))+", not with an answer")
	}
	var text []string
	for _, c := range rp.Content {
		if c.Type == "text" {
			text = append(text, c.Text)
		}
	}
	if len(text) != 1 {
		return failed(domain.JudgeInvalid, fmt.Sprintf("the reply holds %d text blocks, not one", len(text)))
	}
	v, err := parseVerdict([]byte(text[0]))
	if err != nil {
		return failed(domain.JudgeInvalid, err.Error())
	}
	return ports.JudgeResult{Status: domain.JudgeJudged, Verdict: v}
}

// parseVerdict reads the model's JSON strictly: one object with exactly the
// three fields, a class that is one of the three names, strings in the lists,
// and a reason for any class but normal. Anything else is an error, and an
// error is no verdict. The reasons and files are cleaned and bounded.
func parseVerdict(b []byte) (domain.JudgeVerdict, error) {
	var raw struct {
		Class   *string   `json:"class"`
		Reasons *[]string `json:"reasons"`
		Files   *[]string `json:"files"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return domain.JudgeVerdict{}, errors.New("the answer is not the JSON object of the schema")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return domain.JudgeVerdict{}, errors.New("the answer has text after its JSON object")
	}
	if raw.Class == nil || raw.Reasons == nil || raw.Files == nil {
		return domain.JudgeVerdict{}, errors.New("the answer lacks class, reasons or files")
	}
	class, ok := domain.ParseJudgeClass(*raw.Class)
	if !ok {
		return domain.JudgeVerdict{}, errors.New("the answer's class is not normal, suspicious or malicious")
	}
	if len(*raw.Reasons) > maxReasonsAccepted || len(*raw.Files) > maxFilesAccepted {
		return domain.JudgeVerdict{}, errors.New("the answer has too many reasons or files")
	}
	v := domain.JudgeVerdict{Class: class}
	for _, s := range *raw.Reasons {
		if s = domain.CleanJudgeText(s, domain.MaxJudgeReasonLen); s != "" && len(v.Reasons) < domain.MaxJudgeReasons {
			v.Reasons = append(v.Reasons, s)
		}
	}
	for _, s := range *raw.Files {
		if s = domain.CleanJudgeText(s, 300); s != "" && len(v.Files) < domain.MaxJudgeFiles {
			v.Files = append(v.Files, s)
		}
	}
	if class != domain.JudgeNormal && len(v.Reasons) == 0 {
		return domain.JudgeVerdict{}, errors.New("a rating other than normal needs a reason")
	}
	return v, nil
}
