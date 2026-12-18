package guard

import (
	"context"
	"hash/maphash"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/prometheus/client_golang/prometheus"
)

// MaxModelLabels caps the distinct values of the model label in one process.
// The model name comes from the request, so without a cap a client could
// create time series without limit. Further names are counted as "other".
const MaxModelLabels = 256

const maxModelLabelLen = 128

// MaxScoreRoutes caps the distinct values of the route label of
// cigua_detection_score in one process; further routes are counted as
// "other". Each value is a histogram per detection id, so the cap keeps a
// client-chosen route (the Scan API takes one) from creating series without
// limit (T202).
const MaxScoreRoutes = 32

// scoreBuckets are the bounds of cigua_detection_score: profile thresholds
// fall between 0.5 and 0.99, and most detectors report only above a floor.
var scoreBuckets = []float64{.1, .2, .3, .4, .5, .6, .7, .8, .9, .95, .99}

// maxSessionsSeen bounds the sessions ToolCallSessions remembers, per
// generation: when one is full the older one is forgotten, so at most twice
// this many hashes are kept, and a session forgotten that way counts again.
const maxSessionsSeen = 10000

// Metrics are the guard's Prometheus metrics (scraped and/or exported via OTel).
type Metrics struct {
	Verdicts    *prometheus.CounterVec
	Detections  *prometheus.CounterVec
	Latency     *prometheus.HistogramVec
	Tokens      *prometheus.CounterVec
	CostUSD     *prometheus.CounterVec
	FailedCalls *prometheus.CounterVec
	// Shadow counts shadow-detector evaluations (ADR-0035) by outcome:
	// agree, disagree or error. The agreement rate is the promotion signal.
	Shadow *prometheus.CounterVec
	// ApprovalStoreErrors counts approval store failures on the tool-call
	// path (op: consume or request). The call stays held; the verdict says why.
	ApprovalStoreErrors *prometheus.CounterVec
	// DecisionPublishErrors counts decision events (ADR-0029) that could
	// not be published: the decision stood, its record was lost.
	DecisionPublishErrors prometheus.Counter
	// FlowStoreErrors counts information-flow and plan store failures (op:
	// record, lookup, plan_submit, plan_get, playbook_admit). Every one fails closed.
	FlowStoreErrors *prometheus.CounterVec
	// SessionStoreErrors counts session store failures (ADR-0036): the
	// turn was decided on its own, without session signals (fail open).
	SessionStoreErrors prometheus.Counter
	// QuarantineErrors counts kill switch failures (op: list, when the
	// shared store cannot be read and the last list read stands; expire,
	// when an expired stored entry could not be ended; audit, when the
	// audit log refused the record of a release by expiry). None lifts a
	// quarantine (B80).
	QuarantineErrors *prometheus.CounterVec
	// QuarantineHold is 1 while the guard holds the traffic of every agent
	// identity because it has not read the shared quarantine store yet
	// (B80, B344).
	QuarantineHold prometheus.Gauge
	// PlaybookRuns counts triggered response playbooks (Phase 18.6) by
	// playbook and outcome: run, dry_run, limited (past the rate limit, no
	// action) and failed (an action was refused or failed).
	PlaybookRuns *prometheus.CounterVec
	// PolicyRejected counts policy directory reloads that were refused
	// (ADR-0045; reason: read, unsigned, signature, contents, rollback,
	// compile). The bundles in effect stay.
	PolicyRejected *prometheus.CounterVec
	// PolicyUnsigned is the number of policy directories in effect that
	// run without a verified signature (--allow-unsigned-policy).
	PolicyUnsigned prometheus.Gauge
	// FlowChecks counts the tool calls decided, by the agent's flow mode
	// and whether the flow rule hit (outcome: hit or clear); hits over all
	// is the flow-control hit rate (ADR-0016).
	FlowChecks *prometheus.CounterVec
	// ApprovalsRequested counts the approvals requested for tool calls, and
	// ToolCallSessions the sessions the guard decided tool calls in, each
	// once (across replicas with a shared flow store, B454; otherwise once
	// per replica); the first over the second is approvals per session.
	ApprovalsRequested prometheus.Counter
	ToolCallSessions   prometheus.Counter
	// ApprovalWait is how long an approval waited for a human (decision:
	// approved or denied). One that expired undecided is not in it but in
	// ApprovalsExpired, counted once across replicas by the sweep that
	// finds it (B455).
	ApprovalWait     *prometheus.HistogramVec
	ApprovalsExpired prometheus.Counter
	// Scores is the distribution of the scores detectors report, fired or
	// not, by catalog id and route (B280): a shift is score drift, which
	// moves recall and false positives before any verdict count does.
	Scores *prometheus.HistogramVec
	// DetectorSelected is 1 for each catalog id and detector that
	// `detector: auto` chose, over every profile in force, and for each id
	// it found no measured detector for with detector "unresolved" (every
	// detector counts); it is replaced whenever the choice changes (B488).
	DetectorSelected *prometheus.GaugeVec

	models      boundedLabel // model label values, at most MaxModelLabels
	scoreRoutes boundedLabel // route label values of Scores, at most MaxScoreRoutes

	sessionMu             sync.Mutex
	sessionSeed           maphash.Seed
	sessions, oldSessions map[uint64]bool // hashes of agent and session, never labels
	seen                  ports.SessionSeenStore
	seenTTL               time.Duration
}

// ShareSessions makes the sessions count once across replicas (B454): a
// session this replica sees for the first time counts when the shared store
// says no replica saw it live before, within ttl. The store is asked once per
// session per replica, never on a later call. A store error leaves that
// session uncounted, never counted twice, and the call is decided as usual;
// it counts in cigua_flow_store_errors_total{op="session_seen"}. Without a
// store each replica counts its own sessions.
func (m *Metrics) ShareSessions(store ports.SessionSeenStore, ttl time.Duration) {
	m.seen, m.seenTTL = store, ttl
}

// ToolCallDecided counts one decided tool call: its flow check and, the
// first time it is seen (by this replica, or by any with ShareSessions), its
// session. Calls without a session id
// share the agent's one session, as their flow state does.
func (m *Metrics) ToolCallDecided(o app.ToolCallOutcome) {
	mode := o.FlowMode
	switch mode {
	case domain.FlowApprove, domain.FlowStrict, domain.FlowMonitor:
	default:
		mode = "other"
	}
	outcome := "clear"
	if o.FlowHit {
		outcome = "hit"
	}
	m.FlowChecks.WithLabelValues(mode, outcome).Inc()
	if m.newSession(o.Agent, o.Session) && m.firstAnywhere(o.Agent, o.Session) {
		m.ToolCallSessions.Inc()
	}
}

// firstAnywhere reports whether no replica counted the session: always when
// the sessions are not shared. The store bounds the wait itself.
func (m *Metrics) firstAnywhere(agent, session string) bool {
	if m.seen == nil {
		return true
	}
	first, err := m.seen.FirstSeen(context.Background(), agent, session, time.Now(), m.seenTTL)
	if err != nil {
		m.FlowStoreErrors.WithLabelValues("session_seen").Inc()
		return false
	}
	return first
}

// newSession reports whether the session was not seen in this generation or
// the last one, and remembers it. It hashes agent and session without
// joining them, so a tool call allocates nothing here.
func (m *Metrics) newSession(agent, session string) bool {
	var hash maphash.Hash
	hash.SetSeed(m.sessionSeed)
	hash.WriteString(agent)
	hash.WriteByte(0)
	hash.WriteString(session)
	h := hash.Sum64()
	m.sessionMu.Lock()
	defer m.sessionMu.Unlock()
	if m.sessions[h] {
		return false
	}
	known := m.oldSessions[h]
	if m.sessions == nil || len(m.sessions) >= maxSessionsSeen {
		m.oldSessions, m.sessions = m.sessions, make(map[uint64]bool, maxSessionsSeen)
	}
	m.sessions[h] = true
	return !known
}

// ApprovalDecided observes how long an approval waited for a human.
func (m *Metrics) ApprovalDecided(approved bool, waited time.Duration) {
	decision := "denied"
	if approved {
		decision = "approved"
	}
	m.ApprovalWait.WithLabelValues(decision).Observe(waited.Seconds())
}

// boundedLabel hands out at most max distinct values of one label; after
// that a new value is "other". Values handed out keep their name.
type boundedLabel struct {
	mu   sync.Mutex
	seen map[string]bool
	max  int
}

func (b *boundedLabel) value(v string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.seen[v] {
		if len(b.seen) >= b.max {
			return "other"
		}
		if b.seen == nil {
			b.seen = map[string]bool{}
		}
		b.seen[v] = true
	}
	return v
}

// observeScores records the score of every detection: by its catalog id
// ("other" for an id cat does not hold) and by route, which the caller has
// capped (domain.CapField) and which is bounded here by MaxScoreRoutes.
func (m *Metrics) observeScores(cat *domain.Catalog, route string, dets []domain.Detection) {
	if len(dets) == 0 {
		return
	}
	route = m.scoreRoutes.value(route)
	for _, d := range dets {
		id := "other"
		if _, ok := cat.Lookup(d.ID); ok {
			id = string(d.ID)
		}
		m.Scores.WithLabelValues(id, route).Observe(d.Score)
	}
}

// modelLabel returns the value of the model label for a model name: cut to
// a fixed length and character set, and "other" once MaxModelLabels names
// were seen. A known model (one the operator priced) always keeps its name.
func (m *Metrics) modelLabel(model string, known bool) string {
	if len(model) > maxModelLabelLen {
		model = model[:maxModelLabelLen]
	}
	b := []byte(model)
	for i, c := range b {
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && strings.IndexByte("._-:/@+", c) < 0 {
			b[i] = '_'
		}
	}
	label := string(b)
	if known {
		return label
	}
	return m.models.value(label)
}

// NewMetrics registers the metrics on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Verdicts: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_verdicts_total",
			Help: "Verdicts by action, direction, protocol and route."}, []string{"action", "direction", "protocol", "route"}),
		Detections: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_detections_total",
			Help: "Fired detections by catalog id."}, []string{"detection_id", "direction"}),
		Latency: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "cigua_inspection_seconds",
			Help: "End-to-end inspection latency.", Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5}}, []string{"direction"}),
		Tokens: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_llm_tokens_total",
			Help: "LLM tokens by model and type (input/output)."}, []string{"model", "type", "route"}),
		CostUSD: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_llm_cost_usd_total",
			Help: "Estimated LLM cost in USD from GatewayPolicy provider prices."}, []string{"model", "route"}),
		FailedCalls: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_detector_failures_total",
			Help: "Detector failures and timeouts."}, []string{"detector"}),
		Shadow: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_shadow_evaluations_total",
			Help: "Shadow detector evaluations by outcome (agree, disagree, error)."}, []string{"detector", "outcome"}),
		ApprovalStoreErrors: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_approval_store_errors_total",
			Help: "Approval store failures on the tool-call path; the call stays held."}, []string{"op"}),
		DecisionPublishErrors: prometheus.NewCounter(prometheus.CounterOpts{Name: "cigua_decision_publish_errors_total",
			Help: "Decision events that could not be published (the decision stood; its record was lost)."}),
		FlowStoreErrors: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_flow_store_errors_total",
			Help: "Information-flow and plan store failures; each fails closed, except session_seen, which leaves a session uncounted in cigua_tool_call_sessions_total."}, []string{"op"}),
		SessionStoreErrors: prometheus.NewCounter(prometheus.CounterOpts{Name: "cigua_session_store_errors_total",
			Help: "Session store failures; the turn was decided without session signals (fail open)."}),
		QuarantineErrors: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_quarantine_errors_total",
			Help: "Kill switch failures (list: store read, the last list read stands; expire: an expired entry not ended; audit: an expiry not in the audit log); none lifts a quarantine."}, []string{"op"}),
		QuarantineHold: prometheus.NewGauge(prometheus.GaugeOpts{Name: "cigua_quarantine_store_unread",
			Help: "1 while the shared quarantine store has not been read yet, so every agent identity is held."}),
		PlaybookRuns: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_playbook_runs_total",
			Help: "Triggered response playbooks by outcome (run, dry_run, limited: past the rate limit, failed: an action refused or failed)."}, []string{"playbook", "outcome"}),
		PolicyRejected: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_policy_bundle_rejected_total",
			Help: "Policy directory reloads refused (unsigned, signature, contents, rollback, read, compile); the bundles in effect stay."}, []string{"reason"}),
		PolicyUnsigned: prometheus.NewGauge(prometheus.GaugeOpts{Name: "cigua_policy_bundles_unsigned",
			Help: "Policy directories in effect without a verified signature (--allow-unsigned-policy, CG-POS-027)."}),
		FlowChecks: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_flow_checks_total",
			Help: "Tool calls decided, by flow mode and whether the flow rule hit (hit, clear); hits over all is the flow-control hit rate."}, []string{"mode", "outcome"}),
		ApprovalsRequested: prometheus.NewCounter(prometheus.CounterOpts{Name: "cigua_approvals_requested_total",
			Help: "Approvals requested for tool calls; over cigua_tool_call_sessions_total, approvals per session."}),
		ToolCallSessions: prometheus.NewCounter(prometheus.CounterOpts{Name: "cigua_tool_call_sessions_total",
			Help: "Sessions the guard decided tool calls in, each counted once (by agent and session id, neither a label): across replicas with -flow-store=jetstream, per replica with memory."}),
		ApprovalWait: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "cigua_approval_wait_seconds",
			Help:    "Time an approval waited for a human decision (approved, denied); expired approvals are in cigua_approvals_expired_total.",
			Buckets: []float64{5, 15, 30, 60, 120, 300, 600, 1200, 1800, 3600, 7200}}, []string{"decision"}),
		ApprovalsExpired: prometheus.NewCounter(prometheus.CounterOpts{Name: "cigua_approvals_expired_total",
			Help: "Approvals that expired without a human decision, each counted once across replicas, within a minute of the next approval request or listing."}),
		Scores: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "cigua_detection_score",
			Help:    "Scores detectors reported, fired or not, by catalog id and route (both bounded; the rest is other); a shift is score drift.",
			Buckets: scoreBuckets}, []string{"detection_id", "route"}),
		DetectorSelected: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "cigua_detector_auto_selected",
			Help: "1 for each catalog id and detector that `detector: auto` chose, in the profiles in force; detector unresolved: no measured detector, so every detector counts."}, []string{"detection_id", "detector"}),
		models:      boundedLabel{max: MaxModelLabels},
		scoreRoutes: boundedLabel{max: MaxScoreRoutes},
		sessionSeed: maphash.MakeSeed(),
	}
	if reg != nil {
		reg.MustRegister(m.Verdicts, m.Detections, m.Latency, m.Tokens, m.CostUSD, m.FailedCalls, m.Shadow, m.ApprovalStoreErrors,
			m.DecisionPublishErrors, m.FlowStoreErrors, m.SessionStoreErrors, m.QuarantineErrors, m.QuarantineHold, m.PlaybookRuns, m.PolicyRejected, m.PolicyUnsigned,
			m.FlowChecks, m.ApprovalsRequested, m.ToolCallSessions, m.ApprovalWait, m.ApprovalsExpired, m.Scores, m.DetectorSelected)
	}
	return m
}
