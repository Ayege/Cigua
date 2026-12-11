package guard

import (
	"hash/maphash"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/prometheus/client_golang/prometheus"
)

// MaxModelLabels caps the distinct values of the model label in one process.
// The model name comes from the request, so without a cap a client could
// create time series without limit. Further names are counted as "other".
const MaxModelLabels = 256

const maxModelLabelLen = 128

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
	// record, lookup, plan_submit, plan_get). Every one fails closed.
	FlowStoreErrors *prometheus.CounterVec
	// QuarantineErrors counts kill switch failures (op: list, when the
	// shared store cannot be read and the last list read stands; expire,
	// when an expired stored entry could not be ended; audit, when the
	// audit log refused the record of a release by expiry). None lifts a
	// quarantine (B80).
	QuarantineErrors *prometheus.CounterVec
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
	// ToolCallSessions the sessions this replica decided tool calls in,
	// each once; the first over the second is approvals per session.
	ApprovalsRequested prometheus.Counter
	ToolCallSessions   prometheus.Counter
	// ApprovalWait is how long an approval waited for a human (decision:
	// approved or denied). One that expired undecided is not in it.
	ApprovalWait *prometheus.HistogramVec

	modelMu sync.Mutex
	models  map[string]bool // model label values handed out, at most MaxModelLabels

	sessionMu             sync.Mutex
	sessionSeed           maphash.Seed
	sessions, oldSessions map[uint64]bool // hashes of agent and session, never labels
}

// ToolCallDecided counts one decided tool call: its flow check and, the
// first time this replica sees it, its session. Calls without a session id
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
	if m.newSession(o.Agent, o.Session) {
		m.ToolCallSessions.Inc()
	}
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
	m.modelMu.Lock()
	defer m.modelMu.Unlock()
	if !m.models[label] {
		if len(m.models) >= MaxModelLabels {
			return "other"
		}
		if m.models == nil {
			m.models = map[string]bool{}
		}
		m.models[label] = true
	}
	return label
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
			Help: "Information-flow and plan store failures; each fails closed."}, []string{"op"}),
		QuarantineErrors: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_quarantine_errors_total",
			Help: "Kill switch failures (list: store read, the last list read stands; expire: an expired entry not ended; audit: an expiry not in the audit log); none lifts a quarantine."}, []string{"op"}),
		PolicyRejected: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_policy_bundle_rejected_total",
			Help: "Policy directory reloads refused (unsigned, signature, contents, rollback, read, compile); the bundles in effect stay."}, []string{"reason"}),
		PolicyUnsigned: prometheus.NewGauge(prometheus.GaugeOpts{Name: "cigua_policy_bundles_unsigned",
			Help: "Policy directories in effect without a verified signature (--allow-unsigned-policy, CG-POS-027)."}),
		FlowChecks: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "cigua_flow_checks_total",
			Help: "Tool calls decided, by flow mode and whether the flow rule hit (hit, clear); hits over all is the flow-control hit rate."}, []string{"mode", "outcome"}),
		ApprovalsRequested: prometheus.NewCounter(prometheus.CounterOpts{Name: "cigua_approvals_requested_total",
			Help: "Approvals requested for tool calls; over cigua_tool_call_sessions_total, approvals per session."}),
		ToolCallSessions: prometheus.NewCounter(prometheus.CounterOpts{Name: "cigua_tool_call_sessions_total",
			Help: "Sessions this replica decided tool calls in, each counted once (by agent and session id, neither a label)."}),
		ApprovalWait: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "cigua_approval_wait_seconds",
			Help:    "Time an approval waited for a human decision (approved, denied); expired approvals are not in it.",
			Buckets: []float64{5, 15, 30, 60, 120, 300, 600, 1200, 1800, 3600, 7200}}, []string{"decision"}),
		sessionSeed: maphash.MakeSeed(),
	}
	if reg != nil {
		reg.MustRegister(m.Verdicts, m.Detections, m.Latency, m.Tokens, m.CostUSD, m.FailedCalls, m.Shadow, m.ApprovalStoreErrors,
			m.DecisionPublishErrors, m.FlowStoreErrors, m.QuarantineErrors, m.PolicyRejected, m.PolicyUnsigned,
			m.FlowChecks, m.ApprovalsRequested, m.ToolCallSessions, m.ApprovalWait)
	}
	return m
}
