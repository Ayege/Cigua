package guard

import (
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// MaxModelLabels caps the distinct values of the model label in one process.
// The model name comes from the request, so without a cap a client could
// create time series without limit. Further names are counted as "other".
const MaxModelLabels = 256

const maxModelLabelLen = 128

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

	modelMu sync.Mutex
	models  map[string]bool // model label values handed out, at most MaxModelLabels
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
	}
	if reg != nil {
		reg.MustRegister(m.Verdicts, m.Detections, m.Latency, m.Tokens, m.CostUSD, m.FailedCalls, m.Shadow, m.ApprovalStoreErrors,
			m.DecisionPublishErrors, m.FlowStoreErrors, m.QuarantineErrors, m.PolicyRejected, m.PolicyUnsigned)
	}
	return m
}
