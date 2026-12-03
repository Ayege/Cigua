package guard

import (
	"github.com/prometheus/client_golang/prometheus"
)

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
	}
	if reg != nil {
		reg.MustRegister(m.Verdicts, m.Detections, m.Latency, m.Tokens, m.CostUSD, m.FailedCalls, m.Shadow)
	}
	return m
}
