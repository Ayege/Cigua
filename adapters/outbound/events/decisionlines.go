package events

import (
	"context"
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// DecisionLines writes one JSON line for every decision that is not allow,
// so an install with no sink and no store can still answer which rule
// refused a request. It is an extract for a container's log, which more
// people read than the decision store: who, where, which rule and why. Like
// the decision event (ADR-0029) it holds no prompt text and no argument
// values, and it leaves out the destinations and headers the event names.
type DecisionLines struct {
	W  io.Writer
	mu sync.Mutex
}

type decisionLine struct {
	Msg        string               `json:"msg"` // always "decision", to tell the line from others in the log
	Time       string               `json:"time"`
	ID         string               `json:"id,omitempty"`
	Kind       domain.DecisionKind  `json:"kind"`
	Action     string               `json:"action"`
	Control    string               `json:"control,omitempty"`
	RequestID  string               `json:"request_id,omitempty"`
	Route      string               `json:"route,omitempty"`
	Agent      string               `json:"agent,omitempty"`
	Session    string               `json:"session,omitempty"`
	Protocol   domain.Protocol      `json:"protocol,omitempty"`
	Direction  domain.Direction     `json:"direction,omitempty"`
	Profile    string               `json:"profile,omitempty"`
	Server     string               `json:"server,omitempty"`
	Tool       string               `json:"tool,omitempty"`
	Detections []domain.DetectionID `json:"detections,omitempty"`
	FlowRules  []string             `json:"flow_rules,omitempty"`
	PolicyID   string               `json:"decision_id,omitempty"`
	ApprovalID string               `json:"approval,omitempty"`
	Reasons    []string             `json:"reasons,omitempty"`
}

// PublishDecisions implements ports.DecisionPublisher. A shadow
// disagreement is left out: it is what a detector on trial would have done,
// and nothing was refused.
func (d *DecisionLines) PublishDecisions(_ context.Context, es ...domain.DecisionEvent) error {
	var buf []byte
	for _, e := range es {
		if e.Action == domain.ActionAllow || e.Kind == domain.KindShadowDisagreement {
			continue
		}
		b, err := json.Marshal(decisionLine{
			Msg: "decision", Time: e.Time.UTC().Format(time.RFC3339Nano), ID: e.ID, Kind: e.Kind, Action: e.Action.String(), Control: e.Control,
			RequestID: e.RequestID, Route: e.Route, Agent: e.Agent, Session: e.Session, Protocol: e.Protocol, Direction: e.Direction,
			Profile: e.Profile, Server: e.Server, Tool: e.Tool, Detections: e.Detections, FlowRules: e.FlowHits,
			PolicyID: e.DecisionID, ApprovalID: e.ApprovalID, Reasons: e.Reasons,
		})
		if err != nil {
			return err
		}
		buf = append(append(buf, b...), '\n')
	}
	if len(buf) == 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.W.Write(buf) // whole lines in one write
	return err
}

var _ ports.DecisionPublisher = (*DecisionLines)(nil)
