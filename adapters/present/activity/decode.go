package activity

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// decisionJSON is the wire form Decision writes, for the fields a reader
// of exported decisions needs: ids, the outcome, the session and its
// origin, the tool call and its flow facts.
type decisionJSON struct {
	ID            string   `json:"id"`
	Time          string   `json:"time"`
	Kind          string   `json:"kind"`
	Action        string   `json:"action"`
	Control       string   `json:"control"`
	RequestID     string   `json:"request_id"`
	Session       string   `json:"session"`
	Agent         string   `json:"agent"`
	Route         string   `json:"route"`
	Direction     string   `json:"direction"`
	Server        string   `json:"server"`
	Tool          string   `json:"tool"`
	Class         string   `json:"class"`
	Provenance    string   `json:"provenance"`
	Untrusted     bool     `json:"untrusted"`
	TaintedArgs   []string `json:"tainted_args"`
	FlowHits      []string `json:"flow_hits"`
	SessionSource string   `json:"session_source"`
	Approval      string   `json:"approval"`
	Detections    []string `json:"detections"`
	Reasons       []string `json:"reasons"`
	Actor         string   `json:"actor"`
	DecidedBy     string   `json:"decided_by"`
}

// DecodeDecision reads one decision as Decision renders it. It keeps the
// fields listed in decisionJSON and drops the rest, so it is for reading
// exported decisions, not for storing them again.
func DecodeDecision(b []byte) (domain.DecisionEvent, error) {
	var j decisionJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return domain.DecisionEvent{}, fmt.Errorf("decision: %w", err)
	}
	if j.ID == "" || j.Kind == "" {
		return domain.DecisionEvent{}, fmt.Errorf("decision: no id or kind")
	}
	action, err := domain.ParseAction(j.Action)
	if err != nil {
		return domain.DecisionEvent{}, fmt.Errorf("decision %s: %w", j.ID, err)
	}
	e := domain.DecisionEvent{ID: j.ID, Kind: domain.DecisionKind(j.Kind), Action: action, Control: j.Control,
		RequestID: j.RequestID, Session: j.Session, Agent: j.Agent, Route: j.Route, Direction: domain.Direction(j.Direction),
		Server: j.Server, Tool: j.Tool, ToolClass: domain.ToolClassName(j.Class), Provenance: j.Provenance, Untrusted: j.Untrusted,
		TaintedArgs: j.TaintedArgs, FlowHits: j.FlowHits, SessionSource: domain.SessionOrigin(j.SessionSource), ApprovalID: j.Approval,
		Reasons: j.Reasons, Actor: j.Actor, DecidedBy: j.DecidedBy}
	if j.Time != "" {
		if e.Time, err = time.Parse(time.RFC3339Nano, j.Time); err != nil {
			return domain.DecisionEvent{}, fmt.Errorf("decision %s: %w", j.ID, err)
		}
	}
	for _, d := range j.Detections {
		e.Detections = append(e.Detections, domain.DetectionID(d))
	}
	return e, nil
}

// MaxLine bounds one JSON line of an export that is read back.
const MaxLine = 4 << 20

// Lines calls each for every non-empty line of JSON lines, with the line's
// number in an error.
func Lines(b []byte, each func([]byte) error) error {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), MaxLine)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := each(line); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
	}
	return sc.Err()
}

// DecodeDecisions reads decisions as JSON lines (cigua decisions --format json).
func DecodeDecisions(b []byte) ([]domain.DecisionEvent, error) {
	var out []domain.DecisionEvent
	err := Lines(b, func(line []byte) error {
		e, err := DecodeDecision(line)
		out = append(out, e)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
