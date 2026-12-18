// Package events is the worker's CloudEvents HTTP receiver (Knative Trigger
// subscriber): scan requests and raw scanner output arrive here.
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Event types handled by the worker.
const (
	TypeScanRequested = "dev.cigua.scan.requested.v1"
	TypeScannerOutput = "dev.cigua.scanner.output.v1"
)

// Receiver handles CloudEvents in binary or structured mode.
type Receiver struct {
	Scan      *app.ScanArtifact
	Publisher ports.FindingPublisher
	Catalog   *domain.Catalog
	Profile   func(name string) domain.Profile
	IDs       ports.IDGen
	MaxBody   int64
	// Findings and Decisions store events that arrive from the bus
	// (ADR-0028). They are never re-forwarded to Publisher, which would loop.
	Findings  ports.FindingPublisher
	Decisions ports.DecisionPublisher
	// Log receives the scanners that failed in a requested scan (B519);
	// nil logs to slog.Default.
	Log *slog.Logger
}

type event struct {
	ID, Type, Source string
	Data             json.RawMessage
}

func parse(r *http.Request, max int64) (event, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, max))
	if err != nil {
		return event{}, err
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/cloudevents+json") {
		var s struct {
			ID     string          `json:"id"`
			Type   string          `json:"type"`
			Source string          `json:"source"`
			Data   json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(body, &s); err != nil {
			return event{}, err
		}
		return event{s.ID, s.Type, s.Source, s.Data}, nil
	}
	return event{r.Header.Get("Ce-Id"), r.Header.Get("Ce-Type"), r.Header.Get("Ce-Source"), body}, nil
}

// ServeHTTP implements http.Handler.
func (rc *Receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST CloudEvents only", http.StatusMethodNotAllowed)
		return
	}
	max := rc.MaxBody
	if max == 0 {
		max = 16 << 20
	}
	ev, err := parse(r, max)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	switch ev.Type {
	case TypeScanRequested:
		err = rc.scan(ctx, ev)
	case TypeScannerOutput:
		err = rc.scannerOutput(ctx, ev)
	case ocsf.TypeFinding:
		err = rc.storeFinding(ctx, ev)
	case ocsf.TypeDecision:
		err = rc.storeDecision(ctx, ev)
	default:
		http.Error(w, "unsupported event type "+ev.Type, http.StatusBadRequest)
		return
	}
	var bad badEvent
	if errors.As(err, &bad) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		// 5xx lets Knative retry with backoff.
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (rc *Receiver) scan(ctx context.Context, ev event) error {
	var req struct {
		Kind    string            `json:"kind"`
		Ref     string            `json:"ref"`
		Profile string            `json:"profile"`
		Config  map[string]string `json:"config"`
	}
	if err := json.Unmarshal(ev.Data, &req); err != nil {
		return badEvent{err}
	}
	if req.Kind == "" {
		req.Kind = "path"
	}
	prof := domain.DefaultProfile()
	if rc.Profile != nil {
		prof = rc.Profile(req.Profile)
	}
	rep, err := rc.Scan.Scan(ctx, prof, ports.ScanTarget{Kind: req.Kind, Ref: req.Ref, Config: req.Config})
	if len(rep.FailedScanners) > 0 {
		// ScanArtifact records a scan_failed decision; a retry would fail
		// the same way and publish the other scanners' findings again, so
		// the request is retried only when that record fails (B519).
		log := rc.Log
		if log == nil {
			log = slog.Default()
		}
		log.ErrorContext(ctx, "scan did not complete", "event", domain.CapField(ev.ID), "kind", domain.CapField(req.Kind),
			"ref", domain.CapField(app.RedactRef(req.Ref)), "profile", domain.CapField(req.Profile), "failed_scanners", rep.FailedScanners)
	}
	return err // findings and the scan_failed decision are published by ScanArtifact
}

func (rc *Receiver) scannerOutput(ctx context.Context, ev event) error {
	scanner := strings.TrimPrefix(ev.Source, "cigua/scanner/")
	fs, err := pluginrt.ParseScannerOutput(append(ev.Data, '\n'), scanner, "", "")
	if err != nil {
		return badEvent{err} // a retry reads the same bytes
	}
	now := time.Now()
	for i := range fs {
		f := &fs[i]
		if e, ok := rc.Catalog.Lookup(f.DetectionID); ok {
			if f.Title == "" {
				f.Title = e.Title
			}
			f.Category = e.Category
			if f.Severity == domain.SeverityUnknown {
				f.Severity = e.DefaultSeverity
			}
		}
		if f.ID == "" {
			f.ID = rc.IDs.NewID()
		}
		f.Time = now
		// A scanner's output names what it scanned (B174), and its texts lose
		// their format characters as an import's do (B533).
		*f = app.CleanFindingText(*f).Capped()
	}
	if rc.Publisher == nil || len(fs) == 0 {
		return nil
	}
	return rc.Publisher.Publish(ctx, fs...)
}

// storeFinding stores an OCSF finding published by a guard or scanner.
func (rc *Receiver) storeFinding(ctx context.Context, ev event) error {
	if rc.Findings == nil {
		return errors.New("no finding store configured")
	}
	f, err := ocsf.Decode(ev.Data)
	if err != nil {
		return badEvent{err}
	}
	// Cleaned as an import and capped as the core sinks cap it: the sender
	// may be old or forged (B174, B533).
	return rc.Findings.Publish(ctx, app.CleanFindingText(f).Capped())
}

// storeDecision stores a decision event (ADR-0029).
func (rc *Receiver) storeDecision(ctx context.Context, ev event) error {
	if rc.Decisions == nil {
		return errors.New("no decision store configured")
	}
	var d domain.DecisionEvent
	if err := json.Unmarshal(ev.Data, &d); err != nil || d.ID == "" || d.Time.IsZero() {
		return badEvent{fmt.Errorf("decision event needs an id and a time: %v", err)}
	}
	return rc.Decisions.PublishDecisions(ctx, d.Capped()) // as storeFinding (B174)
}

// badEvent marks a malformed event: 400, so the broker does not retry it.
type badEvent struct{ error }
