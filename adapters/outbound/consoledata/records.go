package consoledata

import (
	"context"
	"errors"
	"fmt"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/adapters/present/ocsf"
)

// Records implements console.Data: the findings and the decisions of the
// time range from the store's exports, and the approvals from the guard.
// Each read is bounded by console.MaxDownload; a read that reaches the
// bound, or a source that fails, is named in Warnings, and the graph is
// built from the rest.
func (s *Source) Records(ctx context.Context, since string) (console.Records, error) {
	if s.Store == nil {
		return console.Records{}, console.ErrNotConfigured
	}
	c := s.get("records:"+since, func() (any, []string) {
		var rec console.Records
		export := func(coll, query, format string, each func([]byte) error) {
			b, _, err := s.Store.Export(ctx, scanapi.Search{Collection: coll, Query: query, Format: format, Limit: console.MaxDownload})
			n := 0
			if err == nil {
				err = activity.Lines(b, func(line []byte) error { n++; return each(line) })
			}
			switch {
			case err != nil:
				rec.Warnings = append(rec.Warnings, coll+" ("+query+"): "+err.Error())
			case n >= console.MaxDownload:
				rec.Warnings = append(rec.Warnings, fmt.Sprintf("%s (%s): more than %d records match; the rest were not read. Choose a shorter time range.", coll, query, console.MaxDownload))
			}
		}
		export("findings", "since:"+since, "ocsf", func(line []byte) error {
			f, err := ocsf.Decode(line)
			if err == nil {
				rec.Findings = append(rec.Findings, f)
			}
			return err
		})
		decision := func(line []byte) error {
			e, err := activity.DecodeDecision(line)
			if err == nil {
				rec.Decisions = append(rec.Decisions, e)
			}
			return err
		}
		export("decisions", "kind:tool_call since:"+since, "json", decision)
		export("decisions", "kind:inspection since:"+since, "json", decision)
		switch as, err := s.Approvals(ctx); {
		case errors.Is(err, console.ErrNotConfigured):
			// Without the guard's Scan API a held call has no approval to
			// show: the graph says so on the call, not as a failure.
		case err != nil:
			rec.Warnings = append(rec.Warnings, "approvals: "+err.Error())
		default:
			rec.Approvals = as
		}
		return rec, nil
	})
	rec, _ := c.v.(console.Records)
	return rec, nil
}
