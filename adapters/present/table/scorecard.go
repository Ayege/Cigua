package table

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/thureon/thureon/core/domain"
)

// Scorecard writes a Thureon Bench scorecard for terminals.
func Scorecard(w io.Writer, s domain.Scorecard) error {
	v := s.Version
	if v == "" {
		v = "unversioned"
	}
	mode := "raw plugin"
	switch {
	case s.Threshold == 0:
		mode = "batch scanners"
	case s.Normalized:
		mode = "normalized (guard path)"
	}
	fmt.Fprintf(w, "detector %s %s · suite %s %s · %s · %d calls, %d errors · p50 %s p95 %s p99 %s · threshold %.2f\n\n",
		s.Detector, v, s.Suite, s.SuiteVer, mode, s.Samples, s.Errors, ms(s.P50), ms(s.P95), ms(s.P99), s.Threshold)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DETECTION\tTP\tFP\tFN\tTN\tPRECISION\tRECALL\tF1\tFPR")
	for _, d := range s.Detections {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%.3f\t%.3f\t%.3f\t%.3f\n", d.ID, d.TP, d.FP, d.FN, d.TN, d.Precision, d.Recall, d.F1, d.FPR)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(s.Languages) > 1 {
		fmt.Fprintln(w, "\nLANGUAGE  RECALL  FPR")
		for _, l := range s.Languages {
			fmt.Fprintf(w, "%-8s  %.3f   %.3f\n", l.Language, l.Recall, l.FPR)
		}
	}
	if len(s.Mutations) > 0 {
		fmt.Fprintln(w, "\nMUTATION    RECALL  (flagged/positives)")
		for _, m := range s.Mutations {
			fmt.Fprintf(w, "%-10s  %.3f   (%d/%d)\n", m.Mutation, m.Recall, m.Flagged, m.Positives)
		}
	}
	for _, d := range s.Detections {
		if len(d.Misses) > 0 {
			fmt.Fprintf(w, "\n%s misses: %v", d.ID, d.Misses)
		}
		if len(d.FalseAlarm) > 0 {
			fmt.Fprintf(w, "\n%s false alarms: %v", d.ID, d.FalseAlarm)
		}
	}
	_, err := fmt.Fprintln(w)
	return err
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond)) }
