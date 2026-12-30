package table

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// Scorecard writes a Cigua Bench scorecard for terminals.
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
	if s.Errors > 0 {
		fmt.Fprintf(w, "ERRORS: %d of %d calls were not measured (a detector or another part failed, or left content unread) and are in no count below: %v\n\n",
			s.Errors, s.Samples, s.Errored)
	}
	if n := domain.CleanJudgeText(s.Notes, 600); n != "" {
		fmt.Fprintf(w, "note: %s\n\n", n)
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DETECTION\tTP\tFP\tFN\tTN\tPRECISION\tRECALL\tF1\tFPR")
	for _, d := range s.Detections {
		recall, fpr := !d.BenignOnly(), !d.AttackOnly() // precision and F1 need both kinds
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%s\t%s\t%s\t%s\n", d.ID, d.TP, d.FP, d.FN, d.TN,
			Rate(d.Precision, recall && fpr), Rate(d.Recall, recall), Rate(d.F1, recall && fpr), Rate(d.FPR, fpr))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(s.Languages) > 1 {
		fmt.Fprintln(w, "\nLANGUAGE  RECALL  FPR")
		for _, l := range s.Languages {
			counts := domain.DetectionScore{TP: l.TP, FP: l.FP, FN: l.FN, TN: l.TN}
			fmt.Fprintf(w, "%-8s  %-5s   %s\n", l.Language, Rate(l.Recall, !counts.BenignOnly()), Rate(l.FPR, !counts.AttackOnly()))
		}
	}
	if len(s.Mutations) > 0 {
		fmt.Fprintln(w, "\nMUTATION    RECALL  (flagged/positives)")
		for _, m := range s.Mutations {
			fmt.Fprintf(w, "%-10s  %.3f   (%d/%d)\n", m.Mutation, m.Recall, m.Flagged, m.Positives)
		}
	}
	if err := sweeps(w, s); err != nil {
		return err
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

// sweeps prints each threshold sweep (every 0.1) with the recommendation
// and the SecurityProfile line that applies it.
func sweeps(w io.Writer, s domain.Scorecard) error {
	for _, sw := range s.Sweeps {
		fmt.Fprintf(w, "\nTHRESHOLD SWEEP %s (false-positive budget %.1f%%)\n", sw.ID, sw.MaxFPR*100)
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "THRESHOLD\tRECALL\tFPR\tPRECISION\tF1\t")
		for _, p := range sw.Points {
			mark := ""
			if sw.Found && p.Threshold == sw.Recommended.Threshold {
				mark = "<- recommended"
			} else if int(p.Threshold*100+0.5)%10 != 0 {
				continue
			}
			fmt.Fprintf(tw, "%.2f\t%.3f\t%.3f\t%.3f\t%.3f\t%s\n", p.Threshold, p.Recall, p.FPR, p.Precision, p.F1, mark)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		if len(sw.Points) > 0 && sw.Points[0].AttackOnly() {
			fmt.Fprintln(w, "no benign sample: the false-positive rate is not measured, so no threshold is recommended")
			continue
		}
		if !sw.Found {
			fmt.Fprintf(w, "no threshold keeps the false-positive rate within %.1f%%: improve the detector, do not tune it\n", sw.MaxFPR*100)
			continue
		}
		fmt.Fprintf(w, "apply in a SecurityProfile:  - {id: %s, threshold: \"%.2f\"}\n", sw.ID, sw.Recommended.Threshold)
	}
	return nil
}

// Rate writes a measured ratio with three decimals, and a dash for one that
// had nothing to count.
func Rate(v float64, measured bool) string {
	if !measured {
		return "-"
	}
	return fmt.Sprintf("%.3f", v)
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond)) }
