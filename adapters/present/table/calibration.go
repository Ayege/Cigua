package table

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Calibration writes a threshold calibration for review (B279): per
// detection id, the threshold the profile applies and the one proposed, with
// recall and false-positive rate at each on the merged sweeps, or why the
// threshold is kept.
func Calibration(w io.Writer, c app.Calibration) error {
	fmt.Fprintf(w, "calibration of profile %s · detector %s · suites %s · false-positive budget %.2g%%\n\n",
		c.Profile, c.Detector, strings.Join(c.Suites, ", "), c.MaxFPR*100)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DETECTION\tTHRESHOLD\tRECALL\tFPR\tPOSITIVES\tNEGATIVES\tKEPT BECAUSE")
	for _, p := range c.Proposals {
		th := fmt.Sprintf("%.2f", p.From)
		if p.Changed() {
			th += fmt.Sprintf(" -> %.2f", p.To)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\n", p.ID, th,
			moved(p, func(s domain.DetectionScore) float64 { return s.Recall }),
			moved(p, func(s domain.DetectionScore) float64 { return s.FPR }),
			p.Positives, p.Negatives, p.Kept)
	}
	return tw.Flush()
}

// moved is a metric at the current threshold and, when the threshold moves,
// at the proposed one; "-" where the sweep has no point.
func moved(p app.ThresholdProposal, metric func(domain.DetectionScore) float64) string {
	s := "-"
	if p.Current != nil {
		s = fmt.Sprintf("%.3f", metric(p.Current.DetectionScore))
	}
	if p.Changed() {
		s += fmt.Sprintf(" -> %.3f", metric(p.Proposed.DetectionScore))
	}
	return s
}
