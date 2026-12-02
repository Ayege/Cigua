// Package table renders findings for terminals.
package table

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/thureon/thureon/core/domain"
)

// Findings writes an aligned table of findings.
func Findings(w io.Writer, fs []domain.Finding) error {
	if len(fs) == 0 {
		_, err := fmt.Fprintln(w, "No findings.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tDETECTION\tLOCATION\tSOURCE\tMESSAGE")
	for _, f := range fs {
		loc := f.Resource.Location
		if f.Resource.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Resource.Line)
		}
		msg := f.Message
		if msg == "" {
			msg = f.Title
		}
		if len(msg) > 100 {
			msg = msg[:97] + "..."
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.Severity, f.DetectionID, loc, f.Source, msg)
	}
	return tw.Flush()
}
