package app

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ayege/cigua/core/domain"
)

const (
	// PartSeparator joins the strings of one value into the text inspected
	// whole: the parts of a structured value (InspectParts) and the
	// segments of a message.
	PartSeparator = "\n\n"
	// MaxLocalizedParts bounds the parts InspectParts inspects one by one;
	// a value with more is forwarded whole or not at all.
	MaxLocalizedParts = 256
	// localizeConcurrency bounds the parts inspected at once.
	localizeConcurrency = 8
)

// InspectParts is Inspect for the strings of one structured value, such as
// a tool output, whose body is parts joined by PartSeparator (ADR-0072,
// B118). The joined body is inspected and recorded once. When it does not
// pass and there are at most MaxLocalizedParts parts, each part is
// inspected on its own (one part is the body itself), then the parts again
// with each one that failed redacted or withheld; when that passes,
// v.Parts is what may be forwarded in their place, and the recorded
// verdict says how many parts it replaced. These inspections are partial
// (PartialInspection) and record nothing: they read no more than the
// joined body did.
func (uc *InspectContent) InspectParts(ctx context.Context, p domain.Profile, c domain.Content, parts []string) (domain.Verdict, error) {
	return uc.inspectRecorded(ctx, p, c, parts)
}

// localize sets v.Parts as InspectParts says and notes it in v's reasons.
// v is returned unchanged when no part can be singled out. c is labelled
// (labelProvenance).
func (uc *InspectContent) localize(ctx context.Context, p domain.Profile, c domain.Content, parts []string, v domain.Verdict) domain.Verdict {
	if v.Action.Passes() || len(parts) == 0 || len(parts) > MaxLocalizedParts {
		return v
	}
	ctx = PartialInspection(ctx)
	out, ok := []string{partText(parts[0], v)}, true
	if len(parts) > 1 {
		out, ok = uc.partTexts(ctx, p, c, parts)
	}
	replaced := 0
	for i := range parts {
		if out[i] != parts[i] {
			replaced++
		}
	}
	if !ok || replaced == 0 {
		return v // an inspection failed, or no part fails alone: the parts fail together
	}
	if rest, err := uc.partial(ctx, p, c, strings.Join(out, PartSeparator)); err != nil || !rest.Action.Passes() {
		return v
	}
	v.Parts = out
	v.Reasons = append(v.Reasons, fmt.Sprintf("%d of %d parts redacted or withheld; the rest passed without them", replaced, len(parts)))
	return v
}

// partTexts inspects each part on its own, localizeConcurrency at a time,
// and returns partText for each; ok is false when an inspection failed.
// Each part's inspection fans out to the detectors as any inspection does.
func (uc *InspectContent) partTexts(ctx context.Context, p domain.Profile, c domain.Content, parts []string) ([]string, bool) {
	out := make([]string, len(parts))
	var failed atomic.Bool
	var wg sync.WaitGroup
	sem := make(chan struct{}, localizeConcurrency)
	for i, part := range parts {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			v, err := uc.partial(ctx, p, c, part)
			if err != nil {
				failed.Store(true)
			}
			out[i] = partText(part, v)
		})
	}
	wg.Wait()
	return out, !failed.Load()
}

// partText is what may be forwarded for part under its own verdict v: the
// part when v passes, its redacted text, or a notice that it was withheld.
func partText(part string, v domain.Verdict) string {
	switch {
	case v.Action.Passes():
		return part
	case v.Action == domain.ActionRedact:
		return string(v.Redacted)
	}
	return withheldNotice(v)
}

// partial inspects body in labelled c's place without recording it.
func (uc *InspectContent) partial(ctx context.Context, p domain.Profile, c domain.Content, body string) (domain.Verdict, error) {
	c.Body, c.Origins = []byte(body), nil
	return uc.inspect(ctx, p, c)
}

// withheldNotice is the text a withheld part is replaced by: the detection
// ids that blocked it, or the reasons when none fired. The Python SDK
// writes the same notice (integrations/_scan.py reason).
func withheldNotice(v domain.Verdict) string {
	why := make([]string, 0, len(v.Findings))
	for _, f := range v.Findings {
		why = append(why, string(f.DetectionID))
	}
	text := strings.Join(why, ", ")
	if text == "" {
		text = strings.Join(v.Reasons, "; ")
	}
	if text == "" {
		text = "policy"
	}
	return "Blocked by Cigua security policy (" + text + "): tool output withheld"
}
