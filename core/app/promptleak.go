package app

import (
	"strconv"
	"strings"
	"unicode"

	"github.com/ayege/cigua/core/domain"
)

// IDPromptLeak is the catalog id for system prompt leakage.
const IDPromptLeak domain.DetectionID = "CG-SPL-001"

// DetectorPromptLeak is the built-in system-prompt-leak rule.
const DetectorPromptLeak = "cigua-prompt-leak"

const (
	leakGram  = 32  // comparison unit, in canonical bytes
	leakMin   = 80  // shortest verbatim run reported
	leakLarge = 200 // a run this long is a leak whatever the prompt's size
)

// DetectPromptLeak reports a reply that repeats the request's system prompt
// verbatim (OWASP LLM07). It compares canonical text (lower case, single
// spaces) and measures the longest run of the reply that also occurs in the
// system prompt:
//
//   - 200 characters or more, or 60% of the prompt: score 0.9;
//   - 80 characters or more: score 0.6;
//   - anything shorter is not reported: replies quote short phrases of their
//     instructions all the time.
//
// It is deterministic, linear in the input, and sees only the two texts of
// one exchange. A paraphrased or translated leak needs a model (plugin).
func DetectPromptLeak(response, system string) []domain.Detection {
	sys, resp := canonical(system), canonical(response)
	if len(sys) < leakMin || len(resp) < leakMin {
		return nil
	}
	grams := make(map[string]struct{}, len(sys))
	for i := 0; i+leakGram <= len(sys); i++ {
		grams[sys[i:i+leakGram]] = struct{}{}
	}
	longest, run := 0, 0
	for i := 0; i+leakGram <= len(resp); i++ {
		if _, ok := grams[resp[i:i+leakGram]]; ok {
			run++
			longest = max(longest, run+leakGram-1)
		} else {
			run = 0
		}
	}
	var score float64
	switch {
	case longest >= leakLarge || (longest >= leakMin && longest*10 >= len(sys)*6):
		score = 0.9
	case longest >= leakMin:
		score = 0.6
	default:
		return nil
	}
	// No span and no excerpt: the evidence would be the prompt itself.
	return []domain.Detection{{ID: IDPromptLeak, Score: score, Detector: DetectorPromptLeak,
		Message: "reply repeats " + strconv.Itoa(longest) + " characters of the system prompt verbatim"}}
}

// canonical lower-cases s and collapses every run of white space to one
// space, so reflowed or re-indented text still matches.
func canonical(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	space := true
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !space {
				b.WriteByte(' ')
				space = true
			}
			continue
		}
		space = false
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.TrimSpace(b.String())
}
