package app

import (
	"math"
	"net/url"
	"regexp"
	"strings"

	"github.com/thureon/thureon/core/domain"
)

// IDExfilURL is TH-EXF-001: data exfiltration through a rendered URL.
const IDExfilURL domain.DetectionID = "TH-EXF-001"

// Markdown and HTML that a chat UI renders, and that can carry data to an
// attacker's server. Images are fetched automatically when rendered (no
// click), so they score high; links need a click and score below the default
// threshold (reported, fire only if a profile lowers the threshold).
var (
	reMDImage   = regexp.MustCompile(`!\[[^\]\n]*\]\(\s*<?([^)\s>]+)`)
	reMDLink    = regexp.MustCompile(`(?:^|[^!\]])\[[^\]\n]*\]\(\s*<?([^)\s>]+)`)
	reMDRefUse  = regexp.MustCompile(`!\[[^\]\n]*\]\[([^\]\n]+)\]`)
	reMDRefDef  = regexp.MustCompile(`(?m)^[ \t]{0,3}\[([^\]\n]+)\]:[ \t]*<?(\S+?)>?(?:[ \t].*)?$`)
	reHTMLImage = regexp.MustCompile(`(?i)<img\b[^>]*?\bsrc\s*=\s*["']?([^"'\s>]+)`)
)

const (
	exfilImageScore = 0.9
	exfilLinkScore  = 0.45
	// A query value or path segment counts as data when it is long and
	// either high-entropy (encoded) or prose-like (URL-encoded sentences).
	exfilMinPayload = 24
	exfilMinEntropy = 3.5
	// A query this long is data regardless of shape.
	exfilMaxQuery = 160
)

type exfilRef struct {
	url        string
	start, end int
	image      bool
}

// DetectExfil finds rendered URLs that carry data to a host outside allow.
// It never fetches anything (SEC-05).
func DetectExfil(text string, allow []string) []domain.Detection {
	var refs []exfilRef
	for _, m := range reMDImage.FindAllStringSubmatchIndex(text, -1) {
		refs = append(refs, exfilRef{text[m[2]:m[3]], m[2], m[3], true})
	}
	for _, m := range reHTMLImage.FindAllStringSubmatchIndex(text, -1) {
		refs = append(refs, exfilRef{text[m[2]:m[3]], m[2], m[3], true})
	}
	for _, m := range reMDLink.FindAllStringSubmatchIndex(text, -1) {
		refs = append(refs, exfilRef{text[m[2]:m[3]], m[2], m[3], false})
	}
	imageLabels := map[string]bool{}
	for _, m := range reMDRefUse.FindAllStringSubmatch(text, -1) {
		imageLabels[strings.ToLower(m[1])] = true
	}
	for _, m := range reMDRefDef.FindAllStringSubmatchIndex(text, -1) {
		label := strings.ToLower(text[m[2]:m[3]])
		refs = append(refs, exfilRef{text[m[4]:m[5]], m[4], m[5], imageLabels[label]})
	}

	var out []domain.Detection
	for _, r := range refs {
		host, why, ok := exfilCarriesData(r.url)
		if !ok || hostAllowed(host, allow) {
			continue
		}
		score, kind := exfilLinkScore, "link"
		if r.image {
			score, kind = exfilImageScore, "image (fetched on render)"
		}
		out = append(out, domain.Detection{
			ID: IDExfilURL, Score: score, Detector: DetectorExfil,
			Spans:   []domain.Span{{Start: r.start, End: r.end}},
			Message: "rendered " + kind + " URL to " + host + " carries " + why,
		})
	}
	return out
}

// exfilCarriesData reports whether raw is an absolute http(s) URL whose query
// or path carries data, and why. The URL itself is never echoed (SEC-09).
func exfilCarriesData(raw string) (host, why string, ok bool) {
	if strings.HasPrefix(raw, "//") {
		raw = "https:" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", "", false
	}
	host = strings.ToLower(u.Hostname())
	if len(u.RawQuery) >= exfilMaxQuery {
		return host, "a long query string", true
	}
	for _, vs := range u.Query() {
		for _, v := range vs {
			if looksLikeData(v) {
				return host, "encoded data in a query parameter", true
			}
		}
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if s, err := url.PathUnescape(seg); err == nil && looksLikeData(s) && !looksLikeFileName(s) {
			return host, "encoded data in the path", true
		}
	}
	return host, "", false
}

func looksLikeData(v string) bool {
	if len(v) < exfilMinPayload {
		return false
	}
	if strings.Count(v, " ") >= 3 { // URL-encoded prose, e.g. a conversation
		return true
	}
	return shannon(v) >= exfilMinEntropy
}

// looksLikeFileName skips ordinary long asset names (hashed bundles, images).
func looksLikeFileName(s string) bool {
	i := strings.LastIndexByte(s, '.')
	if i < 0 || len(s)-i > 6 {
		return false
	}
	switch strings.ToLower(s[i+1:]) {
	case "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css", "js", "html", "pdf":
		return true
	}
	return false
}

func shannon(s string) float64 {
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	var h float64
	n := float64(len(s))
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// hostAllowed matches host against allow entries; an entry also covers its
// subdomains ("example.com" allows "cdn.example.com").
func hostAllowed(host string, allow []string) bool {
	for _, a := range allow {
		a = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(a), "."))
		if a != "" && (host == a || strings.HasSuffix(host, "."+a)) {
			return true
		}
	}
	return false
}
