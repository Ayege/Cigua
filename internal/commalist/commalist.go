// Package commalist parses the comma-separated lists that flags and
// environment variables carry ("a, b,,c").
package commalist

import "strings"

// Split splits s on commas, trims the spaces around each element and drops
// empty ones. It returns nil when no element is left.
func Split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
