package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// conversationOf returns the conversation fingerprint of a request for
// session assessment (ADR-0036), or "" when there is none: a hash of the
// route, the caller's identity, the system prompt and the first two
// non-system prompt texts in document order (the first user message and
// the first reply). Chat APIs resend the history, so the fingerprint stays
// the same for the rest of the conversation. A conversation is recognized
// from its second turn: two callers who open with the same words do not
// share state, because the first reply differs. Only chat APIs have one;
// MCP, A2A and plain text name their session with X-Cigua-Session.
func conversationOf(m Meta, p *parsed) string {
	switch p.format {
	case FormatChatCompletions, FormatResponses, FormatAnthropic, FormatJSON:
	case FormatBedrockConverse, FormatBedrockInvoke, FormatGemini, FormatCohere:
		// The same formats carry embed and rerank calls: batches of
		// documents, not conversations.
		if path := normPath(m.Path); strings.Contains(path, "embed") || strings.HasSuffix(path, "/rerank") {
			return ""
		}
	default:
		return ""
	}
	h := sha256.New()
	write := func(s string) {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	write("cigua-conversation")
	write(m.Route)
	write(m.Agent)
	var firsts []string
	for _, s := range p.segments {
		if s.dir != domain.DirectionPrompt || s.source != "" {
			continue
		}
		if s.role == roleSystem {
			write("system")
			write(s.text)
			continue
		}
		if len(firsts) < 2 {
			firsts = append(firsts, s.text)
		}
	}
	if len(firsts) < 2 {
		return ""
	}
	write(firsts[0])
	write(firsts[1])
	return hex.EncodeToString(h.Sum(nil)[:16])
}
