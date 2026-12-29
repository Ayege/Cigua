package guard

import (
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// Who wrote the text of a prompt (ADR-0088). The guard reads it from the
// structure of the request; text whose author the structure does not name is
// reported as domain.OriginUnknown and never as the user's.

// PromptOriginHeader lets the caller say that its prompt holds text the user
// did not write, such as retrieved text pasted into the user message:
// "untrusted" or "unknown". It can only lower the trust in the prompt, so it is
// read from any client.
const PromptOriginHeader = "X-Cigua-Prompt-Origin"

// The values of Meta.PromptOrigin, as app.AttrProvenance spells them.
const (
	promptUntrusted = "untrusted"
	promptUnknown   = "unknown"
)

// PromptOrigin reads the lines of a PromptOriginHeader. A value the guard does
// not know counts as "unknown": the caller said that something is not the
// user's.
func PromptOrigin(lines ...string) string {
	out := ""
	for _, l := range lines {
		for v := range strings.SplitSeq(l, ",") {
			switch v = strings.TrimSpace(v); {
			case v == "":
			case strings.EqualFold(v, promptUntrusted):
				return promptUntrusted
			default:
				out = promptUnknown
			}
		}
	}
	return out
}

// authorless reports a request in which text outside a message with a role has
// no known author: a format without messages, or a body of one that has them
// without any.
func authorless(f Format, root map[string]any) bool {
	switch f {
	case FormatJSON, FormatText, FormatEmbeddings, FormatBedrockInvoke:
		return true
	case FormatCohere:
		return root["messages"] == nil
	}
	return false
}

// roleOrigin is the origin of the text under a message role that is neither the
// developer's nor a tool's.
func roleOrigin(role string) string {
	switch {
	case domain.IsModelRole(role):
		return domain.OriginModel
	case strings.EqualFold(role, "user"), strings.EqualFold(role, "human"):
		return ""
	}
	return domain.OriginUnknown
}

// settingKeys hold settings of model servers whose format the guard reads as
// generic JSON (Ollama's /api/chat), beside structuralKeys.
var settingKeys = map[string]bool{"format": true, "keep_alive": true}

// isSetting reports a setting beside the messages: a constant that says nothing
// of who wrote the prompt.
func isSetting(k, s string) bool { return isConstant(k, s) || settingKeys[k] && isConstant("type", s) }

// nameNoAuthor marks the text of a request read as text: nothing in it names an
// author.
func (p *parsed) nameNoAuthor() {
	if p == nil || p.format != FormatText {
		return
	}
	for i := range p.segments {
		if s := &p.segments[i]; s.dir == domain.DirectionPrompt && s.role == "" && s.origin == "" {
			s.origin = domain.OriginUnknown
		}
	}
}
