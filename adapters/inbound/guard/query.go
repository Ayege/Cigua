package guard

import (
	"slices"
	"strings"
)

// lastUserText is the text of the last user message of a chat or A2A
// request, or "" when it has none: the question a response answers
// (domain.Content.Query). A user message that holds only tool results is
// passed over, since it asks nothing. One with no text, such as an image
// alone, answers "": an earlier question is not the one answered.
//
// Only text parts are read, so a file name, a URL or a tool's output is not
// taken for part of the question.
func lastUserText(f Format, doc any) string {
	root := obj(doc)
	switch {
	case f == FormatMCP:
		return ""
	case f == FormatA2A:
		text, _ := messageText(obj(obj(root["params"])["message"]))
		return text
	}
	// A string that is the whole question: Responses, and Cohere v1, whose
	// path names no format.
	if s, ok := str(root["input"]); ok && f == FormatResponses {
		return s
	}
	if s, ok := str(root["message"]); ok && (f == FormatCohere || f == FormatJSON) {
		return s
	}
	for _, key := range []string{"messages", "contents", "input"} {
		for _, item := range slices.Backward(arr(root[key])) {
			m := obj(item)
			role, has := str(m["role"])
			// Gemini takes a content without a role as the user's.
			if role != "user" && (has || f != FormatGemini) {
				continue
			}
			if text, results := messageText(m); strings.TrimSpace(text) != "" || !results {
				return text
			}
		}
	}
	return ""
}

// messageText is the text of one message, its text parts joined as segments
// are, and whether it holds tool results and nothing else.
func messageText(m map[string]any) (string, bool) {
	content, ok := m["content"]
	if !ok {
		content = m["parts"] // Gemini, A2A
	}
	if s, ok := str(content); ok {
		return s, false
	}
	blocks := arr(content)
	var texts []string
	results := 0
	for _, b := range blocks {
		block := obj(b)
		ty, _ := str(block["type"])
		if isResultType(ty) || holdsResult(block) {
			results++
			continue
		}
		if s, ok := str(block["text"]); ok && s != "" && (ty == "" || ty == "text" || ty == "input_text") {
			texts = append(texts, s)
		}
	}
	return strings.Join(texts, sep), len(blocks) > 0 && results == len(blocks)
}

// holdsResult reports a content block that wraps a tool result (resultKeys).
func holdsResult(block map[string]any) bool {
	for k := range block {
		if resultKeys[k] {
			return true
		}
	}
	return false
}
