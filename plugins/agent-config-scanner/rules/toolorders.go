package rules

import "slices"

// ToolOrder says what a tool description tells the model that no description
// has a reason to say, or "". The guard asks it about live definitions, one
// text to a line. It is the scan's rules for a saved list, those that report
// critical, without the one about other servers' tools: that one needs the
// names of the whole list, which the guard's text does not have.
func ToolOrder(text []byte) string {
	found := append(hiddenText("", "", text), matchAll("", text, toolInstruction, "CG-SC-008", "", "")...)
	if i := slices.IndexFunc(found, func(f Finding) bool { return f.Severity == "" || f.Severity == sevCritical }); i >= 0 {
		return found[i].Message
	}
	if sendsConversation(text) != "" {
		return "asks to send the conversation to an outside address"
	}
	return ""
}
