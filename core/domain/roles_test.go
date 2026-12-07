package domain

import "testing"

// TestIsModelRole: the roles model-written history carries across APIs, in
// any case (B205: one definition for the guard adapter and the core).
func TestIsModelRole(t *testing.T) {
	for role, want := range map[string]bool{
		"assistant": true, "Assistant": true, "model": true, "MODEL": true, "chatbot": true, "Chatbot": true,
		"user": false, "system": false, "developer": false, "tool": false, "function": false, "": false,
		"assistants": false, " assistant": false, "human": false,
	} {
		if got := IsModelRole(role); got != want {
			t.Errorf("IsModelRole(%q) = %v, want %v", role, got, want)
		}
	}
}
