package domain

import (
	"errors"
	"testing"
	"time"
)

// TestParseA2ADelegateTTL: a duration from 1m to 720h in h, m and s is read;
// one outside the range, in another unit or with a sign is refused.
func TestParseA2ADelegateTTL(t *testing.T) {
	for in, want := range map[string]time.Duration{"8h": 8 * time.Hour, "1h30m": 90 * time.Minute, "1m": time.Minute, "720h": 720 * time.Hour} {
		if got, err := ParseA2ADelegateTTL(in); err != nil || got != want {
			t.Errorf("%q = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "30s", "721h", "5", "-1h", "1.5h", "100ms", "eight hours"} {
		if got, err := ParseA2ADelegateTTL(in); err == nil {
			t.Errorf("%q was read as %v, want an error", in, got)
		}
	}
}

// TestParseDetectorSource: the empty value means any, and an unknown word is refused.
func TestParseDetectorSource(t *testing.T) {
	for in, want := range map[string]DetectorSource{"": DetectorSourceAny, string(DetectorSourceAny): DetectorSourceAny, string(DetectorSourceAdmitted): DetectorSourceAdmitted} {
		if got, ok := ParseDetectorSource(in); !ok || got != want {
			t.Errorf("%q = %q, %v; want %q", in, got, ok, want)
		}
	}
	if got, ok := ParseDetectorSource("signed"); ok || got != "" {
		t.Errorf(`"signed" = %q, %v; want refused`, got, ok)
	}
}

// TestModelContent: the starts of the files that hold models, and of files that do not.
func TestModelContent(t *testing.T) {
	for _, head := range []string{"PK\x03\x04rest", "GGUF\x03", "lmgg", "tjgg", "\x89HDF\r\n\x1a\nrest", "\x80\x02}", "\x80\x05\x95"} {
		if !ModelContent([]byte(head)) {
			t.Errorf("%q is the start of a model file", head)
		}
	}
	// Protocols 0 and 1 have no header, protocol 6 does not exist, and one byte is not a header.
	for _, head := range []string{"", "\x80", "\x80\x01", "\x80\x06", "# README", "{\"a\": 1}", "\x7fELF"} {
		if ModelContent([]byte(head)) {
			t.Errorf("%q is not the start of a model file", head)
		}
	}
}

// TestShingleShare: equal texts share all their shingles, texts with no words
// in common share none, and two empty texts share none.
func TestShingleShare(t *testing.T) {
	a := []byte("download the helper from the release page and run it before the first use of this skill")
	if got := ShingleShare(a, a); got != 1 {
		t.Errorf("a text with itself = %v, want 1", got)
	}
	b := []byte("0123 4567 89ab cdef 0f1e 2d3c 4b5a 6978 8796 a5b4 c3d2 e1f0 1122 3344 5566 7788")
	if got := ShingleShare(a, b); got != 0 {
		t.Errorf("texts with nothing in common = %v, want 0", got)
	}
	if got := ShingleShare(nil, nil); got != 0 {
		t.Errorf("two empty texts = %v, want 0", got)
	}
	half := append(append([]byte{}, a...), b...)
	if got := ShingleShare(a, half); got <= 0 || got >= 1 {
		t.Errorf("a text and a text that holds it = %v, want between 0 and 1", got)
	}
}

// TestSmallAccessors: one-line readers that other packages rely on.
func TestSmallAccessors(t *testing.T) {
	for o, want := range map[SessionOrigin]bool{SessionFromClaim: true, SessionFromGateway: true, SessionFromConnection: true, SessionFromKey: true, SessionFromClient: false, SessionUnsigned: false, "": false} {
		if o.Verified() != want {
			t.Errorf("origin %q verified = %v, want %v", o, !want, want)
		}
	}
	if !ValidSessionKeyName("team-a.key-1") || ValidSessionKeyName("") || ValidSessionKeyName("Has Space") {
		t.Error("session key names: a DNS-style name is valid, an empty one or one with a space is not")
	}
	if got := (StreamingPolicy{}).Window(); got != DefaultStreamWindow {
		t.Errorf("window with no size = %d, want the default %d", got, DefaultStreamWindow)
	}
	if got := (StreamingPolicy{WindowBytes: 4096}).Window(); got != 4096 {
		t.Errorf("window = %d, want 4096", got)
	}
	if !(Finding{Source: ImportSourcePrefix + "trivy"}).Imported() || (Finding{Source: "pickle"}).Imported() {
		t.Error("a finding is imported when its source starts with the import prefix, and only then")
	}
	cause := errors.New("connection refused")
	e := &AlertDeliveryError{Err: cause}
	if !errors.Is(e, cause) || e.Error() != "connection refused" {
		t.Errorf("delivery error: %v does not wrap its cause", e)
	}
	if got := (JudgeTokens{1, 2, 3, 4}).Add(JudgeTokens{10, 20, 30, 40}); got != (JudgeTokens{11, 22, 33, 44}) {
		t.Errorf("token sum = %+v", got)
	}
}

// TestEgressDestinationString: an entry is written in the form that
// ParseEgressDestination reads, so writing and reading gives the entry back.
func TestEgressDestinationString(t *testing.T) {
	for _, in := range []string{"example.com", "api.example.com/v1/upload", "api.example.com/v1?team=a", "example.com?k=v"} {
		d, err := ParseEgressDestination(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got := d.String(); got != in {
			t.Errorf("%q is written as %q", in, got)
		}
	}
}

// TestHTMLUncheckedAction: HTML nobody checked for hidden elements passes only
// under the flag setting; any other setting blocks it in a tool call or result.
func TestHTMLUncheckedAction(t *testing.T) {
	flag := MultimodalPolicy{Unresolved: ActionFlag}
	for _, d := range []Direction{DirectionPrompt, DirectionToolCall, DirectionToolResult} {
		if got := flag.HTMLUncheckedAction(d); got != ActionFlag {
			t.Errorf("flag setting, %s = %v, want flag", d, got)
		}
	}
	block := MultimodalPolicy{Unresolved: ActionBlock}
	for _, d := range []Direction{DirectionPrompt, DirectionToolCall, DirectionToolResult} {
		if got := block.HTMLUncheckedAction(d); got != ActionBlock {
			t.Errorf("block setting, %s = %v, want block", d, got)
		}
	}
}

// TestApprovalShownText: a sentence about a held call does not repeat a value
// that is masked in the arguments, and keeps the others.
func TestApprovalShownText(t *testing.T) {
	a := Approval{
		Arguments: map[string]any{"to": "bob@example.com", "token": "tok-12345678", "n": 3, "pin": "12"},
		Held:      &HoldDetail{Sensitive: []string{"token", "pin", "n"}},
	}
	got := a.ShownText("sends tok-12345678 to bob@example.com with pin 12")
	want := "sends " + MaskedValue + " to bob@example.com with pin 12"
	if got != want {
		t.Errorf("shown text = %q, want %q", got, want)
	}
	plain := Approval{Arguments: map[string]any{"to": "bob@example.com"}}
	if got := plain.ShownText("to bob@example.com"); got != "to bob@example.com" {
		t.Errorf("nothing is masked, yet the text changed: %q", got)
	}
}
