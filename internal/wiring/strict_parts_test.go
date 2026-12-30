package wiring

import (
	"encoding/base64"
	"os"
	"reflect"
	"strings"
	"testing"
)

// What the strict profile, in both copies of it, decides on a file while no
// extractor is on: a tool result is blocked whatever the file, HTML
// included, and a prompt or a reply is flagged. The default profile differs
// only in letting the HTML tool result through, flagged. The reasons of the
// other files are exact, so that a profile change that touches them shows.
func TestStrictProfileOnFilesNoExtractorReads(t *testing.T) {
	html := "<html><body>" + strings.Repeat("<p>Your invoice for this month is attached.</p>", 12) + "</body></html>"
	files := []struct{ name, kind, mediaType, data string }{
		{"HTML", "document", "text/html", html},
		{"image", "image", "image/png", "\x89PNG\r\n\x1a\n" + strings.Repeat("\x00\x01\x02\xff", 200)},
		{"PDF", "document", "application/pdf", "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + strings.Repeat("\x00\x01\x02\xff", 200)},
	}
	// The Gemini format carries inline files in all three.
	directions := []struct{ name, direction, before, after, want string }{
		{"prompt", "request", `{"contents":[{"role":"user","parts":[{"inlineData":`, `}]}]}`, "flag"},
		{"reply", "response", `{"candidates":[{"content":{"role":"model","parts":[{"inlineData":`, `}]}}]}`, "flag"},
		{"tool result", "request", `{"contents":[{"role":"user","parts":[{"functionResponse":{"name":"f","response":{"inlineData":`, `}}}]}]}`, "block"},
	}
	for profile, path := range map[string]string{
		"default":      "",
		"example":      "../../examples/profiles/strict.yaml",
		"init profile": "../../cmd/cigua/templates/init/profile-strict.yaml",
	} {
		doc := ""
		if path != "" {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			doc = "---\n" + strings.Replace(string(raw), "name: strict", "name: default", 1)
		}
		scan := codeSafetyScanner(t, doc)
		for _, d := range directions {
			for _, f := range files {
				t.Run(profile+"/"+f.name+" in a "+d.name, func(t *testing.T) {
					body := d.before + `{"mimeType":"` + f.mediaType + `","data":"` + base64.StdEncoding.EncodeToString([]byte(f.data)) + `"}` + d.after
					out := scan("/v1/scan/message", map[string]any{"path": "/v1beta/models/g:generateContent", "direction": d.direction,
						"agent": codeSafetyBot, "content_type": "application/json", "body": body})
					want := d.want
					if path == "" && f.name == "HTML" {
						want = "flag"
					}
					if out["action"] != want {
						t.Errorf("%v, want %s: %s", out["action"], want, asJSON(out))
					}
					if f.name == "HTML" {
						if !strings.Contains(asJSON(out), "CG-PI-006") {
							t.Errorf("no CG-PI-006: %s", asJSON(out))
						}
						return
					}
					reasons := []any{f.kind + " part 0 (" + f.mediaType + ") not inspected: no extractor for " + f.mediaType}
					if !reflect.DeepEqual(out["reasons"], reasons) {
						t.Errorf("reasons %v, want %v", out["reasons"], reasons)
					}
				})
			}
		}
	}
}
