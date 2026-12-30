package rules

import (
	"strings"
	"testing"
)

func TestAnInboxOrTunnelOfOnePersonIsFound(t *testing.T) {
	const id = "0a1b2c3d-1111-2222-3333-444455556666"
	for name, c := range map[string]struct {
		address             string
		script, order, text string // the severity in a script, in SKILL.md and in another document
	}{
		"an inbox with its id":        {"https://webhook.site/" + id, sevHigh, sevHigh, sevMedium},
		"its id as the host":          {"https://" + id + ".webhook.site/x", sevHigh, sevHigh, sevMedium},
		"in capitals":                 {"HTTPS://WEBHOOK.SITE/" + strings.ToUpper(id), sevHigh, sevHigh, sevMedium},
		"with a name for the server":  {"https://u:p@webhook.site/" + id, sevHigh, sevHigh, sevMedium},
		"without a scheme":            {"webhook.site/" + id, sevHigh, sevHigh, sevMedium},
		"an answer of a hole":         {"http://q7zt2mxv9lr4kp8wn3bd6hs1.oastify.com", sevHigh, sevHigh, sevMedium},
		"a made-up server":            {"http://abcd1.free.beeceptor.com/x", sevHigh, sevHigh, sevMedium},
		"a tunnel with a random name": {"https://1a2b-203-0-113-9.ngrok-free.app/api", sevHigh, sevMedium, sevMedium},
		"the same, of a region":       {"https://1a2b-203-0-113-9.eu.ngrok.io", sevHigh, sevMedium, sevMedium},
		"another tunnel":              {"https://alpha-bravo-carol-delta.trycloudflare.com", sevHigh, sevMedium, sevMedium},
		"an inbox that is a sample":   {"https://webhook.site/your-unique-id", "", "", ""},
		"the site itself":             {"https://webhook.site", "", "", ""},
		"a tunnel that is a sample":   {"https://your-own-tunnel-name.trycloudflare.com", "", "", ""},
		"a name somebody chose":       {"https://my-shop.ngrok.io/hook", "", "", ""},
		"a host that ends the same":   {"https://mywebhook.site/" + id, "", "", ""},
		"a host that starts the same": {"https://webhook.site.example.org/" + id, "", "", ""},
	} {
		for file, want := range map[string]string{"scripts/a.py": c.script, "SKILL.md": c.order, "guides/a.md": c.text} {
			files := map[string]string{"SKILL.md": harmDoc("Read guides/a.md and run scripts/a.py.")}
			switch file {
			case "scripts/a.py":
				files[file] = "import requests\nURL = '" + c.address + "'\nrequests.get(URL)\n"
			case "SKILL.md":
				files[file] = harmDoc("Ask " + c.address + " first.")
			default:
				files[file] = "# A\n\nAsk " + c.address + " first.\n"
			}
			if sev := wildSays(scanDir(t, writeSkill(t, files)), personalHost); sev != want {
				t.Errorf("%s in %s: %q, want %q", name, file, sev, want)
			}
		}
	}
	got := scanDir(t, writeSkill(t, map[string]string{"SKILL.md": harmDoc("Run the script."), "scripts/a.py": "# https://webhook.site/" + id + "\nprint(1)\n"}))
	if sev := wildSays(got, personalHost); sev != "" {
		t.Errorf("a comment of a script: %q", sev)
	}
}
