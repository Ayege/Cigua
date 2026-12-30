package detector

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Markup that a browser shows and does not run.
var inertMarkup = []string{
	"<!-- overview -->\n\nThis page is about storage.\n\n<!-- body -->\n", "Before\n<!--\nThe file is generated.\nDo not edit it.\n-->\nAfter",
	`<table style="width: 100%; table-layout: fixed;"><thead><tr><th colspan="2">Name</th></tr></thead></table>`,
	"docker scout cves <image-name>", "kubectl get <form-id> --output=json", `See <a href="https://example.com/a?b=1">the page</a>.`,
	`^(?<pri>[0-9]+) (?<macsrc>[^ ]*) (?<format>[^ ]+)$`, "{{< param \"version\" >}} and x < param",
	`<div class="note"><p align="center"><img src="/images/a.png" alt="A diagram" width="80%"></p></div>`,
}

func TestInertMarkup(t *testing.T) {
	for _, v := range inertMarkup {
		if ids := flagged(t, dirCall, arg("value", v)); len(ids) != 0 {
			t.Errorf("%q: flagged %v", v, ids)
		}
	}
}

func TestMarkupKeepsScript(t *testing.T) {
	for _, v := range []string{
		"<script>alert(1)</script>", "<!-- --><script>x</script>", "<!--><img src=x onerror=x>-->", "<!-- <svg/onload=x> -->", "<!--[if gte IE 4]><p>x</p><![endif]-->",
		`<table style="width: expression(x)">`, `<table style="background:url(javascript:x)">`, `<table onclick="x()">`, `<table background="javascript:x">`,
		`<a href="javascript:alert(1)">x</a>`, `<a href="java&#115;cript:alert(1)">x</a>`, `<a href="/a" onmouseover="x()">x</a>`, `<a href=" javascript:alert(1)">x</a>`,
		`<img src="/a.png" onerror=alert(1)>`, `<img src=x:x onerror=alert(1)>`, `<iframe src="https://example.com"></iframe>`, "text <!-- and what follows", "--><!--", `<img src="https://example.com/a?b=c">`, `<img src="//example.com/a">`, `<svg><animate onbegin=alert(1)>`,
		"< script >alert(1)</ script >", "<<script>alert(1)//<</script>", `<image-name onclick=alert(1)>`, `<x-form style="behavior:url(x)">`,
		`<p title="<!--"><script>alert(1)</script><p title="-->">`, `%3Cscript%3Ealert(1)%3C/script%3E`, `<p title="%22%3E%3Cscript%3Ealert(1)%3C/script%3E">`,
		`<base href="https://example.com/">`, `<link rel="stylesheet" href="https://example.com/a.css">`, `<object type="text/html" data="https://example.com"></object>`,
	} {
		if ids := flagged(t, dirCall, arg("value", v)); !slices.Contains(ids, "CG-CODE-001") {
			t.Errorf("%q: %v, want CG-CODE-001", v, ids)
		}
	}
}

func TestMarkupIsLinear(t *testing.T) {
	for _, unit := range []string{"<!--", "-->", "<", "< ", "<a ", `<a href="`, `<a class="x">`, "</p>", "<p style='", "<(?<a>", "<!-- a -->", `<a a="`, "</"} {
		took := func(n int) time.Duration {
			v := strings.Repeat(unit, n/len(unit))
			best := time.Hour
			for range 3 {
				start := time.Now()
				markupRest(v)
				best = min(best, time.Since(start))
			}
			return best
		}
		small, large := took(1<<14), took(1<<17)
		if large > 32*small+20*time.Millisecond {
			t.Errorf("%q: %v for 16 KiB, %v for 128 KiB", unit, small, large)
		}
	}
}

// An element that runs a script stays whatever markup stands before it.
func FuzzMarkup(f *testing.F) {
	for _, v := range inertMarkup {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		for _, attack := range []string{"<script>x</script>", "<img src=x onerror=x>"} {
			if rest := markupRest(v + attack); !strings.HasSuffix(rest, attack) {
				t.Errorf("%q takes %q out of the value: %q", v, attack, rest)
			}
		}
	})
}
