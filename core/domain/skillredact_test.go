package domain

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

// Ordinary code and prose hold no token that looks random: nothing in them
// is redacted. Each line is a form that a rule by length or by character
// set alone would take out.
func TestHighEntropySpansLeavesOrdinaryCodeAndProse(t *testing.T) {
	text := strings.Join([]string{
		"# Weather skill\nUse the script to fetch the forecast for a city, then summarise it for the user.",
		"#!/bin/sh\nset -eu\ncurl -fsS \"https://api.example.com/v1/forecast?city=$1&units=metric\" | jq '.daily[0]'",
		"def get_user_account_settings_by_id(account_id: int) -> dict:\n    return self.client.fetchUserAccountSettingsFromTheRemoteService(account_id)",
		"import { createApplicationContextProvider } from './components/ApplicationContextProvider2/index'",
		"pip install --require-hashes -r requirements.txt  # numpy==2.1.3 --hash=sha256:aaf0a6d8cd62bf8e0e0d4b2a0c8f0a5a3a8f4a3f0d5d4a0f3b3e4f5a6b7c8d9e",
		`"integrity": "sha512-Oo+0REFV59/rz3gfJNKQiBlwfHaSESl1pcGyABQsnnIfWOFt6JNj5gCog2U6MLZ6qucdD3t1zCwf2a5Z8b6DYQ=="`,
		"docs/adr/0038-api-versions-and-compatibility.md and /sessions/2026-12-04-hardening-review",
		"usr/local/lib/python3/site-packages/requests/adapters and bartowski/DeepSeek-V4-Flash-0731-GGUF",
		"uuid 123e4567-e89b-12d3-a456-426614174000, port 8080, version 1.24.3, 00000000000000000000000000000000",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ==================== --------------------------------",
		"ThisIsAVeryLongCamelCaseIdentifierWithoutAnyDigits and THIS_IS_A_LONG_CONSTANT_NAME_WITH_WORDS",
		"$ANTHROPIC_API_KEY ${GITHUB_TOKEN} os.environ[\"OPENAI_API_KEY\"] process.env.SLACK_BOT_TOKEN",
	}, "\n")
	if got := HighEntropySpans([]byte(text)); len(got) != 0 {
		for _, s := range got {
			t.Errorf("redacted %q", text[s.Start:s.End])
		}
	}
	out, n := RedactSecrets([]byte(text), nil)
	if n != 0 || string(out) != text {
		t.Errorf("%d values redacted from ordinary text", n)
	}
}

// A token that looks random is found, in every character set that keys use,
// alone on a line and inside code.
func TestHighEntropySpansFindsTokensThatLookRandom(t *testing.T) {
	for name, token := range map[string]string{
		"letters and digits in both cases, 32": "4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0",
		"letters and digits in both cases, 24": "Zr8TbW1xYc7NdLm3PsVh6GuJ",
		"lower case and digits, 32":            "k3j9x7q2m5n8v1c4z6b0p9w3r7t5y2h8",
		"hex, 32":                              "9f86d081884c7d659a2feaa0c55ad015",
		"hex, 64":                              "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"base64 with a slash and a plus, 40":   "wJalrXUtnFEMI/K7MDENG+bPxRfiCYzK9q2Lm4Ad",
		"base64url of 32 bytes":                "YwNIk_Bn4Hf8z6pfgmwfSaLewkUAucM_BwI6X4_iiPA",
		"a prefix of the service's own":        "acme_live_4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0",
	} {
		for _, text := range []string{token, "KEY = '" + token + "'\n", "curl -H \"X-Auth: " + token + "\" https://example.com"} {
			out, n := RedactSecrets([]byte(text), nil)
			if n == 0 || bytes.Contains(out, []byte(token)) || !bytes.Contains(out, []byte(RedactMark)) {
				t.Errorf("%s: %q is sent as %q", name, text, out)
			}
			if len(out) > len(text) {
				t.Errorf("%s: the redacted text is longer than the text", name)
			}
		}
	}
}

// What the entropy rule does not find, so that nobody reads it as more than
// it is: a secret in words, one that is short, one split over strings, and
// one in a digest's own form after the digest's name.
func TestHighEntropySpansDoesNotFindWhatItSaysItDoesNot(t *testing.T) {
	for name, text := range map[string]string{
		"a password in words":          `password is correct horse battery staple`,
		"a short token":                "tok_4f9Q2kZr8TbW1x",
		"a key split over two strings": `key = "4f9Q2kZr8TbW" + "1xYc7NdLm3Ps"`,
		"a key split over lines":       "4f9Q2kZr8TbW1xYc\n7NdLm3PsVh6GuJa0",
		"32 hex digits after md5=":     "md5=9f86d081884c7d659a2feaa0c55ad015",
		"64 hex digits after sha256:":  "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
	} {
		if _, n := RedactSecrets([]byte(text), nil); n != 0 {
			t.Errorf("%s is found now: say so where the gaps are listed", name)
		}
	}
}

// A digest is left in the text only in its hash's own form: the name as a
// whole word, and a value of that hash's length. A key that is only written
// after a digest's name, or after a name that ends in one, is taken out. So
// are a go.sum hash and a pinned commit outside their own lines' form.
func TestOnlyADigestInItsOwnFormIsLeft(t *testing.T) {
	const (
		hex40 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
		hex64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
		key40 = "4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0Zr8TbW1x"
		sum43 = "Xr8TbW1xYc7NdLm3PsVh6GuJa0Zr8TbW1x4f9Q2kZr+"
	)
	for name, text := range map[string]string{
		"a key after md5=":                       "md5=" + key40,
		"a key after sha256: at another length":  "sha256:" + key40,
		"a key after md5-":                       "token: md5-" + key40,
		"a name that ends in a digest's":         "HMAC_SHA256=" + hex64,
		"a name that ends in a digest's, sha1":   "MY_SHA1=" + hex40,
		"a name with a dash before the digest's": "x-sha256=" + hex64,
		"a digest's value with more after it":    "sha256:" + hex64 + "0a",
		"h1: with no padding after it":           "h1:" + sum43 + " ",
		"h1 after a longer name":                 "auth1:" + sum43 + "=",
		"a commit after @ on another line":       "pip install git+https://example.com/x/y@" + hex40,
		"a key after @ on a uses line":           "uses: owner/action@" + key40,
	} {
		if out, n := RedactSecrets([]byte(text), nil); n != 1 || bytes.Contains(out, []byte(key40)) || bytes.Contains(out, []byte(hex40)) || bytes.Contains(out, []byte(sum43)) {
			t.Errorf("%s: %q is sent as %q", name, text, out)
		}
	}
	for name, text := range map[string]string{
		"a script pinned by sha384":       `integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"`,
		"an image pinned by sha256":       "image: ghcr.io/example/app@sha256:" + hex64,
		"a checksum in YAML, quoted":      `sha256: "` + hex64 + `"`,
		"a checksum in upper case":        "SHA1=" + strings.ToUpper(hex40),
		"an md5 of a file":                "md5: " + hex64[:32],
		"a go.sum line":                   "github.com/example/mod v1.2.3 h1:" + sum43 + "=\ngithub.com/example/mod v1.2.3/go.mod h1:" + sum43 + "=",
		"an action pinned by its commit":  "      - uses: actions/checkout@" + hex40 + " # v4.2.2",
		"a quoted action pinned the same": `    uses: "owner/action/path@` + hex40 + `"`,
	} {
		if out, n := RedactSecrets([]byte(text), nil); n != 0 {
			t.Errorf("%s: %q is sent as %q", name, text, out)
		}
	}
}

// The share of random keys that the thresholds find, by length and character
// set: what the comment on the thresholds and the ADR state.
func TestHighEntropySpansFindsTheStatedShareOfRandomKeys(t *testing.T) {
	const (
		lower  = "abcdefghijklmnopqrstuvwxyz"
		upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		digits = "0123456789"
	)
	r := rand.New(rand.NewSource(1)) // #nosec G404 -- test data, not a secret
	for _, c := range []struct {
		name, alphabet string
		n              int
		atLeast        float64
	}{
		{"24 letters and digits in both cases", lower + upper + digits, 24, 0.85},
		{"32 letters and digits in both cases", lower + upper + digits, 32, 0.95},
		{"24 lower-case letters and digits", lower + digits, 24, 0.93},
		{"32 hex digits", "0123456789abcdef", 32, 0.99},
		{"40 of base64", lower + upper + digits + "+/", 40, 0.96},
		{"43 of base64url", lower + upper + digits + "-_", 43, 0.97},
	} {
		const samples = 4000
		found := 0
		for range samples {
			key := make([]byte, c.n)
			for i := range key {
				key[i] = c.alphabet[r.Intn(len(c.alphabet))]
			}
			if out, _ := RedactSecrets(key, nil); string(out) == RedactMark {
				found++
			}
		}
		if share := float64(found) / samples; share < c.atLeast {
			t.Errorf("%s: %.3f of random keys are redacted whole, want at least %.2f", c.name, share, c.atLeast)
		}
	}
}

// RedactSecrets replaces the spans it is given and the tokens it finds,
// counts values that overlap once, ignores a span outside the text, and
// never makes the text longer: a value shorter than the mark becomes stars.
func TestRedactSecretsReplacesCountsAndNeverGrowsTheText(t *testing.T) {
	text := []byte(`url = "postgres://app:pw1@db/x"; name = "Mallory"; key = "4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0"`)
	pw := bytes.Index(text, []byte("pw1"))
	name := bytes.Index(text, []byte("Mallory"))
	key := bytes.Index(text, []byte("4f9Q"))
	known := []Span{{pw, pw + 3}, {name, name + 7}, {key + 4, key + 12}, {-1, 4}, {5, 5}, {0, len(text) + 1}}
	out, n := RedactSecrets(text, known)
	want := `url = "postgres://app:***@db/x"; name = "*******"; key = "[REDACTED]"`
	if string(out) != want || n != 3 {
		t.Errorf("%d values, text %q, want %q", n, out, want)
	}
	if same, n := RedactSecrets([]byte("plain text"), nil); n != 0 || string(same) != "plain text" {
		t.Errorf("plain text is changed: %q", same)
	}
	if got := (SkillJudgment{Redacted: []Redaction{{"a", 2}, {"b", 1}}}); got.RedactedValues() != 3 || !got.InPart() {
		t.Errorf("a redaction makes a skill judged in part: %+v", got)
	}
}
