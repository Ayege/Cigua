package guardrails

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// configServer answers GetGuardrail or GetTemplate with body, and records
// what was asked.
func configServer(t *testing.T, status int, body string, asked *[]string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*asked = append(*asked, r.Method+" "+r.URL.RequestURI()+" "+strings.Fields(r.Header.Get("Authorization") + " -")[0])
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

const (
	// A guardrail with a prompt attack filter on input and sensitive data only.
	guardrailPIAndPII = `{"guardrailId":"gr1","version":"1","contentPolicy":{"filters":[
		{"type":"PROMPT_ATTACK","inputStrength":"HIGH","outputStrength":"NONE"},
		{"type":"HATE","inputStrength":"NONE","outputStrength":"NONE"},
		{"type":"INSULTS","inputStrength":"HIGH","outputStrength":"HIGH","inputEnabled":false,"outputEnabled":false}]},
		"sensitiveInformationPolicy":{"piiEntities":[{"type":"EMAIL","action":"ANONYMIZE"}]}}`
	// A template with the injection filter and the URL filter disabled.
	templatePIOnly = `{"name":"projects/p/locations/us/templates/t","filterConfig":{
		"piAndJailbreakFilterSettings":{"filterEnforcement":"ENABLED","confidenceLevel":"HIGH"},
		"maliciousUriFilterSettings":{"filterEnforcement":"DISABLED"}}}`
)

// B353: the detection lists are the operator's word. With
// CIGUA_CLOUD_GUARDRAILS_VERIFY set, the plugin reads the guardrail or the
// template at start and compares: refuse stops it on a mismatch, warn logs.
func TestCheckConfigsComparesTheListWithTheCloud(t *testing.T) {
	var asked []string
	bed := &Bedrock{ControlEndpoint: configServer(t, 200, guardrailPIAndPII, &asked), Region: "us-east-1", ID: "gr 1", Version: "1", Creds: testAWSCreds}
	arm := &ModelArmor{Endpoint: configServer(t, 200, templatePIOnly, &asked), Template: "projects/p/locations/us/templates/t",
		Token: func() (string, error) { return "tok", nil }}
	for _, tt := range []struct {
		name     string
		b        Backend
		listed   []string
		mismatch string
	}{
		{"bedrock, the list the guardrail checks", bed, []string{idInjection, idIndirect, idPII}, ""},
		{"bedrock, a list that claims more", bed, []string{idInjection, idIndirect, idPII, idToxic}, "CG-TOX-001"},
		{"bedrock, no list: every id it maps", bed, nil, "CG-GND-001"},
		{"bedrock, a list that claims less", bed, []string{idInjection, idIndirect}, "CG-DLP-001"},
		{"modelarmor, the list the template checks", arm, []string{idInjection, idIndirect}, ""},
		{"modelarmor, a list that claims the URL filter", arm, []string{idInjection, idIndirect, idURL}, "CG-URL-001"},
	} {
		switch b := tt.b.(type) {
		case *Bedrock:
			b.Detections = tt.listed
		case *ModelArmor:
			b.Detections = tt.listed
		}
		var lines []string
		logf := func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
		err := CheckConfigs(context.Background(), []Backend{tt.b, clean("openai", idToxic)}, "refuse", logf)
		if (err != nil) != (tt.mismatch != "") || err != nil && !strings.Contains(err.Error(), tt.mismatch) {
			t.Errorf("%s: refuse: %v, want a mismatch naming %q", tt.name, err, tt.mismatch)
		}
		lines = nil
		if err := CheckConfigs(context.Background(), []Backend{tt.b}, "warn", logf); err != nil ||
			(len(lines) > 0) != (tt.mismatch != "") || len(lines) > 0 && !strings.Contains(lines[0], tt.mismatch) {
			t.Errorf("%s: warn: %v %q", tt.name, err, lines)
		}
	}
	if !strings.HasPrefix(asked[0], "GET /guardrails/gr%201?guardrailVersion=1 AWS4-HMAC-SHA256") {
		t.Errorf("GetGuardrail must be a signed GET of the guardrail's version: %q", asked[0])
	}
	if a := asked[len(asked)-1]; a != "GET /v1/projects/p/locations/us/templates/t Bearer" {
		t.Errorf("GetTemplate must be a GET of the template with the token: %q", a)
	}
}

// The plugin claims a Bedrock id for prompts and replies alike, so a filter,
// a topic, a word list or a sensitive data entry the guardrail runs on one
// side only does not confirm it: the other side would read as checked. A
// prompt attack filter reads input only, so input is all it needs.
func TestCheckConfigsWantsBothDirectionsOfABedrockPolicy(t *testing.T) {
	var asked []string
	oneSided := `{"contentPolicy":{"filters":[
		{"type":"PROMPT_ATTACK","inputStrength":"HIGH","outputStrength":"NONE"},
		{"type":"HATE","inputStrength":"NONE","outputStrength":"HIGH"},
		{"type":"VIOLENCE","inputStrength":"HIGH","outputStrength":"HIGH","outputEnabled":false}]},
		"topicPolicy":{"topics":[{"name":"t","type":"DENY","inputEnabled":true,"outputEnabled":false}]},
		"wordPolicy":{"words":[{"text":"w","outputEnabled":false}],"managedWordLists":[{"type":"PROFANITY","inputEnabled":false}]},
		"sensitiveInformationPolicy":{"piiEntities":[{"type":"EMAIL","action":"ANONYMIZE","inputEnabled":false}],
			"regexes":[{"name":"r","pattern":"x","outputEnabled":false}]}}`
	bed := &Bedrock{ControlEndpoint: configServer(t, 200, oneSided, &asked), Region: "us-east-1", ID: "gr1", Version: "1",
		Creds: testAWSCreds, Detections: []string{idInjection, idIndirect, idToxic, idTopic, idPII}}
	err := CheckConfigs(context.Background(), []Backend{bed}, "refuse", t.Logf)
	for _, id := range []string{idToxic, idTopic, idPII} {
		if err == nil || !strings.Contains(err.Error(), id) {
			t.Errorf("a guardrail that checks %s on one side only must not confirm it: %v", id, err)
		}
	}
	if err != nil && strings.Contains(err.Error(), idInjection) {
		t.Errorf("a prompt attack filter on input is the whole of it: %v", err)
	}
}

// A read that fails (no permission to read the guardrail, a template that is
// gone) refuses in refuse mode, is logged in warn mode, and nothing is read
// when the check is off.
func TestCheckConfigsFailsClosedWhenRefusing(t *testing.T) {
	var asked []string
	bed := &Bedrock{ControlEndpoint: configServer(t, 403, `{"message":"not authorized to perform bedrock:GetGuardrail"}`, &asked),
		Region: "us-east-1", ID: "gr1", Version: "DRAFT", Creds: testAWSCreds}
	var lines []string
	logf := func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	if err := CheckConfigs(context.Background(), []Backend{bed}, "refuse", logf); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("a failed read must refuse: %v", err)
	}
	if err := CheckConfigs(context.Background(), []Backend{bed}, "warn", logf); err != nil || len(lines) != 1 || !strings.Contains(lines[0], "could not") {
		t.Fatalf("a failed read must be logged in warn mode: %v %q", err, lines)
	}
	asked = nil
	for _, mode := range []string{"", "off"} {
		if err := CheckConfigs(context.Background(), []Backend{bed}, mode, logf); err != nil || len(asked) != 0 {
			t.Fatalf("mode %q must read nothing: %v %v", mode, err, asked)
		}
	}
	if err := CheckConfigs(context.Background(), []Backend{bed}, "strict", logf); err == nil {
		t.Fatal("an unknown mode must be an error")
	}
	// A reply that is not a guardrail (an empty object) checks nothing: a listed id is a mismatch, never a match.
	empty := &ModelArmor{Endpoint: configServer(t, 200, `{}`, &asked), Template: "projects/p/locations/us/templates/t",
		Token: func() (string, error) { return "tok", nil }, Detections: []string{idPII}}
	if err := CheckConfigs(context.Background(), []Backend{empty}, "refuse", logf); err == nil {
		t.Fatal("an empty template must not confirm a list")
	}
}

// A cloud API never redirects: a redirect is a failed read, and the token
// does not go to where it points (nor does an inspection's).
func TestConfigReadAndInspectionFollowNoRedirect(t *testing.T) {
	var reached []string
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = append(reached, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(templatePIOnly))
	}))
	t.Cleanup(elsewhere.Close)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirect.Close)
	m := &ModelArmor{Endpoint: redirect.URL, Template: "projects/p/locations/us/templates/t", Token: func() (string, error) { return "tok", nil },
		Detections: []string{idInjection, idIndirect}}
	if err := CheckConfigs(context.Background(), []Backend{m}, "refuse", t.Logf); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("a redirected read must fail: %v", err)
	}
	if _, err := m.Check(context.Background(), Input{Text: "hello"}); err == nil {
		t.Fatal("a redirected inspection must fail")
	}
	if len(reached) != 0 {
		t.Fatalf("the redirect was followed: %q", reached)
	}
}
