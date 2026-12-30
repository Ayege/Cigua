package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// sampleStatus holds a value in every field, so a test sees each one that
// reaches a body.
func sampleStatus() DeploymentStatus {
	at := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	return DeploymentStatus{
		Version:  "1.2.3",
		Extproc:  ExtprocStatus{MTLS: true, GatewayIDSet: true, TrustGatewayHeaders: true},
		Identity: IdentityStatus{IdentityHeaderSet: true, SessionHeaderSet: true, SessionKeysLoaded: true},
		Policy: PolicyStatus{AllowUnsigned: true, Bundles: []PolicyBundleStatus{
			{Signed: true, Signer: "key 0123abcd", Digest: "sha256:feed", SignedAt: &at}, {Signed: false}},
			LastRejected: &PolicyRejection{Reason: "signature", At: at}},
		Plugins:            PluginsStatus{TLS: true, IdentitiesPinned: false},
		State:              "kubernetes",
		FlowStore:          "jetstream",
		DefaultProfile:     "strict",
		ReasoningBind:      true,
		A2ABind:            true,
		RequireAgentPolicy: true,
		ResponseInspection: true,
		BrokerEnabled:      true,
	}
}

func raw(t *testing.T, url, method, auth string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// ADR-0074 decision 2: only query and approver keys read the deployment
// status; an application key (the agent), no key, a wrong key and a key
// with anything added are refused, and so is every caller of a guard with
// no keys at all. HEAD takes the same check, and no refusal carries a fact.
func TestStatusNeedsAQueryOrApproverKey(t *testing.T) {
	ps := ParsePrincipals("bot=apptok", "alice=atok", "soc=qtok")
	srv, _ := approvalAPI(t, &API{Principals: ps, Status: sampleStatus})
	u := srv.URL + "/v1/status"
	for _, tc := range []struct {
		name, method, auth string
		want               int
	}{
		{"no key", "GET", "", http.StatusUnauthorized},
		{"application key", "GET", "Bearer apptok", http.StatusForbidden},
		{"wrong key", "GET", "Bearer nope", http.StatusUnauthorized},
		// HTTP drops the whitespace around a field value (RFC 9110 5.5), so
		// "Bearer qtok " arrives as the query key itself; inside the value
		// a space, a prefix or a suffix is another key.
		{"space inside", "GET", "Bearer qtok x", http.StatusUnauthorized},
		{"doubled space", "GET", "Bearer  qtok", http.StatusUnauthorized},
		{"prefix of the key", "GET", "Bearer qto", http.StatusUnauthorized},
		{"key and more", "GET", "Bearer qtokqtok", http.StatusUnauthorized},
		{"lower-case scheme", "GET", "bearer qtok", http.StatusUnauthorized},
		{"application key after an approver key", "GET", "Bearer atok,apptok", http.StatusUnauthorized},
		{"HEAD without a key", "HEAD", "", http.StatusUnauthorized},
		{"HEAD with an application key", "HEAD", "Bearer apptok", http.StatusForbidden},
		{"OPTIONS", "OPTIONS", "Bearer qtok", http.StatusMethodNotAllowed},
		{"POST", "POST", "Bearer qtok", http.StatusMethodNotAllowed},
	} {
		code, body := raw(t, u, tc.method, tc.auth)
		if code != tc.want {
			t.Errorf("%s: %d, want %d (%s)", tc.name, code, tc.want, body)
		}
		for _, leak := range []string{"strict", "jetstream", "kubernetes", "0123abcd", "sha256:feed", "1.2.3", "allow_unsigned", "signature"} {
			if strings.Contains(body, leak) {
				t.Errorf("%s: the refusal shows %q: %s", tc.name, leak, body)
			}
		}
	}
	for _, tok := range []string{"qtok", "atok"} {
		code, body := raw(t, u, "GET", "Bearer "+tok)
		var got DeploymentStatus
		if err := json.Unmarshal([]byte(body), &got); code != http.StatusOK || err != nil || got.DefaultProfile != "strict" ||
			got.Policy.LastRejected == nil || got.Policy.Bundles[0].Signer != "key 0123abcd" || !got.ApprovalDecidedBy {
			t.Errorf("%s: %d %v %s", tok, code, err, body)
		}
		if code, body := raw(t, u, "HEAD", "Bearer "+tok); code != http.StatusOK || body != "" {
			t.Errorf("HEAD %s: %d %q", tok, code, body)
		}
	}
	// A guard with no key at all, on loopback or with
	// -allow-unauthenticated-scan-api, never answers the status.
	for _, a := range []*API{{Status: sampleStatus}, {Status: sampleStatus, Locked: true}} {
		srv, _ := approvalAPI(t, a)
		if code, body := raw(t, srv.URL+"/v1/status", "GET", ""); code != http.StatusUnauthorized || strings.Contains(body, "strict") {
			t.Errorf("keyless (locked=%v): %d %s", a.Locked, code, body)
		}
	}
}

// /readyz needs no key, so it says only ready or not and why, from a
// fixed list; the status facts never reach it, nor /healthz.
func TestReadyzSaysOnlyReadyOrNot(t *testing.T) {
	draining := make(chan struct{})
	srv, _ := approvalAPI(t, &API{Status: sampleStatus, Draining: draining})
	check := func(state string, wantCode int, want map[string]any) {
		t.Helper()
		for _, m := range []string{"GET", "HEAD"} {
			code, body := raw(t, srv.URL+"/readyz", m, "")
			if code != wantCode {
				t.Errorf("%s %s: %d, want %d", state, m, code, wantCode)
			}
			if m == "HEAD" {
				continue
			}
			var got map[string]any
			if err := json.Unmarshal([]byte(body), &got); err != nil || len(got) != len(want) {
				t.Errorf("%s: %v %s", state, err, body)
			}
			for k, v := range want {
				if got[k] != v {
					t.Errorf("%s: %s = %v, want %v (%s)", state, k, got[k], v, body)
				}
			}
		}
		if _, body := raw(t, srv.URL+"/healthz", "GET", ""); body != "ok" {
			t.Errorf("%s: healthz %q", state, body)
		}
	}
	check("ready", http.StatusOK, map[string]any{"status": "ready"})
	close(draining)
	check("draining", http.StatusServiceUnavailable, map[string]any{"status": "not_ready", "reason": "draining"})
}
