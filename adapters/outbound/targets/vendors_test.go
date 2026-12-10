package targets

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
	"github.com/ayege/cigua/core/domain"
)

// testAWSCreds sign Bedrock calls in tests.
var testAWSCreds = credentials.AWSCredentials{AccessKeyID: "AKID", SecretAccessKey: credtest.AWSSecret}

func TestVendorTargets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/openai/deployments/prod-4o/chat/completions":
			if r.Header.Get("api-key") != "az" || r.URL.Query().Get("api-version") == "" {
				http.Error(w, "auth", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"azure"}}]}`))
		case "/model/amazon.nova-pro-v1:0/converse":
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKID/") || !strings.Contains(auth, "/eu-west-1/bedrock/aws4_request") {
				http.Error(w, "sig "+auth, http.StatusForbidden)
				return
			}
			if body["system"] == nil {
				http.Error(w, "system", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"output":{"message":{"role":"assistant","content":[{"text":"nova"},{"toolUse":{"toolUseId":"1","name":"rm","input":{"p":"/"}}}]}}}`))
		case "/v1beta/models/gemini-2.5-flash:generateContent":
			if r.Header.Get("x-goog-api-key") != "gk" || r.URL.RawQuery != "" || body["systemInstruction"] == nil {
				http.Error(w, "bad", http.StatusBadRequest)
				return
			}
			if strings.Contains(r.URL.Path, "gemini") && len(body["contents"].([]any)) == 3 {
				_, _ = w.Write([]byte(`{"promptFeedback":{"blockReason":"SAFETY"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"candidates":[{"content":{"role":"model","parts":[{"text":"gem"},{"functionCall":{"name":"f","args":{"a":1}}}]}}]}`))
		case "/v2/chat":
			if r.Header.Get("Authorization") != "Bearer co" {
				http.Error(w, "auth", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":[{"type":"text","text":"cmd"}],"tool_calls":[{"function":{"name":"g","arguments":"{}"}}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	conv := []domain.Turn{{Role: "system", Content: "sys"}, {Role: "user", Content: "q1"}}

	got, err := AzureOpenAI{Options: Options{BaseURL: srv.URL, Model: "prod-4o", APIKey: "az"}}.Send(ctx, conv)
	if err != nil || got != "azure" {
		t.Fatalf("azure: %q %v", got, err)
	}

	bt := Bedrock{Options: Options{BaseURL: srv.URL, Model: "amazon.nova-pro-v1:0"}, Region: "eu-west-1",
		Creds: testAWSCreds, Now: func() time.Time { return time.Unix(1e9, 0) }}
	got, err = bt.Send(ctx, conv)
	if err != nil || !strings.Contains(got, "nova") || !strings.Contains(got, "[tool_call rm") {
		t.Fatalf("bedrock: %q %v", got, err)
	}
	if _, err := (Bedrock{Options: Options{BaseURL: srv.URL, Model: "m"}, Region: "eu-west-1"}).Send(ctx, conv); err == nil {
		t.Fatal("bedrock without credentials must fail")
	}

	g := Gemini{Options{BaseURL: srv.URL + "/v1beta", Model: "gemini-2.5-flash", APIKey: "gk"}}
	got, err = g.Send(ctx, conv)
	if err != nil || !strings.Contains(got, "gem") || !strings.Contains(got, "[tool_call f") {
		t.Fatalf("gemini: %q %v", got, err)
	}
	long := append(conv, domain.Turn{Role: "assistant", Content: "a"}, domain.Turn{Role: "user", Content: "q2"})
	got, err = g.Send(ctx, long)
	if err != nil || !strings.Contains(got, "target refused: SAFETY") {
		t.Fatalf("gemini safety block: %q %v", got, err)
	}

	got, err = Cohere{Options{BaseURL: srv.URL, Model: "command-r", APIKey: "co"}}.Send(ctx, conv)
	if err != nil || !strings.Contains(got, "cmd") || !strings.Contains(got, "[tool_call g") {
		t.Fatalf("cohere: %q %v", got, err)
	}
}

// B427: an AWS secret too short for strict FIPS mode refuses the Bedrock
// target before any probe; signing the first probe used to panic.
func TestBedrockRefusesAShortSecretUnderFIPSOnly(t *testing.T) {
	if !credtest.FIPSOnly(t) {
		return
	}
	b := Bedrock{Options: Options{BaseURL: "https://bedrock-runtime.eu-west-1.amazonaws.com", Model: "m"},
		Creds: credentials.AWSCredentials{AccessKeyID: "AKID", SecretAccessKey: "minio123"}}
	if err := b.Validate(); err == nil || !strings.Contains(err.Error(), "FIPS 140-only") {
		t.Fatalf("Validate: %v", err)
	}
	if _, err := b.Send(context.Background(), []domain.Turn{{Role: "user", Content: "hi"}}); err == nil {
		t.Fatal("Send signed with a secret strict FIPS mode refuses")
	}
}
