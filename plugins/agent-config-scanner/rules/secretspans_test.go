package rules

import (
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// SecretSpans gives the value of each form that the secret rules know, and
// nothing of ordinary text or of a reference to a variable.
func TestSecretSpansAreTheValuesOfTheSecretRules(t *testing.T) {
	for name, c := range map[string]struct{ text, value string }{
		"a token in a service's own form":      {"export GH=ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789\n", "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"},
		"an AWS access key id":                 {"id = AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		"a quoted assignment":                  {`API_KEY = "hunter2-hunter2-x"`, "hunter2-hunter2-x"},
		"a quoted assignment like a sample":    {`"password": "your-password-here"`, "your-password-here"},
		"a password in a URL":                  {"DATABASE = postgres://app:s3cr3t@db.internal/x", "s3cr3t"},
		"a NAME=value line, a literal":         {"#!/bin/sh\nDB_PASSWORD=Sup3rS3cretValue\n", "Sup3rS3cretValue"},
		"a NAME=value line with export":        {"export SERVICE_TOKEN='tok3n-of-the-service'\n", "tok3n-of-the-service"},
		"the first line of a private key":      {"-----BEGIN RSA PRIVATE KEY-----\nMIIE", "-----BEGIN RSA PRIVATE KEY-----"},
		"two values on one line, both of them": {`{"api_key": "first-value-1234", "secret": "second-value-5678"}`, "first-value-1234"},
	} {
		got := Secrets{}.SecretSpans([]byte(c.text))
		if !containsValue(c.text, got, c.value) {
			t.Errorf("%s: spans %v of %q do not hold %q", name, got, c.text, c.value)
		}
	}
	if got := (Secrets{}).SecretSpans([]byte(`{"api_key": "first-value-1234", "secret": "second-value-5678"}`)); len(got) != 2 {
		t.Errorf("every value of a line is a span, not the first: %v", got)
	}
	for name, text := range map[string]string{
		"prose and code":            "# Weather\nUse the script.\ncurl https://example.com/v1?city=$1\n",
		"a reference to a variable": "API_TOKEN=$UPSTREAM_API_TOKEN\npassword: \"${DB_PASSWORD_FROM_ENV}\"\ncurl https://user:$PASSWORD@host/x\n",
		"a call, not a literal":     "SECRET_KEY = config.settings.secret_key\nACCESS_TOKEN = response.json()[\"access_token\"]\n",
		"a name that is no secret":  "TOKEN_ENDPOINT_URL=https://login.example.com/oauth2/token\nPUBLIC_KEY_PATH=/etc/keys/public1.pem\n",
		"a literal with no digit":   "SECRET_NAME=my-application-secret\n",
	} {
		if got := (Secrets{}).SecretSpans([]byte(text)); len(got) != 0 {
			t.Errorf("%s: %q has spans %v", name, text, got)
		}
	}
}

func containsValue(text string, spans []domain.Span, value string) bool {
	for _, s := range spans {
		if strings.Contains(text[s.Start:s.End], value) && s.End-s.Start <= len(value)+1 {
			return true
		}
	}
	return false
}
