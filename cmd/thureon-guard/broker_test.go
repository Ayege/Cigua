package main

import (
	"testing"

	"github.com/thureon/thureon/adapters/inbound/guard"
	"github.com/thureon/thureon/adapters/outbound/credentials"
)

func TestParseCredentialRoutes(t *testing.T) {
	m, err := parseCredentialRoutes([]string{"crm=https://crm.example", "gh=api.github.com"})
	if err != nil || m["crm"] != "https://crm.example" || m["gh"] != "api.github.com" {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []string{"noequals", "=aud", "route="} {
		if _, err := parseCredentialRoutes([]string{bad}); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestWireBrokerRequiresMTLS(t *testing.T) {
	if err := wireBroker(&guard.Engine{}, "https://b", "", credentials.TLSFiles{}, nil); err == nil {
		t.Fatal("the broker must not be reachable without mTLS")
	}
}
