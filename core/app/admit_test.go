package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// TestAdmitRefusesMalformedDigests: only sha256 with 64 lowercase hex
// characters reaches the policy (B175).
func TestAdmitRefusesMalformedDigests(t *testing.T) {
	called := false
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleAdmission: func(map[string]any) domain.Decision {
		called = true
		return domain.Decision{Allowed: true}
	}}}
	uc := &AdmitArtifact{Signer: fakes.Signer{Key: "k1"}, Policy: pol}
	hex64 := strings.Repeat("0a", 32)
	for _, d := range []string{
		"", "sha256:", "sha256:ab", "ab" + hex64[2:], "sha512:" + hex64, "SHA256:" + hex64,
		"sha256:" + strings.ToUpper(hex64), "sha256:" + hex64 + "00", "sha256:" + hex64[:62] + "zz",
		"sha256: " + hex64[1:],
	} {
		called = false
		if _, err := uc.Admit(context.Background(), d, "model", nil, []string{"scan"}); !errors.Is(err, ErrBadDigest) {
			t.Errorf("%q: want ErrBadDigest, got %v", d, err)
		}
		if called {
			t.Errorf("%q: the policy must not be asked", d)
		}
	}
	if _, err := uc.Admit(context.Background(), "sha256:"+hex64, "model", nil, []string{"scan"}); err != nil || !called {
		t.Fatalf("a well-formed digest reaches the policy: err %v called %v", err, called)
	}
}
