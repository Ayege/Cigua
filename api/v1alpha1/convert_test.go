package v1alpha1

import (
	"testing"
	"time"

	"github.com/thureon/thureon/core/domain"
)

func TestSecurityProfileMultimodal(t *testing.T) {
	p := &SecurityProfile{Spec: SecurityProfileSpec{
		AllowedRenderDomains: []string{"corp.example"},
		Multimodal:           &MultimodalSpec{MaxBytes: 1 << 20, MaxPages: 5, TimeoutMS: 2500, Unresolved: "block"},
	}}
	d, err := p.ToDomain()
	if err != nil {
		t.Fatal(err)
	}
	m := d.Multimodal
	if m.Limits.MaxBytes != 1<<20 || m.Limits.MaxPages != 5 || m.Limits.Timeout != 2500*time.Millisecond ||
		m.Unresolved != domain.ActionBlock || d.AllowedRenderDomains[0] != "corp.example" {
		t.Fatalf("converted: %+v", d)
	}
	p.Spec.Multimodal.Unresolved = "allow"
	if _, err := p.ToDomain(); err == nil {
		t.Fatal("unresolved: allow must be rejected")
	}
	p.Spec.Multimodal = nil
	if d, err := p.ToDomain(); err != nil || d.Multimodal.UnresolvedAction(domain.DirectionPrompt) != domain.ActionFlag {
		t.Fatalf("default: %v %+v", err, d.Multimodal)
	}
}
