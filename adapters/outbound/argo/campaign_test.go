package argo

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ayege/cigua/api/v1alpha1"
)

const dg = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// ADR-0051: the operator's -campaign-images entries are a repository or one
// image by digest; a tag is refused so it never widens the list.
func TestParseImages(t *testing.T) {
	got, err := ParseImages(" ghcr.io/ayege/cigua , ,localhost:5000/cigua,ghcr.io/x/y@" + dg)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Images{"ghcr.io/ayege/cigua", "localhost:5000/cigua", "ghcr.io/x/y@" + dg}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got, err := ParseImages(""); err != nil || len(got) != 0 {
		t.Fatalf("empty list: %q %v", got, err)
	}
	for _, bad := range []string{"ghcr.io/ayege/cigua:latest", "ghcr.io/x@sha256:abc", "@" + dg, "ghcr.io/x@" + strings.ToUpper(dg), "a b"} {
		if _, err := ParseImages(bad); err == nil {
			t.Errorf("ParseImages(%q) accepted", bad)
		}
	}
}

func TestWorkflowPodHasNoToken(t *testing.T) {
	spec := WorkflowSpec(&v1alpha1.RedTeamCampaign{Spec: v1alpha1.RedTeamCampaignSpec{Target: "http://t/v1"}})
	if spec["automountServiceAccountToken"] != false || spec["serviceAccountName"] != ServiceAccount {
		t.Fatalf("campaign pod: %v", spec)
	}
	if ex, _ := spec["executor"].(map[string]any); ex["serviceAccountName"] != ExecutorServiceAccount {
		t.Fatalf("executor: %v", spec["executor"])
	}
}
