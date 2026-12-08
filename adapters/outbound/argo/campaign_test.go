package argo

import (
	"reflect"
	"slices"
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

// B41: a scheduled campaign sets the gate's error allowance and a custom
// target's refusal statuses like the CLI flags; the defaults add no flag.
func TestWorkflowRendersTheGateFlags(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec v1alpha1.RedTeamCampaignSpec
		want []string // flag, value pairs that must be in the args
		not  []string // flags that must not be
	}{
		{"defaults", v1alpha1.RedTeamCampaignSpec{}, nil, []string{"--max-probe-errors", "--refusal-status", "--baseline-risk", "--baseline-library"}},
		{"bare baseline", v1alpha1.RedTeamCampaignSpec{Baseline: ptr(20)}, []string{"--baseline-risk", "20"}, []string{"--baseline-library"}},
		{"baseline with its library (B324)", v1alpha1.RedTeamCampaignSpec{Baseline: ptr(20), BaselineLibrary: "2026.12.1"},
			[]string{"--baseline-risk", "20", "--baseline-library", "2026.12.1"}, nil},
		{"max probe errors", v1alpha1.RedTeamCampaignSpec{MaxProbeErrors: 3}, []string{"--max-probe-errors", "3"}, []string{"--refusal-status"}},
		{"one refusal status", v1alpha1.RedTeamCampaignSpec{RefusalStatuses: []int{422}}, []string{"--refusal-status", "422"}, []string{"--max-probe-errors"}},
		{"both", v1alpha1.RedTeamCampaignSpec{MaxProbeErrors: 2, RefusalStatuses: []int{422, 451}},
			[]string{"--max-probe-errors", "2", "--refusal-status", "422,451"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.spec.Target = "http://t/v1"
			spec := WorkflowSpec(&v1alpha1.RedTeamCampaign{Spec: tc.spec})
			args := spec["templates"].([]any)[0].(map[string]any)["container"].(map[string]any)["args"].([]any)
			for i := 0; i < len(tc.want); i += 2 {
				if !hasFlag(args, tc.want[i], tc.want[i+1]) {
					t.Errorf("args %v: want %s %s", args, tc.want[i], tc.want[i+1])
				}
			}
			for _, f := range tc.not {
				if slices.Contains(args, any(f)) {
					t.Errorf("args %v: %s is the default and must not be rendered", args, f)
				}
			}
		})
	}
}

func hasFlag(args []any, flag, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}

func ptr[T any](v T) *T { return &v }
