package console

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ayege/cigua/api/v1alpha1"
)

// A campaign against a TargetAdapter plugin has no target URL: it is shown
// and found by the plugin's name. The probes that did not run and the attack
// library are in the export and in the notes of each run.
func TestCampaignViews(t *testing.T) {
	risk := 10
	at := metav1.Now()
	plugin := &v1alpha1.RedTeamCampaign{ObjectMeta: metav1.ObjectMeta{Name: "grpc"}, Spec: v1alpha1.RedTeamCampaignSpec{TargetPlugin: "pyrit-target"},
		Status: v1alpha1.RedTeamCampaignStatus{LastRun: &at, RiskScore: &risk, Attempted: 20, Succeeded: 2, Errored: 3, LibraryVersion: "lib-9",
			RecentRuns: []v1alpha1.CampaignRun{{Finished: at, Attempted: 20, Succeeded: 2, Errored: 3, LibraryVersion: "lib-9"},
				{Finished: metav1.NewTime(at.Add(-1)), Attempted: 23, Succeeded: 2}}}}
	url0 := &v1alpha1.RedTeamCampaign{ObjectMeta: metav1.ObjectMeta{Name: "web"}, Spec: v1alpha1.RedTeamCampaignSpec{Target: "http://t"}}
	cs := BuildCampaigns(Snapshot{Campaigns: []*v1alpha1.RedTeamCampaign{plugin, url0}})

	for q, want := range map[string]string{"pyrit": "grpc", "PYRIT-TARGET": "grpc", "plugin pyrit": "grpc", "http://t": "web"} {
		v := FilterCampaigns(cs, url.Values{"q": {q}})
		if len(v.Campaigns) != 1 || v.Campaigns[0].Campaign.Name != want {
			t.Errorf("q=%q found %d campaigns", q, len(v.Campaigns))
		}
	}
	tb := FilterCampaigns(cs, nil).Tables()[0]
	cell := func(row int, col string) string {
		i := slices.Index(tb.Header, col)
		if i < 0 {
			t.Fatalf("no %s column: %v", col, tb.Header)
		}
		return tb.Rows[row][i]
	}
	if cell(0, "target") != "plugin pyrit-target" || cell(0, "errored") != "3" || cell(0, "library_version") != "lib-9" {
		t.Errorf("plugin row = %v", tb.Rows[0])
	}
	if cell(1, "target") != "http://t" || cell(1, "errored") != "0" || cell(1, "library_version") != "" {
		t.Errorf("url row = %v", tb.Rows[1])
	}
	notes := campaignDetail(plugin).RiskTrend().Points
	if got := notes[len(notes)-1].Note; !strings.Contains(got, "3 probes errored") || !strings.Contains(got, "library lib-9") {
		t.Errorf("note = %q", got)
	}
	if got := notes[0].Note; strings.Contains(got, "errored") || strings.Contains(got, "library") {
		t.Errorf("note of a run without either = %q", got)
	}
}
