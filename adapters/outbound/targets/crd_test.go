package targets

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// TestCRDRefusalStatusesAgreeWithTheCLI (B41): the API server refuses the
// RedTeamCampaign refusalStatuses that `cigua redteam run --refusal-status`
// refuses, so a campaign the CRD admits never fails at run time on its flags.
func TestCRDRefusalStatusesAgreeWithTheCLI(t *testing.T) {
	b, err := os.ReadFile("../../../deploy/helm/cigua/crds/cigua.dev_redteamcampaigns.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Schema struct {
					OpenAPIV3Schema struct {
						Properties struct {
							Spec struct {
								Properties struct {
									RefusalStatuses struct {
										MaxItems int `json:"maxItems"`
										Items    struct {
											Minimum, Maximum int
										} `json:"items"`
										Rules []struct{ Rule string } `json:"x-kubernetes-validations"`
									} `json:"refusalStatuses"`
								} `json:"properties"`
							} `json:"spec"`
						} `json:"properties"`
					} `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(b, &crd); err != nil {
		t.Fatal(err)
	}
	if len(crd.Spec.Versions) == 0 {
		t.Fatal("no versions in the CRD")
	}
	for _, v := range crd.Spec.Versions {
		f := v.Schema.OpenAPIV3Schema.Properties.Spec.Properties.RefusalStatuses
		if f.MaxItems == 0 || len(f.Rules) != 1 {
			t.Fatalf("refusalStatuses: maxItems %d, rules %v: want a bound and one rule", f.MaxItems, f.Rules)
		}
		m := regexp.MustCompile(`^self\.all\(s, !\(s in \[([0-9, ]+)\]\)\)$`).FindStringSubmatch(f.Rules[0].Rule)
		if m == nil {
			t.Fatalf("refusalStatuses rule %q: want self.all(s, !(s in [...]))", f.Rules[0].Rule)
		}
		denied := map[int]bool{}
		for _, s := range strings.Split(m[1], ",") {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil {
				t.Fatal(err)
			}
			denied[n] = true
		}
		for n := 100; n < 600; n++ {
			crdOK := n >= f.Items.Minimum && n <= f.Items.Maximum && !denied[n]
			_, err := ParseRefusalStatuses(strconv.Itoa(n))
			if crdOK != (err == nil) {
				t.Errorf("status %d: the CRD admits it = %v, the CLI admits it = %v (%v)", n, crdOK, err == nil, err)
			}
		}
	}
}
