package v1alpha1

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
)

// Bundle is every Cigua resource found in a directory of YAML files.
type Bundle struct {
	Profiles        map[string]*SecurityProfile
	AgentPolicies   []*AgentPolicy
	GatewayPolicies []*GatewayPolicy
	ScanPolicies    []*ScanPolicy
	Campaigns       []*RedTeamCampaign
	Plugins         []*CiguaPlugin
	Quarantines     []*AgentQuarantine
	Playbooks       []*ResponsePlaybook
	// Warnings name deprecated fields the documents set, with their file
	// (AgentPolicy.Warnings). They do not stop the load; the guard logs
	// them and the CLI prints them.
	Warnings []string
}

var docSep = regexp.MustCompile(`(?m)^---\s*$`)

// LoadDir reads *.yaml / *.yml files (multi-document allowed) and sorts the
// documents by kind. Documents of other API groups are ignored so the
// directory can also hold Kubernetes manifests. A cigua.dev document with a
// version or kind this package does not know is an error: a policy that is
// silently skipped is a control that is silently off.
func LoadDir(dir string) (*Bundle, error) {
	b := &Bundle{Profiles: map[string]*SecurityProfile{}}
	if dir == "" {
		return b, nil
	}
	var files []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- operator-provided config directory
		if err != nil {
			return nil, err
		}
		for i, doc := range docSep.Split(string(raw), -1) {
			doc = strings.TrimSpace(doc)
			if doc == "" {
				continue
			}
			n := len(b.Warnings)
			if err := b.add([]byte(doc)); err != nil {
				return nil, fmt.Errorf("%s (document %d): %w", f, i+1, err)
			}
			for j := n; j < len(b.Warnings); j++ {
				b.Warnings[j] = fmt.Sprintf("%s (document %d): %s", f, i+1, b.Warnings[j])
			}
		}
	}
	return b, nil
}

func (b *Bundle) add(doc []byte) error {
	var head struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
	}
	if err := yaml.Unmarshal(doc, &head); err != nil {
		return err
	}
	if head.APIVersion != GroupVersion.Group && !strings.HasPrefix(head.APIVersion, GroupVersion.Group+"/") {
		return nil // another API group: not ours to read
	}
	if !Accepted(head.APIVersion) {
		return fmt.Errorf("%s %s: unsupported apiVersion (accepted: %s, %s)", head.APIVersion, head.Kind, GroupVersion, DeprecatedGroupVersion)
	}
	strict := func(into any) error { return yaml.UnmarshalStrict(bytes.TrimSpace(doc), into) }
	switch head.Kind {
	case "SecurityProfile":
		var p SecurityProfile
		if err := strict(&p); err != nil {
			return err
		}
		b.Profiles[p.Name] = &p
	case "AgentPolicy":
		var p AgentPolicy
		if err := strict(&p); err != nil {
			return err
		}
		b.AgentPolicies = append(b.AgentPolicies, &p)
		b.Warnings = append(b.Warnings, p.Warnings()...)
	case "AgentQuarantine":
		var q AgentQuarantine
		if err := strict(&q); err != nil {
			return err
		}
		if err := domain.ValidateSPIFFEID(q.Spec.Agent); err != nil {
			return fmt.Errorf("AgentQuarantine %s: spec.agent must name one SPIFFE id (no globs): %w", q.Name, err)
		}
		b.Quarantines = append(b.Quarantines, &q)
	case "ResponsePlaybook":
		var p ResponsePlaybook
		if err := strict(&p); err != nil {
			return err
		}
		b.Playbooks = append(b.Playbooks, &p)
	case "GatewayPolicy":
		var p GatewayPolicy
		if err := strict(&p); err != nil {
			return err
		}
		b.GatewayPolicies = append(b.GatewayPolicies, &p)
	case "ScanPolicy":
		var p ScanPolicy
		if err := strict(&p); err != nil {
			return err
		}
		b.ScanPolicies = append(b.ScanPolicies, &p)
	case "RedTeamCampaign":
		var p RedTeamCampaign
		if err := strict(&p); err != nil {
			return err
		}
		b.Campaigns = append(b.Campaigns, &p)
	case "CiguaPlugin":
		var p CiguaPlugin
		if err := strict(&p); err != nil {
			return err
		}
		b.Plugins = append(b.Plugins, &p)
	default:
		if !unbundled[head.Kind] {
			return fmt.Errorf("%s: unknown kind %q", head.APIVersion, head.Kind)
		}
	}
	return nil
}

// unbundled are the cigua.dev kinds a directory may hold that the bundle does
// not load: objects the operator and the guard write at run time, and
// inventory. TestBundleKnowsEveryKind keeps it in step with the scheme.
var unbundled = map[string]bool{
	"ToolApproval": true, "AgentGrant": true, "GrantUsage": true, "AIAsset": true, "SkillTrust": true,
}
