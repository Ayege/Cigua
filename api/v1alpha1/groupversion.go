// Package v1alpha1 contains the cigua.dev API types (CRDs). The same YAML
// documents are read by the CLI, CI action and operator.
//
// The served and stored version is v1beta1 (ADR-0038). v1alpha1 has the same
// schema; it is still served (deprecated) and still accepted by the loaders.
// The Go package keeps its old name until the rename (backlog B35).
//
// +kubebuilder:object:generate=true
// +groupName=cigua.dev
// +versionName=v1beta1
package v1alpha1

import (
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// GroupVersion is the API group and the version Cigua writes and stores.
var GroupVersion = schema.GroupVersion{Group: "cigua.dev", Version: "v1beta1"}

// DeprecatedGroupVersion is the earlier version with the same schema. The API
// server still serves it (with a warning) and the loaders still accept it.
var DeprecatedGroupVersion = schema.GroupVersion{Group: "cigua.dev", Version: "v1alpha1"}

// Accepted reports whether apiVersion names a version this package reads.
func Accepted(apiVersion string) bool {
	return apiVersion == GroupVersion.String() || apiVersion == DeprecatedGroupVersion.String()
}

// SchemeBuilder registers the types.
var (
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)
	AddToScheme   = SchemeBuilder.AddToScheme
)

func addKnownTypes(s *runtime.Scheme) error {
	// Only the current version: controller-runtime refuses a Go type
	// registered under two versions. The API server serves v1alpha1 by
	// converting (strategy None); the file loaders accept both (Accepted).
	s.AddKnownTypes(GroupVersion,
		&CiguaPlugin{}, &CiguaPluginList{},
		&SecurityProfile{}, &SecurityProfileList{},
		&ScanPolicy{}, &ScanPolicyList{},
		&GatewayPolicy{}, &GatewayPolicyList{},
		&AgentPolicy{}, &AgentPolicyList{},
		&AgentQuarantine{}, &AgentQuarantineList{},
		&ResponsePlaybook{}, &ResponsePlaybookList{},
		&ToolApproval{}, &ToolApprovalList{},
		&AgentGrant{}, &AgentGrantList{},
		&GrantUsage{}, &GrantUsageList{},
		&RedTeamCampaign{}, &RedTeamCampaignList{},
		&AIAsset{}, &AIAssetList{},
		&SkillTrust{}, &SkillTrustList{},
	)
	metav1AddToGroupVersion(s)
	return nil
}
