// Package v1alpha1 contains the cigua.dev/v1alpha1 API types (CRDs).
// The same YAML documents are read by the CLI, CI action and operator.
//
// +kubebuilder:object:generate=true
// +groupName=cigua.dev
package v1alpha1

import (
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// GroupVersion is the API group and version.
var GroupVersion = schema.GroupVersion{Group: "cigua.dev", Version: "v1alpha1"}

// SchemeBuilder registers the types.
var (
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)
	AddToScheme   = SchemeBuilder.AddToScheme
)

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion,
		&CiguaPlugin{}, &CiguaPluginList{},
		&SecurityProfile{}, &SecurityProfileList{},
		&ScanPolicy{}, &ScanPolicyList{},
		&GatewayPolicy{}, &GatewayPolicyList{},
		&AgentPolicy{}, &AgentPolicyList{},
		&AgentQuarantine{}, &AgentQuarantineList{},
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
