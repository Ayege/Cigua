package v1alpha1

import (
	"sort"
	"strings"

	"github.com/thureon/thureon/core/domain"
)

// Register property keys: the posture rules read the register through asset
// properties (policies/rego/thureon/posture.rego, TH-POS-017).
const (
	PropRegistered     = "registered"
	PropOwner          = "owner"
	PropPurpose        = "purpose"
	PropRiskTier       = "risk_tier"
	PropDataCategories = "data_categories"
	PropApprovedBy     = "approved_by"
	PropApprovedAt     = "approved_at"
	PropApprovalExpiry = "approval_expires"
	PropControls       = "controls"
)

// RegisterProperties flattens a register entry into asset properties.
func RegisterProperties(r *AIRegister) map[string]string {
	if r == nil {
		return nil
	}
	p := map[string]string{
		PropRegistered: "true", PropOwner: r.Owner, PropPurpose: r.Purpose, PropRiskTier: r.RiskTier,
		PropDataCategories: joinSorted(r.DataCategories), PropControls: joinSorted(r.Controls),
	}
	if r.Approval != nil {
		p[PropApprovedBy], p[PropApprovedAt], p[PropApprovalExpiry] = r.Approval.ApprovedBy, r.Approval.ApprovedAt, r.Approval.Expires
	}
	return p
}

// MergeRegister returns props with the register properties added (the
// register wins on a key clash).
func MergeRegister(props map[string]string, r *AIRegister) map[string]string {
	if r == nil {
		return props
	}
	out := make(map[string]string, len(props)+9)
	for k, v := range props {
		out[k] = v
	}
	for k, v := range RegisterProperties(r) {
		out[k] = v
	}
	return out
}

// ToRegisterEntry converts an AIAsset with a register into a domain entry.
// ok is false when the asset has no register.
func (a *AIAsset) ToRegisterEntry() (domain.RegisterEntry, bool) {
	r := a.Spec.Register
	if r == nil {
		return domain.RegisterEntry{}, false
	}
	name := a.Spec.Name
	if name == "" {
		name = a.Name
	}
	e := domain.RegisterEntry{Asset: name, Kind: domain.AssetKind(a.Spec.Kind), Owner: r.Owner, Purpose: r.Purpose,
		RiskTier: r.RiskTier, DataCategories: r.DataCategories, Controls: r.Controls}
	if r.Approval != nil {
		e.ApprovedBy, e.ApprovedAt = r.Approval.ApprovedBy, r.Approval.ApprovedAt
	}
	return e, true
}

// ToAsset converts an AIAsset into a domain asset for posture evaluation,
// with its register flattened into properties.
func (a *AIAsset) ToAsset() domain.Asset {
	name := a.Spec.Name
	if name == "" {
		name = a.Name
	}
	id := a.Name
	if a.Namespace != "" {
		id = a.Namespace + "/" + a.Name
	}
	return domain.Asset{ID: id, Kind: domain.AssetKind(a.Spec.Kind), Name: name, Location: a.Spec.Location,
		Digest: a.Spec.Digest, Source: a.Spec.Source, Properties: MergeRegister(a.Spec.Properties, a.Spec.Register)}
}

func joinSorted(s []string) string {
	c := append([]string(nil), s...)
	sort.Strings(c)
	return strings.Join(c, ",")
}
