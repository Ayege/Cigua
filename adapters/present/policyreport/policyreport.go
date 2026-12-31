// Package policyreport renders posture findings as Kubernetes Policy Reports
// (wgpolicyk8s.io/v1alpha2), the format Kyverno and policy dashboards read.
package policyreport

import (
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// ReportName is the PolicyReport name Cigua owns in each namespace.
const ReportName = "cigua-ai-posture"

func severity(s domain.Severity) string {
	switch s {
	case domain.SeverityCritical:
		return "critical"
	case domain.SeverityHigh:
		return "high"
	case domain.SeverityMedium:
		return "medium"
	case domain.SeverityLow:
		return "low"
	}
	return "info"
}

// resourceKinds are the namespaced kinds a location may name ("ns/kind/name",
// kind in lower case): the workloads inventory finds and the Cigua policy
// objects the operator's policy review rates.
var resourceKinds = map[string]struct{ kind, apiVersion string }{
	"deployment":       {"Deployment", "apps/v1"},
	"statefulset":      {"StatefulSet", "apps/v1"},
	"inferenceservice": {"InferenceService", "serving.kserve.io/v1beta1"},
	"securityprofile":  {"SecurityProfile", ciguaAPI},
	"gatewaypolicy":    {"GatewayPolicy", ciguaAPI},
	"agentpolicy":      {"AgentPolicy", ciguaAPI},
}

// ciguaAPI is the version Cigua writes its kinds in (api/v1alpha1.GroupVersion).
const ciguaAPI = "cigua.dev/v1beta1"

// resourceRef parses "ns/kind/name" locations into an object reference.
func resourceRef(loc string) (map[string]any, string) {
	parts := strings.SplitN(loc, "/", 3)
	if len(parts) == 3 {
		if k, ok := resourceKinds[parts[1]]; ok {
			return map[string]any{"apiVersion": k.apiVersion, "kind": k.kind, "namespace": parts[0], "name": parts[2]}, parts[0]
		}
	}
	return nil, ""
}

// source is who found the result: Cigua, or the tool an imported finding
// came from (import/<format>/<tool>), so a dashboard or a rule on source
// "cigua" does not take another tool's finding for Cigua's.
func source(f domain.Finding) string {
	if f.Imported() {
		return f.Source
	}
	return "cigua"
}

// Render returns one PolicyReport per namespace and a ClusterPolicyReport for
// findings without a namespace (cloud and filesystem assets).
func Render(fs []domain.Finding, now time.Time) []map[string]any {
	byNS := map[string][]any{}
	counts := map[string]int{}
	for _, f := range fs {
		ref, ns := resourceRef(f.Resource.Location)
		props := map[string]any{"remediation": f.Remediation, "location": f.Resource.Location, "asset_kind": f.Resource.Kind}
		// The asset's id lets a reader tie the result to its AIAsset
		// without matching names (ADR-0081).
		if id := f.Attributes["asset_id"]; id != "" {
			props["asset_id"] = id
		}
		r := map[string]any{
			"source": source(f), "policy": string(f.DetectionID), "rule": f.Title, "category": "AI posture",
			"severity": severity(f.Severity), "result": "fail", "scored": true, "message": f.Message,
			"timestamp":  map[string]any{"seconds": now.Unix(), "nanos": int64(0)},
			"properties": props,
		}
		if ref != nil {
			r["resources"] = []any{ref}
		}
		byNS[ns] = append(byNS[ns], r)
		counts[ns]++
	}
	nss := make([]string, 0, len(byNS))
	for ns := range byNS {
		nss = append(nss, ns)
	}
	sort.Strings(nss)
	var out []map[string]any
	for _, ns := range nss {
		meta := map[string]any{"name": ReportName, "labels": map[string]any{"app.kubernetes.io/managed-by": "cigua"}}
		kind := "PolicyReport"
		if ns == "" {
			kind = "ClusterPolicyReport"
		} else {
			meta["namespace"] = ns
		}
		out = append(out, map[string]any{
			"apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": kind, "metadata": meta,
			"summary": Summary(counts[ns]), "results": byNS[ns],
		})
	}
	return out
}

// Summary is the summary of a report with fail results, every one a
// failure (Render writes no other result).
func Summary(fail int) map[string]any {
	return map[string]any{"pass": int64(0), "fail": int64(fail), "warn": int64(0), "error": int64(0), "skip": int64(0)}
}
