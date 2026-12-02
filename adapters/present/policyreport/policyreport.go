// Package policyreport renders posture findings as Kubernetes Policy Reports
// (wgpolicyk8s.io/v1alpha2), the format Kyverno and policy dashboards read.
package policyreport

import (
	"sort"
	"strings"
	"time"

	"github.com/thureon/thureon/core/domain"
)

// ReportName is the PolicyReport name Thureon owns in each namespace.
const ReportName = "thureon-ai-posture"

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

var workloadKinds = map[string]string{"deployment": "Deployment", "statefulset": "StatefulSet", "inferenceservice": "InferenceService"}
var workloadAPIs = map[string]string{"Deployment": "apps/v1", "StatefulSet": "apps/v1", "InferenceService": "serving.kserve.io/v1beta1"}

// resourceRef parses "ns/deployment/name" locations into an object reference.
func resourceRef(loc string) (map[string]any, string) {
	parts := strings.SplitN(loc, "/", 3)
	if len(parts) == 3 {
		if k, ok := workloadKinds[parts[1]]; ok {
			return map[string]any{"apiVersion": workloadAPIs[k], "kind": k, "namespace": parts[0], "name": parts[2]}, parts[0]
		}
	}
	return nil, ""
}

// Render returns one PolicyReport per namespace and a ClusterPolicyReport for
// findings without a namespace (cloud and filesystem assets).
func Render(fs []domain.Finding, now time.Time) []map[string]any {
	byNS := map[string][]any{}
	counts := map[string]int{}
	for _, f := range fs {
		ref, ns := resourceRef(f.Resource.Location)
		r := map[string]any{
			"source": "thureon", "policy": string(f.DetectionID), "rule": f.Title, "category": "AI posture",
			"severity": severity(f.Severity), "result": "fail", "scored": true, "message": f.Message,
			"timestamp":  map[string]any{"seconds": now.Unix(), "nanos": int64(0)},
			"properties": map[string]any{"remediation": f.Remediation, "location": f.Resource.Location, "asset_kind": f.Resource.Kind},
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
		meta := map[string]any{"name": ReportName, "labels": map[string]any{"app.kubernetes.io/managed-by": "thureon"}}
		kind := "PolicyReport"
		if ns == "" {
			kind = "ClusterPolicyReport"
		} else {
			meta["namespace"] = ns
		}
		out = append(out, map[string]any{
			"apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": kind, "metadata": meta,
			"summary": map[string]any{"pass": int64(0), "fail": int64(counts[ns]), "warn": int64(0), "error": int64(0), "skip": int64(0)},
			"results": byNS[ns],
		})
	}
	return out
}
