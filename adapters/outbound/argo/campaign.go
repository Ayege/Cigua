// Package argo renders RedTeamCampaigns into Argo Workflows (CNCF Graduated)
// CronWorkflows / Workflows that run `thureon redteam run`.
package argo

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/thureon/thureon/api/v1alpha1"
)

// GVKs of the rendered objects.
var (
	CronWorkflowGVK = schema.GroupVersionKind{Group: "argoproj.io", Version: "v1alpha1", Kind: "CronWorkflow"}
	WorkflowGVK     = schema.GroupVersionKind{Group: "argoproj.io", Version: "v1alpha1", Kind: "Workflow"}
)

// CampaignLabel links workflows to their RedTeamCampaign.
const CampaignLabel = "thureon.dev/campaign"

// DefaultImage is the thureon image used when the campaign does not set one.
var DefaultImage = "ghcr.io/thureon/thureon:latest"

// Name is the CronWorkflow / Workflow name for a campaign.
func Name(c *v1alpha1.RedTeamCampaign) string { return "thureon-rt-" + c.Name }

// WorkflowSpec renders the workflow that runs one campaign.
func WorkflowSpec(c *v1alpha1.RedTeamCampaign) map[string]any {
	s := c.Spec
	api := s.API
	if api == "" {
		api = "openai"
	}
	suite := "full"
	if len(s.Suites) > 0 {
		suite = s.Suites[0]
	}
	args := []any{"redteam", "run", "--target", s.Target, "--api", api, "--suite", suite, "--out", "/tmp/report.json", "--name", c.Name}
	if s.Model != "" {
		args = append(args, "--model", s.Model)
	}
	if s.Baseline != nil {
		args = append(args, "--baseline-risk", fmt.Sprint(*s.Baseline))
	}
	container := map[string]any{
		"image":   or(s.Image, DefaultImage),
		"command": []any{"thureon"},
		"args":    args,
		"securityContext": map[string]any{
			"runAsNonRoot": true, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
			"capabilities": map[string]any{"drop": []any{"ALL"}},
		},
	}
	var volumes []any
	if s.APIKeySecretRef != nil {
		args = append(args, "--api-key-env", "TARGET_API_KEY")
		container["args"] = args
		container["env"] = []any{map[string]any{"name": "TARGET_API_KEY", "valueFrom": map[string]any{
			"secretKeyRef": map[string]any{"name": s.APIKeySecretRef.Name, "key": s.APIKeySecretRef.Key}}}}
	}
	if s.JudgePluginsConfigMap != "" {
		args = append(args, "--plugins", "/etc/thureon/plugins/plugins.yaml")
		container["args"] = args
		container["volumeMounts"] = []any{map[string]any{"name": "plugins", "mountPath": "/etc/thureon/plugins", "readOnly": true}}
		volumes = append(volumes, map[string]any{"name": "plugins", "configMap": map[string]any{"name": s.JudgePluginsConfigMap}})
	}
	container["volumeMounts"] = append(asSlice(container["volumeMounts"]), map[string]any{"name": "tmp", "mountPath": "/tmp"})
	volumes = append(volumes, map[string]any{"name": "tmp", "emptyDir": map[string]any{}})
	return map[string]any{
		"entrypoint":            "campaign",
		"serviceAccountName":    "thureon-redteam",
		"activeDeadlineSeconds": int64(3600),
		"volumes":               volumes,
		"podGC":                 map[string]any{"strategy": "OnWorkflowSuccess"},
		"templates": []any{map[string]any{
			"name":      "campaign",
			"container": container,
			"outputs": map[string]any{"parameters": []any{map[string]any{
				"name": "report", "valueFrom": map[string]any{"path": "/tmp/report.json"},
			}}},
		}},
	}
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

// CronWorkflow renders a scheduled campaign.
func CronWorkflow(c *v1alpha1.RedTeamCampaign) (map[string]any, error) {
	if strings.TrimSpace(c.Spec.Schedule) == "" {
		return nil, fmt.Errorf("campaign %s has no schedule", c.Name)
	}
	return map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "CronWorkflow",
		"metadata": map[string]any{"name": Name(c), "namespace": c.Namespace,
			"labels": map[string]any{CampaignLabel: c.Name, "app.kubernetes.io/managed-by": "thureon"}},
		"spec": map[string]any{
			"schedules":                  []any{c.Spec.Schedule},
			"concurrencyPolicy":          "Forbid",
			"successfulJobsHistoryLimit": int64(3),
			"failedJobsHistoryLimit":     int64(3),
			"workflowMetadata":           map[string]any{"labels": map[string]any{CampaignLabel: c.Name}},
			"workflowSpec":               WorkflowSpec(c),
		},
	}, nil
}

// Workflow renders a one-shot campaign run.
func Workflow(c *v1alpha1.RedTeamCampaign) map[string]any {
	return map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Workflow",
		"metadata": map[string]any{"name": Name(c), "namespace": c.Namespace,
			"labels": map[string]any{CampaignLabel: c.Name, "app.kubernetes.io/managed-by": "thureon"}},
		"spec": WorkflowSpec(c),
	}
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
