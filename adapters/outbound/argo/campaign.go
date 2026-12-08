// Package argo renders RedTeamCampaigns into Argo Workflows (CNCF Graduated)
// CronWorkflows / Workflows that run `cigua redteam run`.
package argo

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/commalist"
)

// GVKs of the rendered objects.
var (
	CronWorkflowGVK = schema.GroupVersionKind{Group: "argoproj.io", Version: "v1alpha1", Kind: "CronWorkflow"}
	WorkflowGVK     = schema.GroupVersionKind{Group: "argoproj.io", Version: "v1alpha1", Kind: "Workflow"}
)

// CampaignLabel links workflows to their RedTeamCampaign.
const CampaignLabel = "cigua.dev/campaign"

// Service accounts of a campaign's pod, in the campaign's namespace
// (ADR-0051). The campaign container runs as ServiceAccount with no token
// mounted: `cigua redteam run` never calls the Kubernetes API. Argo mounts
// the token of ExecutorServiceAccount into its own init and wait containers
// only, which write the run's result (workflowtaskresults).
const (
	ServiceAccount         = "cigua-redteam"
	ExecutorServiceAccount = "cigua-redteam-executor"
)

// DefaultImage is the cigua image used when the campaign does not set one
// (the CLI; the operator passes its -campaign-default-image).
var DefaultImage = "ghcr.io/ayege/cigua:latest"

// Images is the operator's list of images a campaign's spec.image may name
// (ADR-0051). An entry is one image by digest
// ("ghcr.io/ayege/cigua@sha256:<64 hex>") or a repository
// ("ghcr.io/ayege/cigua"), which allows any digest of it. Names are compared
// as written: "nginx" and "docker.io/library/nginx" differ.
type Images []string

// ParseImages reads a comma-separated list of entries. An entry that is
// neither a repository nor a repository by digest is an error, so a tag
// never widens the list by accident.
func ParseImages(list string) (Images, error) {
	var out Images
	for _, e := range commalist.Split(list) {
		name, digest, pinned := strings.Cut(e, "@")
		switch {
		case strings.ContainsAny(e, " \t\n"), name == "":
			return nil, fmt.Errorf("campaign image %q: want a repository or repository@sha256:<64 hex>", e)
		case pinned && !domain.ValidDigest(digest):
			return nil, fmt.Errorf("campaign image %q: the digest must be sha256: and 64 lowercase hex characters", e)
		case !pinned && repository(name) != name:
			return nil, fmt.Errorf("campaign image %q: a tag is not an entry; name the repository or one digest", e)
		}
		out = append(out, e)
	}
	return out, nil
}

// Check returns nil when image may run a campaign: it is pinned by digest
// (name[:tag]@sha256:<64 hex>) and an entry names its repository or the
// same repository and digest.
func (l Images) Check(image string) error {
	name, digest, ok := strings.Cut(image, "@")
	if !ok || name == "" || !domain.ValidDigest(digest) || strings.ContainsAny(image, " \t\n") {
		return fmt.Errorf("image %q is not pinned by digest (want name@sha256:<64 hex>)", image)
	}
	repo := repository(name)
	for _, e := range l {
		en, ed, pinned := strings.Cut(e, "@")
		if repository(en) == repo && (!pinned || ed == digest) {
			return nil
		}
	}
	return fmt.Errorf("image %q is not on the operator's campaign image list (-campaign-images)", image)
}

// repository strips a tag from an image name; a port in the registry host
// ("localhost:5000/cigua") is not a tag.
func repository(name string) string {
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		return name[:i]
	}
	return name
}

// Name is the CronWorkflow / Workflow name for a campaign.
func Name(c *v1alpha1.RedTeamCampaign) string { return "cigua-rt-" + c.Name }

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
		if s.BaselineLibrary != "" {
			args = append(args, "--baseline-library", s.BaselineLibrary)
		}
	}
	if s.MaxProbeErrors > 0 {
		args = append(args, "--max-probe-errors", strconv.Itoa(s.MaxProbeErrors))
	}
	if len(s.RefusalStatuses) > 0 {
		codes := make([]string, len(s.RefusalStatuses))
		for i, n := range s.RefusalStatuses {
			codes[i] = strconv.Itoa(n)
		}
		args = append(args, "--refusal-status", strings.Join(codes, ","))
	}
	container := map[string]any{
		"image":   cmp.Or(s.Image, DefaultImage),
		"command": []any{"cigua"},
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
		args = append(args, "--plugins", "/etc/cigua/plugins/plugins.yaml")
		container["args"] = args
		container["volumeMounts"] = []any{map[string]any{"name": "plugins", "mountPath": "/etc/cigua/plugins", "readOnly": true}}
		volumes = append(volumes, map[string]any{"name": "plugins", "configMap": map[string]any{"name": s.JudgePluginsConfigMap}})
	}
	container["volumeMounts"] = append(asSlice(container["volumeMounts"]), map[string]any{"name": "tmp", "mountPath": "/tmp"})
	volumes = append(volumes, map[string]any{"name": "tmp", "emptyDir": map[string]any{}})
	return map[string]any{
		"entrypoint":         "campaign",
		"serviceAccountName": ServiceAccount,
		// No token in the campaign container (ADR-0051); Argo requires an
		// executor service account when the token is off.
		"automountServiceAccountToken": false,
		"executor":                     map[string]any{"serviceAccountName": ExecutorServiceAccount},
		"activeDeadlineSeconds":        int64(3600),
		"volumes":                      volumes,
		"podGC":                        map[string]any{"strategy": "OnWorkflowSuccess"},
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
			"labels": map[string]any{CampaignLabel: c.Name, "app.kubernetes.io/managed-by": "cigua"}},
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
			"labels": map[string]any{CampaignLabel: c.Name, "app.kubernetes.io/managed-by": "cigua"}},
		"spec": WorkflowSpec(c),
	}
}
