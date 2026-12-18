// Package argo renders RedTeamCampaigns into Argo Workflows (CNCF Graduated)
// CronWorkflows / Workflows that run `cigua redteam run`.
package argo

import (
	"cmp"
	"encoding/base64"
	"errors"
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

// PluginTLSDir is where a campaign's client certificate Secret is mounted
// (spec.pluginTLSSecret, B558): the plugins file's tls block names tls.crt,
// tls.key and ca.crt in it.
const PluginTLSDir = "/etc/cigua/plugin-tls"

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
	if !domain.PinnedByDigest(image) {
		return fmt.Errorf("image %q is not pinned by digest (want name@sha256:<64 hex>)", image)
	}
	name, digest, _ := strings.Cut(image, "@")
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

// defaultAPI is spec.api when it is empty, as the CRD defaults it.
const defaultAPI = "openai"

// CheckCampaign returns why a campaign's target cannot run: the target rules
// the CRD states in CEL (B464), checked again because Helm never upgrades
// crds/, with the CRD's messages (TestCheckCampaignAgreesWithTheCRD). It
// names the spec fields, not the CLI flags they become.
func CheckCampaign(c *v1alpha1.RedTeamCampaign) error {
	s := c.Spec
	api := cmp.Or(s.API, defaultAPI)
	plugin := s.TargetPlugin != ""
	switch {
	case (s.Target == "") == !plugin:
		return errors.New("set exactly one of target and targetPlugin")
	case s.PluginTLSSecret != "" && s.JudgePluginsConfigMap == "":
		return errors.New("pluginTLSSecret is the certificate of the plugins file's tls block: set judgePluginsConfigMap")
	case plugin && s.JudgePluginsConfigMap == "":
		return errors.New("targetPlugin is an entry of the plugins file: set judgePluginsConfigMap")
	case api == "bedrock" && !plugin && s.AWSCredentialsSecret == "":
		return errors.New("api bedrock signs requests with AWS credentials: set awsCredentialsSecret")
	case api == "http" && !plugin && s.BodyTemplate == "":
		return errors.New("api http needs the request body: set bodyTemplate")
	case (s.AWSCredentialsSecret != "" || s.Region != "") && (api != "bedrock" || plugin):
		return errors.New("awsCredentialsSecret and region apply to api bedrock only, without targetPlugin")
	case (s.BodyTemplate != "" || s.ResponsePath != "") && (api != "http" || plugin):
		return errors.New("bodyTemplate and responsePath apply to api http only, without targetPlugin")
	}
	return nil
}

// Name is the CronWorkflow / Workflow name for a campaign.
func Name(c *v1alpha1.RedTeamCampaign) string { return "cigua-rt-" + c.Name }

// WorkflowSpec renders the workflow that runs one campaign.
func WorkflowSpec(c *v1alpha1.RedTeamCampaign) map[string]any {
	s := c.Spec
	api := cmp.Or(s.API, defaultAPI)
	suite := "full"
	if len(s.Suites) > 0 {
		suite = s.Suites[0]
	}
	target := []any{"--target", s.Target, "--api", api}
	if s.TargetPlugin != "" {
		target = []any{"--target-plugin", s.TargetPlugin}
	}
	args := append([]any{"redteam", "run"}, target...)
	args = append(args, "--suite", suite, "--out", "/tmp/report.json", "--name", c.Name)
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
	if s.Region != "" {
		args = append(args, "--region", s.Region)
	}
	if s.BodyTemplate != "" {
		// Argo reads {{...}} anywhere in a workflow as its own variable, and
		// a body template is made of them: send it encoded.
		args = append(args, "--body-template-base64", base64.StdEncoding.EncodeToString([]byte(s.BodyTemplate)))
	}
	if s.ResponsePath != "" {
		args = append(args, "--response-path", s.ResponsePath)
	}
	// Credentials reach the container only as environment variables from a
	// Secret, never as a value of the spec or an argument.
	var env, volumes []any
	if s.APIKeySecretRef != nil {
		args = append(args, "--api-key-env", "TARGET_API_KEY")
		env = append(env, secretEnv("TARGET_API_KEY", s.APIKeySecretRef.Name, s.APIKeySecretRef.Key, false))
	}
	if s.AWSCredentialsSecret != "" {
		for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"} {
			env = append(env, secretEnv(key, s.AWSCredentialsSecret, key, key == "AWS_SESSION_TOKEN"))
		}
	}
	var mounts []any
	if s.JudgePluginsConfigMap != "" {
		args = append(args, "--plugins", "/etc/cigua/plugins/plugins.yaml")
		mounts = append(mounts, map[string]any{"name": "plugins", "mountPath": "/etc/cigua/plugins", "readOnly": true})
		volumes = append(volumes, map[string]any{"name": "plugins", "configMap": map[string]any{"name": s.JudgePluginsConfigMap}})
	}
	if s.PluginTLSSecret != "" {
		// The client certificate for mTLS to the plugins (B558): the three
		// keys cert-manager writes, read-only, from a Secret of this
		// namespace; none of it is an environment variable or an argument.
		mounts = append(mounts, map[string]any{"name": "plugin-tls", "mountPath": PluginTLSDir, "readOnly": true})
		items := make([]any, 0, 3)
		for _, k := range []string{"tls.crt", "tls.key", "ca.crt"} {
			items = append(items, map[string]any{"key": k, "path": k})
		}
		volumes = append(volumes, map[string]any{"name": "plugin-tls", "secret": map[string]any{"secretName": s.PluginTLSSecret, "items": items}})
	}
	mounts = append(mounts, map[string]any{"name": "tmp", "mountPath": "/tmp"})
	container := map[string]any{
		"image":   cmp.Or(s.Image, DefaultImage),
		"command": []any{"cigua"},
		"args":    args,
		"securityContext": map[string]any{
			"runAsNonRoot": true, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
			"capabilities": map[string]any{"drop": []any{"ALL"}},
		},
		"volumeMounts": mounts,
	}
	if env != nil {
		container["env"] = env
	}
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

// secretEnv is an environment variable taken from a key of a Secret.
func secretEnv(name, secret, key string, optional bool) map[string]any {
	ref := map[string]any{"name": secret, "key": key}
	if optional {
		ref["optional"] = true
	}
	return map[string]any{"name": name, "valueFrom": map[string]any{"secretKeyRef": ref}}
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
