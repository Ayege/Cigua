// Package inventory implements InventorySources for AI-SPM: Kubernetes,
// filesystem, zero-code traffic (OTLP spans from OBI / OTel Collector) and
// cloud resources (Cloud Custodian output). AIAssets is the AssetStore that
// keeps the inventory as AIAsset resources.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Kubernetes discovers AI workloads, model serving and agents in a cluster.
type Kubernetes struct {
	Client      client.Client
	TrustDomain string // SPIFFE trust domain (default cluster.local)
	Namespaces  []string
	// PolicyNamespaces are where AgentPolicies are read to decide whether
	// an agent is covered: the operator's policy namespaces (ADR-0047,
	// B217), the only ones the guard loads. Empty:
	// v1alpha1.DefaultPolicyNamespace.
	PolicyNamespaces []string
}

var _ ports.InventorySource = (*Kubernetes)(nil)

// Name implements ports.InventorySource.
func (k *Kubernetes) Name() string { return "kubernetes" }

var imageKinds = []struct {
	re   *regexp.Regexp
	kind domain.AssetKind
	tag  string
}{
	{regexp.MustCompile(`(?i)vllm`), domain.AssetEndpoint, "vllm"},
	{regexp.MustCompile(`(?i)text-generation-inference|/tgi`), domain.AssetEndpoint, "tgi"},
	{regexp.MustCompile(`(?i)ollama`), domain.AssetEndpoint, "ollama"},
	{regexp.MustCompile(`(?i)tritonserver|triton-inference`), domain.AssetEndpoint, "triton"},
	{regexp.MustCompile(`(?i)sglang`), domain.AssetEndpoint, "sglang"},
	{regexp.MustCompile(`(?i)llama[.-]?cpp|llamacpp`), domain.AssetEndpoint, "llama.cpp"},
	{regexp.MustCompile(`(?i)lmdeploy|localai|kserve|huggingface/text-embeddings`), domain.AssetEndpoint, "model-server"},
	{regexp.MustCompile(`(?i)litellm|agentgateway|ai-gateway|agent-router`), domain.AssetEndpoint, "llm-gateway"},
	{regexp.MustCompile(`(?i)mcp[-_]?server|/mcp-|modelcontextprotocol`), domain.AssetMCPServer, "mcp"},
	{regexp.MustCompile(`(?i)goose|langgraph|crewai|autogen|agent`), domain.AssetAgent, "agent"},
}

var secretValue = regexp.MustCompile(`AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|sk-(ant-|proj-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN ([A-Z]+ )?PRIVATE KEY`)

type workload struct {
	kind, ns, name string
	labels, annos  map[string]string
	pod            corev1.PodSpec
	podLabels      map[string]string
}

// unknown is the value of a property whose input list failed (B485).
const unknown = "unknown"

// Discover implements ports.InventorySource. A list that fails does not stop
// the others: Discover returns what they found with the errors, so
// app.DiscoverAssets keeps the assets of a failed list instead of removing
// them, and a property read from a failed list is "unknown" (B485).
func (k *Kubernetes) Discover(ctx context.Context) ([]domain.Asset, error) {
	td := k.TrustDomain
	if td == "" {
		td = "cluster.local"
	}
	var errs []error
	list := func(what string, l client.ObjectList) bool {
		if err := k.Client.List(ctx, l); err != nil {
			errs = append(errs, fmt.Errorf("list %s: %w", what, err))
			return false
		}
		return true
	}
	var wls []workload
	var deps appsv1.DeploymentList
	if list("deployments", &deps) {
		for _, d := range deps.Items {
			wls = append(wls, workload{"Deployment", d.Namespace, d.Name, d.Labels, d.Annotations, d.Spec.Template.Spec, d.Spec.Template.Labels})
		}
	}
	var sts appsv1.StatefulSetList
	if list("statefulsets", &sts) {
		for _, s := range sts.Items {
			wls = append(wls, workload{"StatefulSet", s.Namespace, s.Name, s.Labels, s.Annotations, s.Spec.Template.Spec, s.Spec.Template.Labels})
		}
	}
	var svcs corev1.ServiceList
	var ings networkingv1.IngressList
	var crbs rbacv1.ClusterRoleBindingList
	svcsKnown, ingsKnown, crbsKnown := list("services", &svcs), list("ingresses", &ings), list("clusterrolebindings", &crbs)
	aps, err := v1alpha1.ListInNamespaces(ctx, k.Client, v1alpha1.PolicyNamespaces(v1alpha1.DefaultPolicyNamespace, k.PolicyNamespaces...),
		func(l *v1alpha1.AgentPolicyList) []v1alpha1.AgentPolicy { return l.Items })
	if err != nil {
		errs = append(errs, fmt.Errorf("list agentpolicies: %w", err))
	}
	apsKnown := err == nil
	var sps v1alpha1.ScanPolicyList
	list("scanpolicies", &sps) // a model's "signed" stays "unknown" without them

	var out []domain.Asset
	for _, w := range wls {
		if !k.inScope(w.ns) || len(w.pod.Containers) == 0 {
			continue
		}
		img := w.pod.Containers[0].Image
		kind, tag := classify(w, img)
		if kind == "" {
			continue
		}
		sa := w.pod.ServiceAccountName
		if sa == "" {
			sa = "default"
		}
		props := map[string]string{
			"image": img, "workload": w.kind, propNamespace: w.ns, "serviceaccount": sa,
			"engine": tag, "exposure": unknown, "privileged": fmt.Sprint(privileged(w.pod)),
			"secrets_in_config": fmt.Sprint(literalSecrets(w.pod)), "cluster_admin": unknown,
			"spiffe_id": fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", td, w.ns, sa),
			// Phase 17.8: sandboxing of agents that execute code.
			"runtime_class": runtimeClass(w.pod), "executes_code": fmt.Sprint(executesCode(w.annos, img)),
		}
		if svcsKnown && ingsKnown {
			props["exposure"] = exposure(w, svcs.Items, ings.Items)
		}
		if crbsKnown {
			props["cluster_admin"] = fmt.Sprint(clusterAdmin(w.ns, sa, crbs.Items))
		}
		if a := w.annos["cigua.dev/auth"]; a != "" {
			props["auth"] = a
		} else {
			props["auth"] = "none"
		}
		if kind == domain.AssetAgent {
			switch {
			case !apsKnown:
				props["agent_policy"] = unknown
			case agentPolicyCovers(aps, props["spiffe_id"]):
				props["agent_policy"] = "present"
			default:
				props["agent_policy"] = "none"
			}
		}
		if kind == domain.AssetMCPServer {
			if u := w.annos["cigua.dev/mcp-url"]; u != "" {
				props["url"], props["transport"] = u, "http"
			}
		}
		out = append(out, domain.Asset{Kind: kind, Name: w.name, Location: w.ns + "/" + strings.ToLower(w.kind) + "/" + w.name, Properties: props})
		// Model shipped as a modelcar / OCI image referenced by annotation.
		if m := w.annos["cigua.dev/model-image"]; m != "" {
			out = append(out, modelAsset(m, w.ns, sps.Items))
		}
	}
	isvcs, err := k.kserve(ctx, sps.Items)
	if err != nil {
		errs = append(errs, err)
	}
	return append(out, isvcs...), errors.Join(errs...)
}

func (k *Kubernetes) inScope(ns string) bool {
	if ns == "kube-system" || ns == "kube-public" {
		return false
	}
	if len(k.Namespaces) == 0 {
		return true
	}
	for _, n := range k.Namespaces {
		if n == ns {
			return true
		}
	}
	return false
}

func classify(w workload, img string) (domain.AssetKind, string) {
	for _, l := range []map[string]string{w.labels, w.podLabels} {
		if v := l[labelAssetKind]; v != "" {
			return domain.AssetKind(v), "labeled"
		}
		if l["cigua.dev/agent"] == "true" {
			return domain.AssetAgent, "labeled"
		}
		if l["cigua.dev/mcp-server"] == "true" {
			return domain.AssetMCPServer, "labeled"
		}
	}
	for _, ik := range imageKinds {
		if ik.re.MatchString(img) {
			return ik.kind, ik.tag
		}
	}
	return "", ""
}

func exposure(w workload, svcs []corev1.Service, ings []networkingv1.Ingress) string {
	sel := labels.Set(w.podLabels)
	exposedSvcs := map[string]bool{}
	for _, s := range svcs {
		if s.Namespace != w.ns || len(s.Spec.Selector) == 0 || !labels.SelectorFromSet(s.Spec.Selector).Matches(sel) {
			continue
		}
		if s.Spec.Type == corev1.ServiceTypeLoadBalancer || s.Spec.Type == corev1.ServiceTypeNodePort {
			return "public"
		}
		exposedSvcs[s.Name] = true
	}
	for _, in := range ings {
		if in.Namespace != w.ns {
			continue
		}
		for _, r := range in.Spec.Rules {
			if r.HTTP == nil {
				continue
			}
			for _, p := range r.HTTP.Paths {
				if p.Backend.Service != nil && exposedSvcs[p.Backend.Service.Name] {
					return "public"
				}
			}
		}
	}
	return "cluster"
}

func privileged(p corev1.PodSpec) bool {
	if p.HostNetwork || p.HostPID {
		return true
	}
	for _, c := range append(append([]corev1.Container{}, p.InitContainers...), p.Containers...) {
		if sc := c.SecurityContext; sc != nil && sc.Privileged != nil && *sc.Privileged {
			return true
		}
	}
	return false
}

func literalSecrets(p corev1.PodSpec) bool {
	for _, c := range p.Containers {
		for _, e := range c.Env {
			if e.ValueFrom == nil && secretValue.MatchString(e.Value) {
				return true
			}
		}
	}
	return false
}

func clusterAdmin(ns, sa string, crbs []rbacv1.ClusterRoleBinding) bool {
	for _, b := range crbs {
		if b.RoleRef.Name != "cluster-admin" {
			continue
		}
		for _, s := range b.Subjects {
			if s.Kind == "ServiceAccount" && s.Name == sa && s.Namespace == ns {
				return true
			}
		}
	}
	return false
}

func agentPolicyCovers(aps []v1alpha1.AgentPolicy, id string) bool {
	for _, ap := range aps {
		if domain.AgentMatchesAny(ap.Spec.Agents, id) { // as the guard matches (B192)
			return true
		}
	}
	return false
}

func modelAsset(image, ns string, sps []v1alpha1.ScanPolicy) domain.Asset {
	signed := "unknown"
	for _, sp := range sps {
		if !sp.Spec.RequireSignature {
			continue
		}
		for _, ref := range sp.Spec.ImageReferences {
			if ok, _ := path.Match(ref, strings.SplitN(image, "@", 2)[0]); ok || strings.HasPrefix(image, strings.TrimSuffix(ref, "*")) {
				signed = "enforced"
			}
		}
	}
	return domain.Asset{Kind: domain.AssetModel, Name: image, Location: ns + "/model/" + image,
		Properties: map[string]string{"image": image, "signed": signed, propNamespace: ns}}
}

var isvcGVK = schema.GroupVersionKind{Group: "serving.kserve.io", Version: "v1beta1", Kind: "InferenceServiceList"}

// kserve discovers KServe InferenceServices. KServe that is not installed
// (no match for the kind) is not an error.
func (k *Kubernetes) kserve(ctx context.Context, sps []v1alpha1.ScanPolicy) ([]domain.Asset, error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(isvcGVK)
	if err := k.Client.List(ctx, list); meta.IsNoMatchError(err) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("list kserve inferenceservices: %w", err)
	}
	var out []domain.Asset
	for _, is := range list.Items {
		if !k.inScope(is.GetNamespace()) {
			continue
		}
		uri, _, _ := unstructured.NestedString(is.Object, "spec", "predictor", "model", "storageUri")
		out = append(out, domain.Asset{Kind: domain.AssetEndpoint, Name: is.GetName(), Location: is.GetNamespace() + "/inferenceservice/" + is.GetName(),
			Properties: map[string]string{"engine": "kserve", propNamespace: is.GetNamespace(), "storage_uri": uri, "exposure": "cluster", "auth": "none"}})
		if strings.HasPrefix(uri, "oci://") {
			out = append(out, modelAsset(strings.TrimPrefix(uri, "oci://"), is.GetNamespace(), sps))
		}
	}
	return out, nil
}

func runtimeClass(p corev1.PodSpec) string {
	if p.RuntimeClassName != nil {
		return *p.RuntimeClassName
	}
	return ""
}

// executesCode reports an agent that runs code it generates: declared with
// the cigua.dev/executes-code annotation, or a known code-interpreter image.
func executesCode(annos map[string]string, img string) bool {
	if v, ok := annos["cigua.dev/executes-code"]; ok {
		return v == "true"
	}
	img = strings.ToLower(img)
	for _, s := range []string{"code-interpreter", "jupyter", "open-interpreter", "e2b", "opendevin", "openhands", "sandbox-runtime"} {
		if strings.Contains(img, s) {
			return true
		}
	}
	return false
}
