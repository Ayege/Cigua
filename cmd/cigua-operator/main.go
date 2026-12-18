// Command cigua-operator reconciles Cigua CRDs: ScanPolicy -> Kyverno
// ClusterPolicy, SkillTrust lifecycle (more reconcilers join in later phases).
package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/ayege/cigua/adapters/inbound/k8s"
	"github.com/ayege/cigua/adapters/outbound/argo"
	"github.com/ayege/cigua/adapters/outbound/inventory"
	"github.com/ayege/cigua/adapters/outbound/kubestate"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/wiring"
)

func main() {
	metrics := flag.String("metrics-bind-address", ":8080", "metrics endpoint `ADDR`")
	probes := flag.String("health-probe-bind-address", ":8081", "health probe endpoint `ADDR`")
	leader := flag.Bool("leader-elect", false, "enable leader election")
	ns := flag.String("namespace", "cigua-system", "`NAMESPACE` of the guard ConfigMap")
	cmName := flag.String("guard-config", "cigua-guard-config", "guard ConfigMap `NAME`")
	invEvery := flag.Duration("inventory-interval", 5*time.Minute, "AI inventory and posture interval (0 disables)")
	trustDomain := flag.String("trust-domain", "cluster.local", "SPIFFE trust `DOMAIN`")
	policyNS := flag.String("policy-namespaces", "", "comma-separated `NAMESPACES` whose SecurityProfiles, GatewayPolicies, AgentPolicies and AgentQuarantines count (default: -namespace); objects elsewhere are ignored (B193)")
	campaignNS := flag.String("campaign-namespaces", "", "comma-separated `NAMESPACES` where RedTeamCampaigns run (default: -namespace); a campaign elsewhere is refused with an event (ADR-0051)")
	campaignImages := flag.String("campaign-images", "", "comma-separated `IMAGES` a RedTeamCampaign's spec.image may name: a repository (any digest of it) or repository@sha256:<64 hex>; empty: only campaigns without spec.image run (ADR-0051)")
	campaignDefault := flag.String("campaign-default-image", argo.DefaultImage, "`IMAGE` of a RedTeamCampaign without spec.image")
	policyBundle := flag.String("policy-bundle", "", "ConfigMap `NAME` in -namespace holding a signed policy bundle (.rego files and bundle.dsse); rendered into -policy-bundle-render only when it verifies (ADR-0045)")
	policyRender := flag.String("policy-bundle-render", "cigua-guard-policy", "ConfigMap `NAME` the guards mount at -policy-dir")
	var policyKeys stringList
	flag.Var(&policyKeys, "policy-key", "public key PEM `FILE` trusted to sign the policy bundle (repeatable)")
	allowUnsigned := flag.Bool("allow-unsigned-policy", false, "render a policy bundle without a verified signature (the guard needs the same flag and reports coverage gap CG-POS-027)")
	plugins := flag.String("plugins", "", "the guards' plugins `FILE`: the detectors and extractors the policy review rates coverage with (B308; empty: no detector or extractor plugins)")
	pluginIndex := flag.String("plugin-index", "", "plugin index `FILE` with the ids each plugin covers (default "+wiring.PluginIndexDefault+")")
	scorecards := flag.String("scorecards", "", "`DIR` of Bench scorecards the policy review rates detectors with (default "+wiring.ScorecardDirDefault+")")
	pluginStatus := flag.String("plugin-status", "", "ConfigMap `NAME` in -namespace where the guards publish the detector plugins that answered them; the policy review rates a plugin it cannot call itself on that report (B575; empty: none is read)")
	pluginStatusAge := flag.Duration("plugin-status-max-age", wiring.PluginStatusMaxAge, "how old a plugin's entry in -plugin-status may be and still count; an older one reads as configured")
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	wiring.NameLibraryFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	log := ctrl.Log.WithName("cigua-operator")

	scheme := runtime.NewScheme()
	must(clientgoscheme.AddToScheme(scheme))
	must(v1alpha1.AddToScheme(scheme))

	if *ns == "" { // an empty cache key is every namespace
		must(errors.New("-namespace must name a namespace"))
	}
	// Never an empty list: an empty cache map reads every namespace.
	nss := v1alpha1.PolicyNamespaces(*ns, *policyNS)
	// The policy kinds are cached from the policy namespaces only, so an
	// object elsewhere is never read (B193, ADR-0047).
	scoped := map[string]cache.Config{}
	for _, n := range nss {
		scoped[n] = cache.Config{}
	}
	byObject := map[client.Object]cache.ByObject{}
	for _, o := range []client.Object{&v1alpha1.SecurityProfile{}, &v1alpha1.GatewayPolicy{}, &v1alpha1.AgentPolicy{}, &v1alpha1.AgentQuarantine{}} {
		byObject[o] = cache.ByObject{Namespaces: scoped}
	}
	// ConfigMaps are read and written in -namespace only: the chart grants
	// them by a Role there, not cluster-wide (B217).
	byObject[&corev1.ConfigMap{}] = cache.ByObject{Namespaces: map[string]cache.Config{*ns: {}}}
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Cache:                  cache.Options{ByObject: byObject},
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: *metrics},
		HealthProbeBindAddress: *probes,
		LeaderElection:         *leader,
		LeaderElectionID:       "cigua-operator.cigua.dev",
	})
	if err != nil {
		log.Error(err, "manager")
		os.Exit(1)
	}
	must((&k8s.ScanPolicyReconciler{Client: mgr.GetClient()}).SetupWithManager(mgr))
	must((&k8s.SkillTrustReconciler{Client: mgr.GetClient()}).SetupWithManager(mgr))
	// Campaigns run only in the campaign namespaces, where the chart grants
	// Workflows by a Role, and only with listed images (ADR-0051). Workflows
	// are read uncached (unstructured) and watched through the reconciler's
	// own cache of those namespaces (B112), so the Roles suffice.
	images, err := argo.ParseImages(*campaignImages)
	must(err)
	must((&k8s.RedTeamCampaignReconciler{Client: mgr.GetClient(), Namespaces: v1alpha1.PolicyNamespaces(*ns, *campaignNS),
		Images: images, DefaultImage: *campaignDefault}).SetupWithManager(mgr))
	// The guard's own per-object checks: an invalid object is left out with
	// an event instead of freezing every guard's config (B194).
	must((&k8s.GuardConfigReconciler{Client: mgr.GetClient(), Namespace: *ns, Name: *cmName, PolicyNamespaces: nss,
		Checks: wiring.ConfigChecks{}}).SetupWithManager(mgr))
	must((&k8s.QuarantineReconciler{Client: mgr.GetClient(), TrustDomain: *trustDomain, PolicyNamespaces: nss}).SetupWithManager(mgr))
	if *policyBundle != "" {
		// Signed policy bundles only (ADR-0045): the guards' own check, run
		// before the bundle reaches the ConfigMap they mount.
		check, err := wiring.PolicyBundleCheck(wiring.PolicyTrust{Keys: policyKeys, AllowUnsigned: *allowUnsigned})
		must(err)
		must((&k8s.PolicyBundleReconciler{Client: mgr.GetClient(), Namespace: *ns, Source: *policyBundle, Name: *policyRender,
			Check: check}).SetupWithManager(mgr))
	}
	if *invEvery > 0 {
		pol, err := opa.New()
		must(err)
		cat := catalog.Default()
		files := wiring.CoverageFiles{Plugins: *plugins, Index: wiring.PluginIndexPath(*pluginIndex), Scorecards: wiring.ScorecardDir(*scorecards),
			Probe: wiring.ProbeDetectors}
		if *pluginStatus != "" {
			status := &kubestate.PluginStatus{Reader: mgr.GetClient(), Namespace: *ns, Name: *pluginStatus}
			files.Published = func(ctx context.Context) (map[string]ports.DetectorAnswer, error) {
				return status.Read(ctx, time.Now(), *pluginStatusAge)
			}
		}
		must(mgr.Add(&k8s.InventoryLoop{Client: mgr.GetClient(), Interval: *invEvery, Fallback: *ns, Unpublished: k8s.UnpublishedFindings(ctrlmetrics.Registry),
			Discover: &app.DiscoverAssets{Clock: sys.Clock{}, Sources: []ports.InventorySource{&inventory.Kubernetes{Client: mgr.GetClient(), TrustDomain: *trustDomain, PolicyNamespaces: nss}},
				Store: &inventory.AIAssets{Client: mgr.GetClient(), Namespace: *ns}},
			Posture: &app.EvaluatePosture{Policy: pol, Catalog: cat, Clock: sys.Clock{}, IDs: sys.IDGen{}},
			// Coverage gaps and weak settings of the policy objects, rated
			// as `cigua coverage` rates them (ADR-0018 item 3, B308).
			Policies: files, PolicyNamespaces: nss,
			ReviewFailed: k8s.PolicyReviewFailed(ctrlmetrics.Registry)}))
	}
	for _, r := range extraReconcilers {
		must(r(mgr))
	}
	must(mgr.AddHealthzCheck("healthz", healthz.Ping))
	must(mgr.AddReadyzCheck("readyz", healthz.Ping))
	log.Info("starting")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		log.Error(err, "manager stopped")
		os.Exit(1)
	}
}

// extraReconcilers are registered by later phases (inventory, campaigns).
var extraReconcilers []func(ctrl.Manager) error

func must(err error) {
	if err != nil {
		ctrl.Log.Error(err, "setup")
		os.Exit(1)
	}
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }
