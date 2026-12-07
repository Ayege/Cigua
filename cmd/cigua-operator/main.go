// Command cigua-operator reconciles Cigua CRDs: ScanPolicy -> Kyverno
// ClusterPolicy, SkillTrust lifecycle (more reconcilers join in later phases).
package main

import (
	"errors"
	"flag"
	"os"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/ayege/cigua/adapters/inbound/k8s"
	"github.com/ayege/cigua/adapters/outbound/inventory"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/ports"
)

func main() {
	metrics := flag.String("metrics-bind-address", ":8080", "metrics endpoint")
	probes := flag.String("health-probe-bind-address", ":8081", "health probe endpoint")
	leader := flag.Bool("leader-elect", false, "enable leader election")
	ns := flag.String("namespace", "cigua-system", "namespace of the guard ConfigMap")
	cmName := flag.String("guard-config", "cigua-guard-config", "guard ConfigMap name")
	invEvery := flag.Duration("inventory-interval", 5*time.Minute, "AI inventory and posture interval (0 disables)")
	trustDomain := flag.String("trust-domain", "cluster.local", "SPIFFE trust domain")
	policyNS := flag.String("policy-namespaces", "", "comma-separated namespaces whose SecurityProfiles, GatewayPolicies, AgentPolicies and AgentQuarantines count (default: -namespace); objects elsewhere are ignored (B193)")
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	log := ctrl.Log.WithName("cigua-operator")

	scheme := runtime.NewScheme()
	must(clientgoscheme.AddToScheme(scheme))
	must(v1alpha1.AddToScheme(scheme))

	var nss []string
	for _, n := range strings.Split(*policyNS, ",") {
		if n = strings.TrimSpace(n); n != "" {
			nss = append(nss, n)
		}
	}
	if len(nss) == 0 { // never an empty map: the cache reads that as every namespace
		nss = []string{*ns}
	}
	if *ns == "" { // nor an empty key: that is every namespace too
		must(errors.New("-namespace must name a namespace"))
	}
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
	must((&k8s.RedTeamCampaignReconciler{Client: mgr.GetClient()}).SetupWithManager(mgr))
	must((&k8s.GuardConfigReconciler{Client: mgr.GetClient(), Namespace: *ns, Name: *cmName, PolicyNamespaces: nss}).SetupWithManager(mgr))
	must((&k8s.QuarantineReconciler{Client: mgr.GetClient(), TrustDomain: *trustDomain, PolicyNamespaces: nss}).SetupWithManager(mgr))
	if *invEvery > 0 {
		pol, err := opa.New()
		must(err)
		cat := catalog.Default()
		must(mgr.Add(&k8s.InventoryLoop{Client: mgr.GetClient(), Interval: *invEvery, Fallback: *ns,
			Discover: &app.DiscoverAssets{Clock: sys.Clock{}, Sources: []ports.InventorySource{&inventory.Kubernetes{Client: mgr.GetClient(), TrustDomain: *trustDomain}}},
			Posture:  &app.EvaluatePosture{Policy: pol, Catalog: cat, Clock: sys.Clock{}, IDs: sys.IDGen{}}}))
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
