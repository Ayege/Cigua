// Command thureon-operator reconciles Thureon CRDs: ScanPolicy -> Kyverno
// ClusterPolicy, SkillTrust lifecycle (more reconcilers join in later phases).
package main

import (
	"flag"
	"os"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/thureon/thureon/adapters/inbound/k8s"
	"github.com/thureon/thureon/api/v1alpha1"
)

func main() {
	metrics := flag.String("metrics-bind-address", ":8080", "metrics endpoint")
	probes := flag.String("health-probe-bind-address", ":8081", "health probe endpoint")
	leader := flag.Bool("leader-elect", false, "enable leader election")
	ns := flag.String("namespace", "thureon-system", "namespace of the guard ConfigMap")
	cmName := flag.String("guard-config", "thureon-guard-config", "guard ConfigMap name")
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	log := ctrl.Log.WithName("thureon-operator")

	scheme := runtime.NewScheme()
	must(clientgoscheme.AddToScheme(scheme))
	must(v1alpha1.AddToScheme(scheme))

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: *metrics},
		HealthProbeBindAddress: *probes,
		LeaderElection:         *leader,
		LeaderElectionID:       "thureon-operator.thureon.dev",
	})
	if err != nil {
		log.Error(err, "manager")
		os.Exit(1)
	}
	must((&k8s.ScanPolicyReconciler{Client: mgr.GetClient()}).SetupWithManager(mgr))
	must((&k8s.SkillTrustReconciler{Client: mgr.GetClient()}).SetupWithManager(mgr))
	must((&k8s.RedTeamCampaignReconciler{Client: mgr.GetClient()}).SetupWithManager(mgr))
	must((&k8s.GuardConfigReconciler{Client: mgr.GetClient(), Namespace: *ns, Name: *cmName}).SetupWithManager(mgr))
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
