package pluginrt

import (
	"context"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgofake "k8s.io/client-go/kubernetes/fake"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

const (
	scanImage = "ghcr.io/ayege/cigua-modelscan@sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	modelRef  = "oci://ghcr.io/acme/llama@sha256:" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// cluster stands in for the Job controller and the kubelet: a created Job
// gets one pod, finishes with the given condition when it is next read
// (none: it never finishes), and its pod's log is log.
type cluster struct {
	finish batchv1.JobConditionType
	reason string
	log    string
	jobs   []*batchv1.Job // as created
}

func (c *cluster) client(t *testing.T) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(s).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := cl.Create(ctx, obj, opts...); err != nil {
				return err
			}
			if job, ok := obj.(*batchv1.Job); ok {
				c.jobs = append(c.jobs, job.DeepCopy())
				pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: job.Name + "-x", Namespace: job.Namespace,
					Labels: map[string]string{batchv1.JobNameLabel: job.Name}}}
				return cl.Create(ctx, pod)
			}
			return nil
		},
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := cl.Get(ctx, key, obj, opts...); err != nil {
				return err
			}
			if job, ok := obj.(*batchv1.Job); ok && c.finish != "" {
				job.Status.Conditions = []batchv1.JobCondition{{Type: c.finish, Status: corev1.ConditionTrue, Reason: c.reason}}
			}
			return nil
		},
	}).Build()
}

func (c *cluster) Logs(_ context.Context, ns, pod, container string, limit int64) ([]byte, error) {
	if !strings.HasSuffix(pod, "-x") || container != "scanner" || ns != "scans" {
		return nil, apierrors.NewNotFound(corev1.Resource("pods"), pod)
	}
	return []byte(c.log)[:min(int64(len(c.log)), limit)], nil
}

func (c *cluster) runner(t *testing.T, specs ...PluginSpec) (*JobScanners, client.Client) {
	t.Helper()
	cl := c.client(t)
	j, err := NewJobScanners(cl, c, "scans", 2, specs)
	if err != nil {
		t.Fatal(err)
	}
	j.Poll = time.Millisecond
	return j, cl
}

// B274: a scanner runs as a Job that meets SEC-02 (non-root, read-only root,
// no capabilities, no token, limits, a deadline); an OCI artifact is mounted
// read-only, its pod gets the "none" network label, and findings in it name
// the artifact. The Job is deleted after the scan.
func TestJobScannersRunASandboxedJob(t *testing.T) {
	c := &cluster{finish: batchv1.JobComplete, log: "loading model\n" +
		`{"detection_id":"CG-SC-001","message":"pickle imports os.system","location":"/target/model.pkl","severity":"critical"}` + "\n"}
	j, cl := c.runner(t, PluginSpec{Name: "modelscan", Kind: "Scanner", Image: scanImage, Kinds: []string{"model"}, Env: map[string]string{"B": "2", "A": "1"}})
	fs, err := j.Scan(context.Background(), "modelscan", ports.ScanTarget{Kind: "model", Ref: modelRef, Config: map[string]string{"k": "v"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Resource != (domain.Resource{Kind: "file", Name: "model.pkl", Location: modelRef + "/model.pkl"}) ||
		fs[0].Severity != domain.SeverityCritical || fs[0].Source != "modelscan" {
		t.Fatalf("findings %+v", fs)
	}
	job := c.jobs[0]
	pod := job.Spec.Template.Spec
	ctr := pod.Containers[0]
	sc, psc := ctr.SecurityContext, pod.SecurityContext
	for _, check := range []struct {
		what string
		ok   bool
	}{
		{"namespace and name", job.Namespace == "scans" && strings.HasPrefix(job.Name, "cigua-scan-modelscan-")},
		{"labels", job.Spec.Template.Labels[ScannerNetworkLabel] == "none" && job.Spec.Template.Labels[ScannerLabel] == "modelscan" &&
			job.Spec.Template.Labels["app.kubernetes.io/name"] == ScannerAppName},
		{"no token", *pod.AutomountServiceAccountToken == false && pod.ServiceAccountName == DefaultScannerServiceAccount && !*pod.EnableServiceLinks},
		{"non-root", *psc.RunAsNonRoot && *psc.RunAsUser == 65532 && *psc.RunAsGroup == 65532 && *sc.RunAsNonRoot},
		{"seccomp", psc.SeccompProfile.Type == corev1.SeccompProfileTypeRuntimeDefault},
		{"read-only, no privileges", *sc.ReadOnlyRootFilesystem && !*sc.AllowPrivilegeEscalation && !*sc.Privileged && sc.Capabilities.Drop[0] == "ALL"},
		{"limits", ctr.Resources.Limits.Memory().Equal(resource.MustParse("4Gi")) && ctr.Resources.Limits.Cpu().Equal(resource.MustParse("2"))},
		{"tmp", *pod.Volumes[0].EmptyDir.SizeLimit == resource.MustParse("1Gi") && ctr.VolumeMounts[0].MountPath == "/tmp"},
		{"artifact", pod.Volumes[1].Image.Reference == strings.TrimPrefix(modelRef, "oci://") && ctr.VolumeMounts[1].ReadOnly && ctr.VolumeMounts[1].MountPath == "/target"},
		{"env", len(ctr.Env) == 4 && ctr.Env[0].Value == "/target" && ctr.Env[1].Value == `{"k":"v"}` && ctr.Env[2].Name == "A" && ctr.Env[3].Name == "B"},
		{"one try, a deadline, a TTL", *job.Spec.BackoffLimit == 0 && *job.Spec.ActiveDeadlineSeconds == 300 && *job.Spec.TTLSecondsAfterFinished > 0},
		{"never restarted", pod.RestartPolicy == corev1.RestartPolicyNever && ctr.Image == scanImage},
	} {
		if !check.ok {
			t.Errorf("%s: %+v", check.what, job)
		}
	}
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(job), &batchv1.Job{}); !apierrors.IsNotFound(err) {
		t.Errorf("job not deleted: %v", err)
	}
}

// B274: an endpoint scan gets the "endpoint" network label, no volume but
// /tmp, and the URL as its target; the sandbox block sets user and limits.
func TestJobScannersEndpointAndSandbox(t *testing.T) {
	c := &cluster{finish: batchv1.JobComplete}
	j, _ := c.runner(t, PluginSpec{Name: "garak", Kind: "Scanner", Image: scanImage, TimeoutSeconds: 60,
		Sandbox: Sandbox{User: "1000:2000", Memory: "512m", CPUs: "0.5", TmpSize: "64m"}})
	fs, err := j.Scan(context.Background(), "garak", ports.ScanTarget{Ref: "http://chat.ai.svc/v1"})
	if err != nil || len(fs) != 0 {
		t.Fatalf("%v %+v", err, fs)
	}
	pod := c.jobs[0].Spec.Template.Spec
	ctr := pod.Containers[0]
	if c.jobs[0].Spec.Template.Labels[ScannerNetworkLabel] != "endpoint" || len(pod.Volumes) != 1 || ctr.Env[0].Value != "http://chat.ai.svc/v1" {
		t.Errorf("endpoint job: %+v", pod)
	}
	if *pod.SecurityContext.RunAsUser != 1000 || *pod.SecurityContext.RunAsGroup != 2000 ||
		!ctr.Resources.Limits.Memory().Equal(resource.MustParse("512Mi")) || !ctr.Resources.Limits.Cpu().Equal(resource.MustParse("500m")) ||
		*pod.Volumes[0].EmptyDir.SizeLimit != resource.MustParse("64Mi") || *c.jobs[0].Spec.ActiveDeadlineSeconds != 60 {
		t.Errorf("sandbox: %+v", pod)
	}
}

// B274: what cannot run sandboxed in a Job is refused: a command, an image
// or artifact without a digest, a path on the caller's disk.
func TestJobScannersRefuse(t *testing.T) {
	spec := PluginSpec{Name: "modelscan", Kind: "Scanner", Image: scanImage}
	for _, c := range []struct {
		name string
		spec PluginSpec
		want string
	}{
		{"command", PluginSpec{Name: "x", Kind: "Scanner", Command: []string{"scan"}}, "a command cannot run as a Job"},
		{"tag", PluginSpec{Name: "x", Kind: "Scanner", Image: "ghcr.io/ayege/cigua-modelscan:1"}, "not pinned by digest"},
		{"name", PluginSpec{Name: "Model_Scan", Kind: "Scanner", Image: scanImage}, "names its Jobs"},
		{"sandbox", PluginSpec{Name: "x", Kind: "Scanner", Image: scanImage, Sandbox: Sandbox{User: "0"}}, "sandbox.user"},
	} {
		if _, err := NewJobScanners(nil, nil, "scans", 1, []PluginSpec{c.spec}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := NewJobScanners(nil, nil, "", 1, []PluginSpec{spec}); err == nil {
		t.Error("no namespace accepted")
	}
	cl := &cluster{finish: batchv1.JobComplete}
	j, _ := cl.runner(t, spec)
	for ref, want := range map[string]string{
		"/models/llama":                        "not \"/models/llama\"",
		"hf://acme/llama":                      "a scanner Job reads",
		"oci://ghcr.io/acme/llama:1":           "not pinned by digest",
		"oci://ghcr.io/acme/llama@sha256:abcd": "not pinned by digest",
	} {
		if _, err := j.Scan(context.Background(), "modelscan", ports.ScanTarget{Ref: ref}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", ref, err, want)
		}
	}
	if _, err := j.Scan(context.Background(), "other", ports.ScanTarget{Ref: modelRef}); err == nil {
		t.Error("unknown scanner accepted")
	}
	if len(cl.jobs) != 0 {
		t.Errorf("a refused scan created %d jobs", len(cl.jobs))
	}
}

// B274: a failed Job, a log that is too long or holds a line that is not a
// finding, and a Job that never ends are errors (ScanArtifact then fails
// closed), and the Job is deleted in each case.
func TestJobScannersFailures(t *testing.T) {
	ok := `{"detection_id":"CG-SC-001","message":"m","location":"/target/a"}` + "\n"
	for _, c := range []struct {
		name string
		cl   cluster
		want string
	}{
		{"job failed", cluster{finish: batchv1.JobFailed, reason: "DeadlineExceeded", log: ok + "Traceback\nMemoryError\n"}, "job failed: DeadlineExceeded: MemoryError"},
		{"not a finding", cluster{finish: batchv1.JobComplete, log: `{"level":"info"}` + "\n"}, "has no detection_id"},
		{"too long", cluster{finish: batchv1.JobComplete, log: strings.Repeat(ok, maxScannerOutput/len(ok)+1)}, "output is over"},
		{"never ends", cluster{}, "timed out after 1s"},
	} {
		j, cl := c.cl.runner(t, PluginSpec{Name: "modelscan", Kind: "Scanner", Image: scanImage, TimeoutSeconds: 1})
		j.startGrace = time.Millisecond
		_, err := j.Scan(context.Background(), "modelscan", ports.ScanTarget{Ref: modelRef})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
		var jobs batchv1.JobList
		if err := cl.List(context.Background(), &jobs); err != nil || len(jobs.Items) != 0 {
			t.Errorf("%s: jobs left: %v %d", c.name, err, len(jobs.Items))
		}
	}
}

// B274: maxJobs caps the Jobs that run at once; a scan waits for a slot
// until its context ends.
func TestJobScannersCapJobs(t *testing.T) {
	c := &cluster{finish: batchv1.JobComplete}
	j, _ := c.runner(t, PluginSpec{Name: "modelscan", Kind: "Scanner", Image: scanImage})
	j.slots <- struct{}{}
	j.slots <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := j.Scan(ctx, "modelscan", ports.ScanTarget{Ref: modelRef}); err == nil || !strings.Contains(err.Error(), "no Job slot") {
		t.Fatalf("scan past the cap: %v", err)
	}
	<-j.slots
	if _, err := j.Scan(context.Background(), "modelscan", ports.ScanTarget{Ref: modelRef}); err != nil {
		t.Fatal(err)
	}
}

func TestClientsetLogs(t *testing.T) {
	cs := clientgofake.NewClientset(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "scans"}})
	out, err := ClientsetLogs{Clientset: cs}.Logs(context.Background(), "scans", "p", "scanner", 4)
	if err != nil || string(out) != "fake" { // the fake API server answers "fake logs"
		t.Fatalf("%q %v", out, err)
	}
}
