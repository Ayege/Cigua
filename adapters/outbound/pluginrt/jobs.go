package pluginrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Labels of a scanner Job and its pod. The chart's NetworkPolicies select
// the pods by them: every scanner pod gets no ingress and no egress, and a
// pod with ScannerNetworkLabel "endpoint" may reach the endpoints the chart
// lists (B274).
const (
	ScannerAppName      = "cigua-scanner"
	ScannerLabel        = "cigua.dev/scanner"
	ScannerNetworkLabel = "cigua.dev/scanner-network"
)

// DefaultScannerServiceAccount runs scanner pods: it has no token and no
// rights (the chart creates it).
const DefaultScannerServiceAccount = "cigua-scanner"

// targetMount is where a scanner Job sees an OCI artifact it scans.
const targetMount = "/target"

// PodLogs reads a container's log: in a cluster, stdout and stderr as one
// stream. It returns at most limit bytes.
type PodLogs interface {
	Logs(ctx context.Context, namespace, pod, container string, limit int64) ([]byte, error)
}

// ClientsetLogs reads pod logs through the Kubernetes API (pods/log).
type ClientsetLogs struct{ Clientset kubernetes.Interface }

// Logs implements PodLogs.
func (c ClientsetLogs) Logs(ctx context.Context, namespace, pod, container string, limit int64) ([]byte, error) {
	rc, err := c.Clientset.CoreV1().Pods(namespace).GetLogs(pod, &corev1.PodLogOptions{Container: container, LimitBytes: &limit}).Stream(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

// JobScanners implements ports.ScannerRunner by running each image-based
// Scanner plugin as a Kubernetes Job (B274, ADR-0046 amendment): the pod
// runs as a non-root user on a read-only root filesystem, without
// capabilities, privilege escalation or a service account token, with the
// plugin's sandbox limits, and with a deadline. It reads the target from
// CIGUA_TARGET and CIGUA_CONFIG and writes findings as JSON lines to stdout,
// as it does locally; the runner reads them from the pod's log.
//
// A target is an OCI artifact pinned by digest (oci://name@sha256:...),
// which the kubelet mounts read-only at /target (an image volume, Kubernetes
// 1.35 or later), or an http(s) endpoint, which the scanner calls. Nothing
// else reaches a Job: a path names a file on the caller's disk.
type JobScanners struct {
	Client client.Client
	Logs   PodLogs
	// Namespace is where the Jobs run.
	Namespace string
	// ServiceAccount runs the pods (default DefaultScannerServiceAccount).
	ServiceAccount string
	// Poll is how often a running Job is read (default 2 s).
	Poll time.Duration

	specs map[string]PluginSpec
	refs  []ports.ScannerRef
	slots chan struct{}
	// startGrace is how long past the plugin's timeout the runner waits
	// for a Job: its deadline starts with it, after the pod is scheduled
	// and the images are pulled (default a minute).
	startGrace time.Duration
}

var _ ports.ScannerRunner = (*JobScanners)(nil)

// NewJobScanners builds a runner for Scanner plugin specs. Each must name
// an image pinned by digest and no command: a command would run in the
// caller's own pod, outside the sandbox. maxJobs caps the Jobs that run at
// once (at least 1); a scan beyond it waits for a slot.
func NewJobScanners(c client.Client, logs PodLogs, namespace string, maxJobs int, specs []PluginSpec) (*JobScanners, error) {
	if namespace == "" {
		return nil, errors.New("scanner jobs: a namespace is required")
	}
	j := &JobScanners{Client: c, Logs: logs, Namespace: namespace, specs: map[string]PluginSpec{},
		slots: make(chan struct{}, max(maxJobs, 1)), startGrace: time.Minute}
	for _, s := range specs {
		switch {
		case len(s.Command) > 0:
			return nil, fmt.Errorf("scanner %s: a command cannot run as a Job; name an image", s.Name)
		case !pinned(s.Image):
			return nil, fmt.Errorf("scanner %s: image %q is not pinned by digest (want name@sha256:<64 hex>)", s.Name, s.Image)
		case !jobName.MatchString(s.Name):
			return nil, fmt.Errorf("scanner %s: the name names its Jobs: lowercase letters, digits and '-', at most 40 characters", s.Name)
		}
		if err := checkSandbox(s); err != nil {
			return nil, err
		}
		j.specs[s.Name] = s
		j.refs = append(j.refs, ports.ScannerRef{Name: s.Name, Kinds: s.Kinds})
	}
	return j, nil
}

// jobName bounds a scanner name so that "cigua-scan-<name>-<suffix>" is a
// valid Job name and label value.
var jobName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)

// pinned reports an image or artifact reference pinned by digest.
func pinned(ref string) bool {
	name, digest, ok := strings.Cut(ref, "@")
	return ok && name != "" && domain.ValidDigest(digest) && !strings.ContainsAny(ref, " \t\n")
}

// Scanners implements ports.ScannerRunner.
func (j *JobScanners) Scanners() []ports.ScannerRef { return j.refs }

// Scan implements ports.ScannerRunner. The Job is deleted when the scan
// ends, whatever its outcome.
func (j *JobScanners) Scan(ctx context.Context, name string, t ports.ScanTarget) ([]domain.Finding, error) {
	s, ok := j.specs[name]
	if !ok {
		return nil, fmt.Errorf("unknown scanner %q", name)
	}
	artifact, isOCI := strings.CutPrefix(t.Ref, "oci://")
	endpoint := !isOCI
	switch {
	case endpoint && !strings.HasPrefix(t.Ref, "http://") && !strings.HasPrefix(t.Ref, "https://"):
		return nil, fmt.Errorf("scanner %s: a scanner Job reads an oci:// artifact by digest or calls an http(s) endpoint, not %q", name, t.Ref)
	case !endpoint && !pinned(artifact):
		return nil, fmt.Errorf("scanner %s: %q is not pinned by digest (want oci://name@sha256:<64 hex>)", name, t.Ref)
	}
	timeout := time.Duration(s.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	select {
	case j.slots <- struct{}{}:
		defer func() { <-j.slots }()
	case <-ctx.Done():
		return nil, fmt.Errorf("scanner %s: no Job slot: %w", name, ctx.Err())
	}
	job, err := j.job(s, t, artifact, endpoint, timeout)
	if err != nil {
		return nil, err
	}
	if err := j.Client.Create(ctx, job); err != nil {
		return nil, fmt.Errorf("scanner %s: create job: %w", name, err)
	}
	defer j.remove(ctx, job)
	wctx, cancel := context.WithTimeout(ctx, timeout+j.startGrace)
	defer cancel()
	failed, err := j.wait(wctx, job)
	if err != nil {
		if errors.Is(wctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("scanner %s timed out after %v", name, timeout)
		}
		return nil, fmt.Errorf("scanner %s: %w", name, err)
	}
	out, err := j.output(ctx, job)
	if failed != "" {
		if err == nil { // the scanner's last message says why, when its log is there
			failed += ": " + lastLine(diagnostics(out))
		}
		return nil, fmt.Errorf("scanner %s: job failed: %s", name, failed)
	}
	if err != nil {
		return nil, fmt.Errorf("scanner %s: %w", name, err)
	}
	return readFindings(out, name, notJSONObject, func(loc string, line int) domain.Resource {
		if rest, ok := strings.CutPrefix(loc, targetMount); !endpoint && ok && (rest == "" || rest[0] == '/') {
			// A finding in the mounted artifact names the artifact.
			return domain.Resource{Kind: "file", Name: path.Base(loc), Location: t.Ref + rest, Line: line}
		}
		return resourceFor(loc, line)
	})
}

// job renders the Job that runs scanner s on t.
func (j *JobScanners) job(s PluginSpec, t ports.ScanTarget, artifact string, endpoint bool, timeout time.Duration) (*batchv1.Job, error) {
	sb := s.Sandbox.withDefaults()
	uid, gid, err := sandboxIDs(sb.User)
	if err != nil {
		return nil, err
	}
	limits := corev1.ResourceList{}
	for k, v := range map[corev1.ResourceName]string{corev1.ResourceMemory: kubeSize(sb.Memory), corev1.ResourceCPU: sb.CPUs} {
		q, err := resource.ParseQuantity(v)
		if err != nil {
			return nil, fmt.Errorf("scanner %s: sandbox %s %q: %w", s.Name, k, v, err)
		}
		limits[k] = q
	}
	tmp, err := resource.ParseQuantity(kubeSize(sb.TmpSize))
	if err != nil {
		return nil, fmt.Errorf("scanner %s: sandbox.tmpSize %q: %w", s.Name, sb.TmpSize, err)
	}
	cfg, err := json.Marshal(t.Config)
	if err != nil {
		return nil, err
	}
	target, network := t.Ref, "endpoint"
	mounts := []corev1.VolumeMount{{Name: "tmp", MountPath: "/tmp"}}
	volumes := []corev1.Volume{{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &tmp}}}}
	if !endpoint {
		target, network = targetMount, "none"
		mounts = append(mounts, corev1.VolumeMount{Name: "target", MountPath: targetMount, ReadOnly: true})
		volumes = append(volumes, corev1.Volume{Name: "target", VolumeSource: corev1.VolumeSource{
			Image: &corev1.ImageVolumeSource{Reference: artifact, PullPolicy: corev1.PullIfNotPresent}}})
	}
	env := []corev1.EnvVar{{Name: "CIGUA_TARGET", Value: target}, {Name: "CIGUA_CONFIG", Value: string(cfg)}}
	for _, k := range slices.Sorted(maps.Keys(s.Env)) {
		env = append(env, corev1.EnvVar{Name: k, Value: s.Env[k]})
	}
	sa := j.ServiceAccount
	if sa == "" {
		sa = DefaultScannerServiceAccount
	}
	labels := map[string]string{"app.kubernetes.io/name": ScannerAppName, "app.kubernetes.io/part-of": "cigua",
		ScannerLabel: s.Name, ScannerNetworkLabel: network}
	no, yes := false, true
	deadline := int64(timeout / time.Second)
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "cigua-scan-" + s.Name + "-", Namespace: j.Namespace, Labels: labels},
		Spec: batchv1.JobSpec{
			BackoffLimit:            new(int32(0)),
			ActiveDeadlineSeconds:   &deadline,
			TTLSecondsAfterFinished: new(int32(600)), // removed even if the caller dies before it deletes the Job
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					RestartPolicy:                corev1.RestartPolicyNever,
					ServiceAccountName:           sa,
					AutomountServiceAccountToken: &no,
					EnableServiceLinks:           &no,
					SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: &yes, RunAsUser: &uid, RunAsGroup: &gid,
						SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
					Containers: []corev1.Container{{
						Name: "scanner", Image: s.Image, ImagePullPolicy: corev1.PullIfNotPresent, Env: env, VolumeMounts: mounts,
						Resources: corev1.ResourceRequirements{Limits: limits},
						SecurityContext: &corev1.SecurityContext{RunAsNonRoot: &yes, Privileged: &no, AllowPrivilegeEscalation: &no,
							ReadOnlyRootFilesystem: &yes, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}},
					}},
					Volumes: volumes,
				},
			},
		},
	}, nil
}

// wait reads the Job until it finishes. It returns the failure reason of a
// Job that failed, and "" for one that completed.
func (j *JobScanners) wait(ctx context.Context, job *batchv1.Job) (string, error) {
	poll := j.Poll
	if poll <= 0 {
		poll = 2 * time.Second
	}
	key := client.ObjectKeyFromObject(job)
	for {
		var cur batchv1.Job
		if err := j.Client.Get(ctx, key, &cur); err != nil {
			return "", fmt.Errorf("read job: %w", err)
		}
		for _, c := range cur.Status.Conditions {
			if c.Status != corev1.ConditionTrue {
				continue
			}
			switch c.Type {
			case batchv1.JobComplete:
				return "", nil
			case batchv1.JobFailed:
				return strings.TrimSpace(c.Reason + " " + c.Message), nil
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(poll):
		}
	}
}

// output reads what the Job's pod wrote, at most maxScannerOutput bytes: a
// longer log is an error, since findings past the cut would be lost.
func (j *JobScanners) output(ctx context.Context, job *batchv1.Job) ([]byte, error) {
	var pods corev1.PodList
	if err := j.Client.List(ctx, &pods, client.InNamespace(job.Namespace), client.MatchingLabels{batchv1.JobNameLabel: job.Name}); err != nil {
		return nil, fmt.Errorf("list job pods: %w", err)
	}
	if len(pods.Items) != 1 {
		return nil, fmt.Errorf("job %s has %d pods, want 1", job.Name, len(pods.Items))
	}
	out, err := j.Logs.Logs(ctx, job.Namespace, pods.Items[0].Name, "scanner", maxScannerOutput+1)
	if err != nil {
		return nil, fmt.Errorf("read log: %w", err)
	}
	if len(out) > maxScannerOutput {
		return nil, fmt.Errorf("output is over %d bytes", maxScannerOutput)
	}
	return out, nil
}

// remove deletes the Job and its pod, also when ctx is done.
func (j *JobScanners) remove(ctx context.Context, job *batchv1.Job) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_ = j.Client.Delete(dctx, job, client.PropagationPolicy(metav1.DeletePropagationBackground))
}

// notJSONObject picks the lines of a pod log that are not findings: in a
// cluster the log holds stdout and stderr as one stream, and only findings
// (JSON objects) go to stdout.
func notJSONObject(line []byte) bool { return line[0] != '{' }

// diagnostics returns the lines of a pod log that are not findings.
func diagnostics(out []byte) string {
	var b strings.Builder
	for line := range bytes.Lines(out) {
		if l := bytes.TrimSpace(line); len(l) > 0 && notJSONObject(l) {
			b.Write(l)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// sandboxIDs splits a sandbox user (validated as uid[:gid]); the group
// defaults to the user.
func sandboxIDs(user string) (int64, int64, error) {
	u, g, ok := strings.Cut(user, ":")
	if !ok {
		g = u
	}
	uid, err := strconv.ParseInt(u, 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("sandbox.user %q: %w", user, err)
	}
	gid, err := strconv.ParseInt(g, 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("sandbox.user %q: %w", user, err)
	}
	return uid, gid, nil
}

// kubeSize turns a container-runtime size (b, k, m or g suffix, powers of
// 1024) into a Kubernetes quantity.
func kubeSize(s string) string {
	if s == "" {
		return s
	}
	n, unit := s[:len(s)-1], s[len(s)-1:]
	return n + map[string]string{"b": "", "k": "Ki", "m": "Mi", "g": "Gi"}[unit]
}
