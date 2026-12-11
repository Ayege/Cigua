package pluginrt

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
)

// Sandbox bounds an image-based scanner that the local container runtime
// runs (B177) or that runs as a Job in the cluster (JobScanners, B274), where
// PidsLimit does not apply: the node's kubelet sets the pod's PID limit.
// Empty fields take the defaults below; the scanner always runs without
// capabilities, without new privileges and on a read-only root.
type Sandbox struct {
	// User is a numeric uid[:gid], never 0 (default 65532:65532, the
	// nonroot user of the plugin images). Names are refused: inside an
	// image a name can map to root.
	User string `json:"user,omitempty"`
	// Memory caps memory and memory+swap (no swap), with a b, k, m or g
	// suffix (default 4g).
	Memory string `json:"memory,omitempty"`
	// CPUs is a positive decimal number of CPUs (default 2).
	CPUs string `json:"cpus,omitempty"`
	// PidsLimit caps processes and threads (default 512).
	PidsLimit int `json:"pidsLimit,omitempty"`
	// TmpSize sizes the writable /tmp (noexec, nosuid, nodev), with a b, k,
	// m or g suffix (default 1g).
	TmpSize string `json:"tmpSize,omitempty"`
}

// DefaultSandbox holds the limits used where a plugin sets none.
var DefaultSandbox = Sandbox{User: "65532:65532", Memory: "4g", CPUs: "2", PidsLimit: 512, TmpSize: "1g"}

var (
	sandboxUser = regexp.MustCompile(`^[1-9][0-9]{0,9}(:[1-9][0-9]{0,9})?$`)
	sandboxSize = regexp.MustCompile(`^[1-9][0-9]{0,12}[bkmg]$`)
	sandboxCPUs = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,3})?$`)
)

// validate reports the first field a container runtime must not get.
func (s Sandbox) validate() error {
	if s.User != "" && !sandboxUser.MatchString(s.User) {
		return fmt.Errorf("sandbox.user %q: want a numeric uid[:gid] other than 0", s.User)
	}
	if s.Memory != "" && !sandboxSize.MatchString(s.Memory) {
		return fmt.Errorf("sandbox.memory %q: want a size such as 512m or 4g", s.Memory)
	}
	if s.CPUs != "" {
		if f, err := strconv.ParseFloat(s.CPUs, 64); !sandboxCPUs.MatchString(s.CPUs) || err != nil || f <= 0 {
			return fmt.Errorf("sandbox.cpus %q: want a positive number such as 0.5 or 2", s.CPUs)
		}
	}
	if s.PidsLimit < 0 {
		return fmt.Errorf("sandbox.pidsLimit %d: want a positive number", s.PidsLimit)
	}
	if s.TmpSize != "" && !sandboxSize.MatchString(s.TmpSize) {
		return fmt.Errorf("sandbox.tmpSize %q: want a size such as 64m or 1g", s.TmpSize)
	}
	return nil
}

// withDefaults fills the empty fields from DefaultSandbox.
func (s Sandbox) withDefaults() Sandbox {
	d := DefaultSandbox
	if s.User != "" {
		d.User = s.User
	}
	if s.Memory != "" {
		d.Memory = s.Memory
	}
	if s.CPUs != "" {
		d.CPUs = s.CPUs
	}
	if s.PidsLimit > 0 {
		d.PidsLimit = s.PidsLimit
	}
	if s.TmpSize != "" {
		d.TmpSize = s.TmpSize
	}
	return d
}

// checkSandbox validates a plugin's sandbox block: it applies to
// image-based Scanner plugins only.
func checkSandbox(p PluginSpec) error {
	if p.Sandbox == (Sandbox{}) {
		return nil
	}
	if p.Kind != "Scanner" {
		return fmt.Errorf("plugin %s: sandbox applies to Scanner plugins only", p.Name)
	}
	if len(p.Command) > 0 || p.Image == "" {
		return fmt.Errorf("plugin %s: sandbox applies to image-based scanners (a command runs on the host, unsandboxed)", p.Name)
	}
	if err := p.Sandbox.validate(); err != nil {
		return fmt.Errorf("plugin %s: %w", p.Name, err)
	}
	return nil
}

// containerArgs builds the container runtime arguments for an image-based
// scanner. With a mount the scanner gets no network and the mount read-only
// at /target; without one (an endpoint scan) it gets the network and no
// filesystem. Env is passed in key order so the argv is reproducible.
func containerArgs(s PluginSpec, mount, target string, cfg []byte) []string {
	sb := s.Sandbox.withDefaults()
	args := []string{"run", "--rm"}
	if mount != "" {
		args = append(args, "--network", "none")
	}
	args = append(args,
		"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--user", sb.User, "--memory", sb.Memory, "--memory-swap", sb.Memory,
		"--cpus", sb.CPUs, "--pids-limit", strconv.Itoa(sb.PidsLimit),
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size="+sb.TmpSize)
	if mount != "" {
		args = append(args, "-v", mount+":/target:ro")
	}
	args = append(args, "-e", "CIGUA_TARGET="+target, "-e", "CIGUA_CONFIG="+string(cfg))
	for _, k := range slices.Sorted(maps.Keys(s.Env)) {
		args = append(args, "-e", k+"="+s.Env[k])
	}
	return append(args, s.Image)
}
