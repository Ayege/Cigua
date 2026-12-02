// Package containment renders AgentPolicy.spec.containment into node and
// network controls (Phase 17.7): a Tetragon TracingPolicyNamespaced (Cilium,
// CNCF Graduated) for exec, file-write and connect events, Falco rules for
// alerting, and a Kubernetes NetworkPolicy for egress. Detection is the
// default; enforce: true makes Tetragon kill the violating process and adds
// the NetworkPolicy (ADR-0012 decision 5: enforcement is opt-in).
package containment

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/thureon/thureon/api/v1alpha1"
)

// Rendered holds the generated manifests, one YAML document each.
type Rendered struct {
	TracingPolicy []byte
	FalcoRules    []byte
	NetworkPolicy []byte // nil unless enforce
}

// Render generates the controls for one AgentPolicy in namespace ns.
func Render(p *v1alpha1.AgentPolicy, ns string) (Rendered, error) {
	c := p.Spec.Containment
	if c == nil {
		return Rendered{}, fmt.Errorf("agentpolicy %s has no containment", p.Name)
	}
	if len(c.Selector) == 0 {
		return Rendered{}, fmt.Errorf("agentpolicy %s: containment.selector is required", p.Name)
	}
	for _, x := range c.Exec {
		if !strings.HasPrefix(x, "/") {
			return Rendered{}, fmt.Errorf("containment.exec entries must be absolute paths, got %q", x)
		}
	}
	name := "thureon-containment-" + p.Name
	labels := map[string]string{"app.kubernetes.io/managed-by": "thureon", "thureon.dev/agentpolicy": p.Name}
	var out Rendered
	var err error
	if out.TracingPolicy, err = yaml.Marshal(tracingPolicy(name, ns, labels, c)); err != nil {
		return out, err
	}
	out.FalcoRules = []byte(falcoRules(p.Name, c))
	if c.Enforce {
		if out.NetworkPolicy, err = yaml.Marshal(networkPolicy(name, ns, labels, c)); err != nil {
			return out, err
		}
	}
	return out, nil
}

func actions(enforce bool) []map[string]any {
	if enforce {
		return []map[string]any{{"action": "Sigkill"}}
	}
	return nil // Post: report only
}

func selector(args []map[string]any, enforce bool) map[string]any {
	s := map[string]any{"matchArgs": args}
	if a := actions(enforce); a != nil {
		s["matchActions"] = a
	}
	return s
}

func tracingPolicy(name, ns string, labels map[string]string, c *v1alpha1.Containment) map[string]any {
	var kprobes []map[string]any
	if len(c.Exec) > 0 {
		kprobes = append(kprobes, map[string]any{
			"call": "security_bprm_check", "syscall": false,
			"args":      []map[string]any{{"index": 0, "type": "linux_binprm"}},
			"selectors": []map[string]any{selector([]map[string]any{{"index": 0, "operator": "NotEqual", "values": sorted(c.Exec)}}, c.Enforce)},
		})
	}
	if len(c.WritablePaths) > 0 {
		kprobes = append(kprobes, map[string]any{
			"call": "security_file_permission", "syscall": false,
			"args": []map[string]any{{"index": 0, "type": "file"}, {"index": 1, "type": "int"}},
			"selectors": []map[string]any{selector([]map[string]any{
				{"index": 0, "operator": "NotPrefix", "values": sorted(c.WritablePaths)},
				{"index": 1, "operator": "Equal", "values": []string{"2"}}, // MAY_WRITE
			}, c.Enforce)},
		})
	}
	cidrs := egressCIDRs(c.Egress)
	if len(c.Egress) > 0 {
		kprobes = append(kprobes, map[string]any{
			"call": "tcp_connect", "syscall": false,
			"args":      []map[string]any{{"index": 0, "type": "sock"}},
			"selectors": []map[string]any{selector([]map[string]any{{"index": 0, "operator": "NotDAddr", "values": cidrs}}, c.Enforce)},
		})
	}
	return map[string]any{
		"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicyNamespaced",
		"metadata": map[string]any{"name": name, "namespace": ns, "labels": labels},
		"spec":     map[string]any{"podSelector": map[string]any{"matchLabels": c.Selector}, "kprobes": kprobes},
	}
}

// egressCIDRs strips ports ("10.0.0.0/8:443" -> "10.0.0.0/8"); Tetragon
// matches addresses, the NetworkPolicy keeps the ports.
func egressCIDRs(egress []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range egress {
		cidr, _ := splitPort(e)
		if !seen[cidr] {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	sort.Strings(out)
	return out
}

func splitPort(e string) (string, string) {
	if i := strings.LastIndex(e, ":"); i > 0 && !strings.Contains(e[i:], "/") && strings.Count(e, ":") == 1 {
		return e[:i], e[i+1:]
	}
	return e, ""
}

func networkPolicy(name, ns string, labels map[string]string, c *v1alpha1.Containment) map[string]any {
	var egress []map[string]any
	for _, e := range sorted(c.Egress) {
		cidr, port := splitPort(e)
		rule := map[string]any{"to": []map[string]any{{"ipBlock": map[string]any{"cidr": cidr}}}}
		if port != "" {
			// NetworkPolicy ports are integers; a string must be a named port.
			var pv any = port
			if n, err := strconv.Atoi(port); err == nil {
				pv = n
			}
			rule["ports"] = []map[string]any{{"protocol": "TCP", "port": pv}}
		}
		egress = append(egress, rule)
	}
	// DNS stays reachable inside the cluster.
	egress = append(egress, map[string]any{
		"to":    []map[string]any{{"namespaceSelector": map[string]any{}, "podSelector": map[string]any{"matchLabels": map[string]string{"k8s-app": "kube-dns"}}}},
		"ports": []map[string]any{{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}},
	})
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": name, "namespace": ns, "labels": labels},
		"spec": map[string]any{"podSelector": map[string]any{"matchLabels": c.Selector},
			"policyTypes": []string{"Egress"}, "egress": egress},
	}
}

// falcoRules alerts on the same violations (Falco, CNCF Graduated), so
// detection mode still produces findings where Tetragon is not installed.
func falcoRules(policy string, c *v1alpha1.Containment) string {
	var b strings.Builder
	sel := make([]string, 0, len(c.Selector))
	for k, v := range c.Selector {
		sel = append(sel, fmt.Sprintf("k8s.pod.label[%s]=%s", k, quoteFalco(v)))
	}
	sort.Strings(sel)
	cond := strings.Join(sel, " and ")
	fmt.Fprintf(&b, "# Generated by Thureon from AgentPolicy %s (Phase 17.7). Do not edit.\n", policy)
	fmt.Fprintf(&b, "- macro: thureon_agent_%s\n  condition: (%s)\n", ident(policy), cond)
	if len(c.Exec) > 0 {
		fmt.Fprintf(&b, "- rule: Thureon agent %s executed an unlisted binary\n  desc: process outside AgentPolicy containment.exec\n  condition: spawned_process and thureon_agent_%s and not proc.exepath in (%s)\n  output: \"agent ran %%proc.exepath (pod=%%k8s.pod.name ns=%%k8s.ns.name cmd=%%proc.cmdline)\"\n  priority: WARNING\n  tags: [thureon, ai, agent, TH-AG-006]\n",
			policy, ident(policy), quoteList(c.Exec))
	}
	if len(c.WritablePaths) > 0 {
		var prefixes []string
		for _, p := range sorted(c.WritablePaths) {
			prefixes = append(prefixes, "fd.name startswith "+quoteFalco(p))
		}
		fmt.Fprintf(&b, "- rule: Thureon agent %s wrote outside its writable paths\n  desc: file write outside AgentPolicy containment.writablePaths\n  condition: open_write and thureon_agent_%s and not (%s)\n  output: \"agent wrote %%fd.name (pod=%%k8s.pod.name ns=%%k8s.ns.name)\"\n  priority: WARNING\n  tags: [thureon, ai, agent, TH-AG-006]\n",
			policy, ident(policy), strings.Join(prefixes, " or "))
	}
	if len(c.Egress) > 0 {
		var nets []string
		for _, n := range egressCIDRs(c.Egress) {
			nets = append(nets, quoteFalco(n))
		}
		fmt.Fprintf(&b, "- rule: Thureon agent %s connected outside its egress allowlist\n  desc: outbound connection outside AgentPolicy containment.egress\n  condition: outbound and thureon_agent_%s and not fd.snet in (%s)\n  output: \"agent connected to %%fd.sip:%%fd.sport (pod=%%k8s.pod.name ns=%%k8s.ns.name)\"\n  priority: WARNING\n  tags: [thureon, ai, agent, exfiltration, TH-AG-006]\n",
			policy, ident(policy), strings.Join(nets, ", "))
	}
	return b.String()
}

func ident(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, strings.ToLower(s))
}

func quoteFalco(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func quoteList(xs []string) string {
	var q []string
	for _, x := range sorted(xs) {
		q = append(q, quoteFalco(x))
	}
	return strings.Join(q, ", ")
}

func sorted(xs []string) []string {
	out := append([]string(nil), xs...)
	sort.Strings(out)
	return out
}
