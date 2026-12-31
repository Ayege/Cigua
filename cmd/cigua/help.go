package main

import "github.com/ayege/cigua/adapters/inbound/cli"

// helpGroups is how `cigua help` lists the commands: first what a new user
// needs, then the rest by area. A new command is added here; a test fails
// until it is.
var helpGroups = []cli.Group{
	{Title: "Start here", Names: []string{"scan", "ci", "baseline", "init", "doctor", "version"}},
	{Title: "Scanning and gating", Names: []string{
		"admission render", "admit", "attest scan", "catalog", "coverage", "import kubescape", "import sarif",
		"intel list", "intel sync", "keygen", "plugin new", "plugin verify", "policy sign", "policy test", "policy tool-digests", "policy verify",
		"sign", "skill evaluate", "skill judge-estimate", "skill list", "skill revoke", "verify"}},
	{Title: "Runtime guard and agents", Names: []string{
		"guard", "mcp", "agent containment", "agent grant", "agent quarantine", "agent release",
		"approvals approve", "approvals deny", "approvals list"}},
	{Title: "Red teaming and benchmarks", Names: []string{
		"redteam probes", "redteam profile", "redteam render", "redteam run",
		"bench calibrate", "bench check", "bench gate", "bench guard", "bench import", "bench list", "bench run", "bench scan",
		"feedback add", "feedback export", "feedback list", "feedback review"}},
	{Title: "Posture and inventory", Names: []string{"inventory", "bom", "posture"}},
	{Title: "Compliance and evidence", Names: []string{
		"compliance cards", "compliance frameworks", "compliance report", "compliance verify",
		"audit append", "audit checkpoint", "audit verify"}},
	{Title: "Operations", Names: []string{
		"alerts", "correlate", "decisions", "findings", "suppressions add", "suppressions list", "suppressions remove", "ui"}},
}
