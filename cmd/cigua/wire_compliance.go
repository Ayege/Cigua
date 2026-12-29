package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/audit"
	"github.com/ayege/cigua/adapters/outbound/evidence"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/adapters/present/oscal"
	"github.com/ayege/cigua/adapters/present/systemcard"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/wiring"
	"github.com/ayege/cigua/policies"
)

// Phase 20 (ADR-0021): evidence reports, system cards and the audit log.

func init() { registry = append(registry, complianceCommands) }

func complianceCommands() []cli.Command {
	return []cli.Command{
		{Name: "compliance frameworks", Summary: "list control frameworks and their controls (catalog/controls.yaml)", Run: runComplianceFrameworks},
		{Name: "compliance report", Summary: "map a framework's controls to evidence and gaps; OSCAL assessment-results, signed", Run: runComplianceReport},
		{Name: "compliance verify", Summary: "verify a signed evidence report (signature, digest, OSCAL schema)", Run: runComplianceVerify},
		{Name: "compliance cards", Summary: "write AI system cards (Markdown + JSON) from the register, AI-BOM, scorecards, red-team reports", Run: runComplianceCards},
		{Name: "audit append", Summary: "append a record to the tamper-evident audit log", Run: runAuditAppend},
		{Name: "audit checkpoint", Summary: "sign a checkpoint of the audit log head", Run: runAuditCheckpoint},
		{Name: "audit verify", Summary: "verify the audit log hash chain and signed checkpoints", Run: runAuditVerify},
	}
}

// File names in a report directory.
const (
	reportFile    = oscal.ReportFile
	reportSigFile = oscal.SignatureFile
	reportMDFile  = "report.md"
)

func runComplianceFrameworks(_ context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "compliance frameworks")
	controls := fs.Bool("controls", false, "list every control")
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	c := catalog.DefaultControls()
	tw := tabwriter.NewWriter(env.Out, 0, 4, 2, ' ', 0)
	for _, f := range c.Frameworks {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d controls\n", f.ID, f.Title, f.Version, len(c.For(f.ID)))
		if *controls {
			for _, x := range c.For(f.ID) {
				fmt.Fprintf(tw, "  %s\t%s %s\t%d detection(s)\t%s\n", x.ID, x.Ref, x.Title, len(x.Detections), strings.Join(x.AppliesTo, ","))
			}
		}
	}
	_ = tw.Flush()
	return 0
}

// sources are the evidence inputs shared by report and cards.
type sources struct {
	config, plugins, index, bom, audit string
	register, bench, redteam           cli.StringList
	auditKeys, trusted, models, atts   cli.StringList
	noBuiltinScanners                  bool
	// probe asks each Detector plugin of --plugins to describe itself, as
	// `cigua coverage --probe` does.
	probe bool
}

func addSourceFlags(env *cli.Env, name string) (*sources, *flag.FlagSet) {
	fs := cli.Flags(env, name)
	s := &sources{}
	fs.StringVar(&s.config, "config", "", "`DIR` of SecurityProfile/AgentPolicy/GatewayPolicy YAML (policy evidence)")
	fs.StringVar(&s.plugins, "plugins", "", "plugins `FILE` of the deployment (detection evidence, resolved via --plugin-index)")
	fs.StringVar(&s.index, "plugin-index", "", "plugin index `FILE` with the detection ids of each plugin (default "+wiring.PluginIndexDefault+")")
	fs.BoolVar(&s.noBuiltinScanners, "no-builtin-scanners", false, "do not count the CLI's reference scanners as detection coverage")
	fs.BoolVar(&s.probe, "probe", false, "ask each Detector plugin of --plugins to describe itself, as cigua coverage --probe does: its answered version and ids are credited, and a bring-your-own build is seen (ADR-0079)")
	fs.Var(&s.register, "register", "AIAsset manifests with spec.register (`PATH`, a file or directory; repeatable)")
	fs.Var(&s.bench, "bench", "Cigua Bench scorecards (`PATH`, a file or directory; repeatable)")
	fs.Var(&s.redteam, "redteam", "red-team report.json (`PATH`, a file or directory; repeatable)")
	fs.StringVar(&s.bom, "bom", "", "CycloneDX AI-BOM `FILE` (cigua bom)")
	fs.StringVar(&s.audit, "audit", "", "audit log `DIR` (cigua audit)")
	fs.Var(&s.auditKeys, "audit-key", "public key `FILE` trusted for audit checkpoints (repeatable)")
	fs.Var(&s.models, "signed-model", "model `PATH` whose PATH.sig.json must verify (repeatable)")
	fs.Var(&s.atts, "attestation", "DSSE attestation `FILE` that must verify (repeatable)")
	fs.Var(&s.trusted, "trusted-key", "public key `FILE` trusted for --signed-model and --attestation (repeatable)")
	return s, fs
}

// detectionSources resolves the plugins file through the plugin index as
// `cigua coverage` does (wiring.CoverageFiles.Detectors), so detection
// evidence credits a detector on the rule coverage rates it with
// (ADR-0079). Without --plugins only the built-in rules and the reference
// scanners count.
func (s *sources) detectionSources(ctx context.Context, builtin []domain.DetectionID) (evidence.DetectionSources, error) {
	in := evidence.DetectionSources{Builtin: builtin, Index: wiring.PluginIndexPath(s.index), Plugins: s.plugins, Asked: s.probe}
	if s.plugins == "" {
		scanners, err := wiring.ReferenceScanners(in.Index)
		if err != nil {
			return in, fmt.Errorf("detection evidence: %w", err)
		}
		if !s.noBuiltinScanners {
			in.Scanners = scanners
		}
		return in, nil
	}
	files := wiring.CoverageFiles{Plugins: s.plugins, Index: in.Index}
	if s.probe {
		files.Probe = wiring.ProbeDetectors
	}
	d, err := files.Detectors(ctx)
	if err != nil {
		return in, fmt.Errorf("detection evidence: %w", err)
	}
	if !s.noBuiltinScanners {
		in.Scanners = d.Scanners
	}
	// A scanner of the plugins file that a reference scanner already counts
	// is not counted twice, as coverage does not rate it twice.
	in.Configured = d.Beyond(in.Scanners)
	return in, nil
}

// collected is everything gathered from the sources.
type collected struct {
	evidence   []domain.Evidence
	register   []domain.RegisterEntry
	assets     []*v1alpha1.AIAsset
	posture    []domain.Finding
	components []domain.CardComponent
	scores     []domain.CardScore
	redteams   []domain.CardRedTeam
}

func (s *sources) collect(ctx context.Context, env *cli.Env, now time.Time) (*collected, error) {
	c := &collected{}
	pol, profiles, err := evidence.Policy(now, s.config)
	if err != nil {
		return nil, err
	}
	c.evidence = append(c.evidence, pol...)
	var builtin []domain.DetectionID
	for _, ref := range (&app.BuiltinDetectors{Packages: &app.PackageGuard{}}).Detectors() {
		builtin = append(builtin, ref.Detections...)
	}
	// Posture rules ship in the embedded Rego bundle; agent-policy denials
	// (CG-AG-002/004/005) count only when an AgentPolicy is configured.
	posture, err := evidence.RuleIDs(policies.Bundle, "rego/cigua/posture.rego", env.Catalog)
	if err != nil {
		return nil, err
	}
	builtin = append(builtin, posture...)
	if hasTag(pol, "agent-policy") {
		agent, err := evidence.RuleIDs(policies.Bundle, "rego/cigua/agent.rego", env.Catalog)
		if err != nil {
			return nil, err
		}
		builtin = append(builtin, agent...)
	}
	builtin = append(builtin, "CG-SC-003") // cigua verify / admit (signature and attestation checks)
	det, err := s.detectionSources(ctx, builtin)
	if err != nil {
		return nil, err
	}
	c.evidence = append(c.evidence, evidence.Detection(now, det, profiles)...)
	if len(s.bench) > 0 {
		ev, scores, err := evidence.Scorecards(now, s.bench...)
		if err != nil {
			return nil, err
		}
		c.evidence, c.scores = append(c.evidence, ev...), scores
	}
	if len(s.redteam) > 0 {
		ev, rts, err := evidence.RedTeam(now, s.redteam...)
		if err != nil {
			return nil, err
		}
		c.evidence, c.redteams = append(c.evidence, ev...), rts
	}
	if s.bom != "" {
		ev, comps, err := evidence.AIBOM(now, s.bom)
		if err != nil {
			return nil, err
		}
		c.evidence, c.components = append(c.evidence, ev), comps
	}
	if len(s.register) > 0 {
		assets, err := evidence.LoadRegister(s.register...)
		if err != nil {
			return nil, err
		}
		src := strings.Join(s.register, ",")
		if len(s.register) == 1 {
			src = s.register[0]
		}
		ev, entries := evidence.Register(now, src, assets)
		c.evidence, c.register, c.assets = append(c.evidence, ev), entries, assets
		p, err := opa.New()
		if err != nil {
			return nil, err
		}
		pev, fs, err := evidence.Posture(ctx, &app.EvaluatePosture{Policy: p, Catalog: env.Catalog, Clock: fixed{now}, IDs: sys.IDGen{}}, src, assets)
		if err != nil {
			return nil, err
		}
		c.evidence, c.posture = append(c.evidence, pev...), fs
	}
	if s.audit != "" {
		keys, err := loadPubs(s.auditKeys)
		if err != nil {
			return nil, err
		}
		ev, err := evidence.Audit(ctx, now, s.audit, keys)
		if err != nil {
			return nil, err
		}
		c.evidence = append(c.evidence, ev)
	}
	if len(s.models)+len(s.atts) > 0 {
		keys, err := loadPubs(s.trusted)
		if err != nil {
			return nil, err
		}
		c.evidence = append(c.evidence, evidence.Signing(ctx, now, s.models, s.atts, keys)...)
	}
	return c, nil
}

func hasTag(ev []domain.Evidence, tag string) bool {
	for _, e := range ev {
		for _, t := range e.Tags {
			if t == tag {
				return true
			}
		}
	}
	return false
}

type fixed struct{ t time.Time }

func (f fixed) Now() time.Time { return f.t }

func runComplianceReport(ctx context.Context, env *cli.Env, args []string) int {
	s, fs := addSourceFlags(env, "compliance report")
	framework := fs.String("framework", "", "framework `ID` (cigua compliance frameworks)")
	out := fs.String("o", "", "output `DIR`: assessment-results.json (OSCAL), report.md and, with --key, the signed attestation")
	key := fs.String("key", "", "sign the OSCAL file as an in-toto attestation with the private key in `FILE`")
	failOnGap := fs.Bool("fail-on-gap", false, "exit 1 when any control has a gap")
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	controls := catalog.DefaultControls()
	fw, ok := controls.Framework(*framework)
	if !ok {
		fmt.Fprintf(env.Err, "unknown --framework %q; see `cigua compliance frameworks`\n", *framework)
		return 2
	}
	now := time.Now().UTC().Truncate(time.Second)
	c, err := s.collect(ctx, env, now)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	r, err := (&app.ReportCompliance{Clock: fixed{now}}).Report(fw, controls.For(fw.ID), c.evidence, c.register)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	md := reportMarkdown(r)
	if *out == "" {
		fmt.Fprint(env.Out, md)
	} else {
		doc, err := oscal.Render(r, env.Version)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		if errs, err := oscal.Validate(doc); err != nil || len(errs) > 0 {
			fmt.Fprintln(env.Err, "internal error: OSCAL output does not validate:", err, strings.Join(errs, "; "))
			return 2
		}
		if err := os.MkdirAll(*out, 0o750); err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		p := filepath.Join(*out, reportFile)
		if err := os.WriteFile(p, doc, 0o644); err != nil { // #nosec G306 -- evidence report, not secret (SEC-09: no content)
			fmt.Fprintln(env.Err, err)
			return 2
		}
		if err := os.WriteFile(filepath.Join(*out, reportMDFile), []byte(md), 0o644); err != nil { // #nosec G306 -- as above
			fmt.Fprintln(env.Err, err)
			return 2
		}
		fmt.Fprintf(env.Out, "%s: %d evidence, %d gap, %d not applicable -> %s (OSCAL %s, schema-valid)\n",
			fw.ID, r.Count(domain.StatusEvidence), r.Count(domain.StatusGap), r.Count(domain.StatusNotApplicable), p, oscal.Version)
		if *key != "" {
			if err := signReport(ctx, *key, p, r); err != nil {
				fmt.Fprintln(env.Err, err)
				return 2
			}
			fmt.Fprintln(env.Out, "signed ->", filepath.Join(*out, reportSigFile))
		}
	}
	if *failOnGap && r.Count(domain.StatusGap) > 0 {
		return 1
	}
	return 0
}

func signReport(ctx context.Context, keyPath, file string, r domain.ComplianceReport) error {
	priv, err := loadPriv(keyPath)
	if err != nil {
		return err
	}
	d, err := attest.FileDigest(file)
	if err != nil {
		return err
	}
	st := domain.Statement{
		Subjects:      []domain.Subject{{Name: filepath.Base(file), Digest: map[string]string{"sha256": d}}},
		PredicateType: domain.PredicateCompliance,
		Predicate: map[string]any{
			"framework": r.Framework.ID, "frameworkVersion": r.Framework.Version, "generated": r.Generated.Format(time.RFC3339),
			"oscalVersion": oscal.Version, "evidence": r.Count(domain.StatusEvidence), "gap": r.Count(domain.StatusGap),
			"notApplicable": r.Count(domain.StatusNotApplicable), "disclaimer": r.Disclaimer,
		},
	}
	env, err := (&attest.Signer{Private: priv}).Sign(ctx, st)
	if err != nil {
		return err
	}
	b, err := attest.MarshalEnvelope(env)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(filepath.Dir(file), reportSigFile), b, 0o644) // #nosec G306 -- public attestation
}

func runComplianceVerify(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "compliance verify")
	var keys cli.StringList
	fs.Var(&keys, "key", "trusted public key `FILE` (repeatable, required)")
	pos, err := cli.Parse(fs, args)
	if err != nil || len(pos) != 1 || len(keys) == 0 {
		fmt.Fprintln(env.Err, "usage: cigua compliance verify REPORT_DIR --key signer.pub")
		return 2
	}
	pubs, err := loadPubs(keys)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	file, sig := filepath.Join(pos[0], reportFile), filepath.Join(pos[0], reportSigFile)
	fail := func(msg string) int { fmt.Fprintln(env.Out, "FAIL", pos[0]+":", msg); return 1 }
	b, err := os.ReadFile(sig) // #nosec G304 -- user-provided directory
	if err != nil {
		return fail(err.Error())
	}
	e, err := attest.UnmarshalEnvelope(b)
	if err != nil {
		return fail(err.Error())
	}
	st, err := (&attest.Signer{Trusted: pubs}).Verify(ctx, e)
	if err != nil {
		return fail(err.Error())
	}
	if st.PredicateType != domain.PredicateCompliance || len(st.Subjects) != 1 || st.Subjects[0].Name != reportFile {
		return fail("not a Cigua evidence-report attestation")
	}
	d, err := attest.FileDigest(file)
	if err != nil {
		return fail(err.Error())
	}
	if d != st.Subjects[0].Digest["sha256"] {
		return fail(reportFile + " was modified after signing (digest mismatch)")
	}
	doc, _ := os.ReadFile(file) // #nosec G304 -- user-provided directory
	if errs, err := oscal.Validate(doc); err != nil || len(errs) > 0 {
		return fail(fmt.Sprintf("OSCAL schema: %v %s", err, strings.Join(errs, "; ")))
	}
	fmt.Fprintf(env.Out, "OK %s: signature, digest and OSCAL %s schema verified (framework %v: %v evidence, %v gap, %v not applicable)\n",
		pos[0], oscal.Version, st.Predicate["framework"], st.Predicate["evidence"], st.Predicate["gap"], st.Predicate["notApplicable"])
	return 0
}

// reportMarkdown is the human summary of a report.
func reportMarkdown(r domain.ComplianceReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Evidence report: %s (%s)\n\n> %s\n\n", r.Framework.Title, r.Framework.Version, r.Disclaimer)
	scope := "none registered"
	if len(r.Scope) > 0 {
		scope = strings.Join(r.Scope, ", ")
	}
	fmt.Fprintf(&b, "Generated %s. AI systems in scope: %s.\n\n", r.Generated.Format(time.RFC3339), scope)
	fmt.Fprintf(&b, "| Status | Controls |\n|---|---|\n| evidence | %d |\n| gap | %d |\n| not-applicable | %d |\n\n",
		r.Count(domain.StatusEvidence), r.Count(domain.StatusGap), r.Count(domain.StatusNotApplicable))
	b.WriteString("| Control | Ref | Status | Gaps or reason |\n|---|---|---|---|\n")
	for _, x := range r.Results {
		why := x.Reason
		if x.Status == domain.StatusGap {
			why = strings.Join(x.Gaps, "; ")
		}
		if why == "" {
			why = fmt.Sprintf("%d evidence item(s)", len(x.Evidence))
		}
		fmt.Fprintf(&b, "| %s | %s %s | %s | %s |\n", x.Control.ID, x.Control.Ref, cell(x.Control.Title), x.Status, cell(why))
	}
	return b.String()
}

func cell(s string) string { return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s) }

func runComplianceCards(ctx context.Context, env *cli.Env, args []string) int {
	s, fs := addSourceFlags(env, "compliance cards")
	out := fs.String("o", "system-cards", "output `DIR`")
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	now := time.Now().UTC().Truncate(time.Second)
	c, err := s.collect(ctx, env, now)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if len(c.assets) == 0 {
		fmt.Fprintln(env.Err, "no AI systems: pass --register with AIAsset manifests that have spec.register")
		return 2
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	n := 0
	for _, a := range c.assets {
		e, ok := a.ToRegisterEntry()
		if !ok {
			continue
		}
		card := domain.SystemCard{Name: e.Asset, Version: a.Spec.Properties["version"], Kind: a.Spec.Kind, Register: &e,
			Components: c.components, Scorecards: c.scores, RedTeam: c.redteams, Generated: now, Disclaimer: domain.ComplianceDisclaimer}
		id := a.ToAsset().ID
		for _, f := range c.posture {
			if f.Attributes[app.AttrAssetID] == id {
				card.Posture = append(card.Posture, string(f.DetectionID)+" "+f.Message)
			}
		}
		sort.Strings(card.Posture)
		base := filepath.Join(*out, safeName(e.Asset))
		j, err := systemcard.JSON(card)
		if err == nil {
			err = os.WriteFile(base+".json", j, 0o644) // #nosec G306 -- documentation
		}
		if err == nil {
			err = os.WriteFile(base+".md", []byte(systemcard.Markdown(card)), 0o644) // #nosec G306 -- documentation
		}
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		n++
	}
	fmt.Fprintf(env.Out, "%d system card(s) written to %s\n", n, *out)
	return 0
}

func safeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, s)
}

// --- audit log ---------------------------------------------------------------

// auditFlags are the flags every audit command shares.
type auditFlags struct {
	log, rekor, rekorKey string
}

func (f *auditFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.log, "log", "", "audit log `LOCATION`: a directory, or s3://BUCKET/PREFIX?region=R (S3 Object Lock; AWS_* credentials)")
	fs.StringVar(&f.rekor, "rekor", "", "Rekor `URL`: anchor checkpoints in the transparency log (checkpoint) or require valid receipts (verify)")
	fs.StringVar(&f.rekorKey, "rekor-key", "", "Rekor public key PEM `FILE`, to verify signed entry timestamps")
}

func auditTrail(f auditFlags, priv string, pubs []string) (*app.AuditTrail, error) {
	if f.log == "" {
		return nil, errors.New("--log is required")
	}
	s := &attest.Signer{}
	if priv != "" {
		k, err := loadPriv(priv)
		if err != nil {
			return nil, err
		}
		s.Private = k
	}
	keys, err := loadPubs(pubs)
	if err != nil {
		return nil, err
	}
	s.Trusted = keys
	store, err := audit.Open(f.log, "", os.Getenv, sys.Clock{})
	if err != nil {
		return nil, err
	}
	tr := &app.AuditTrail{Store: store, Signer: s, Clock: sys.Clock{}}
	if f.rekor != "" {
		r := &attest.Rekor{URL: f.rekor}
		switch {
		case s.Private != nil:
			r.Signer = &s.Private.PublicKey
		case len(keys) > 0:
			r.Signer = keys[0]
		}
		if f.rekorKey != "" {
			rk, err := loadPubs([]string{f.rekorKey})
			if err != nil {
				return nil, err
			}
			r.RekorKey = rk[0]
		}
		tr.Anchor = r
	}
	return tr, nil
}

func runAuditAppend(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "audit append")
	var af auditFlags
	af.register(fs)
	actor := fs.String("actor", "", "`NAME`: who acted (required)")
	action := fs.String("action", "", "`ACTION`: what they did (required)")
	subject := fs.String("subject", "", "`SUBJECT`: what it was done to")
	var details cli.StringList
	fs.Var(&details, "detail", "`KEY=VALUE` detail (repeatable)")
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	if *actor == "" || *action == "" {
		fmt.Fprintln(env.Err, "usage: cigua audit append --log DIR --actor WHO --action WHAT [--subject X] [--detail k=v]")
		return 2
	}
	tr, err := auditTrail(af, "", nil)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	rec := domain.AuditRecord{Actor: *actor, Action: *action, Subject: *subject}
	for _, d := range details {
		k, v, ok := strings.Cut(d, "=")
		if !ok {
			fmt.Fprintln(env.Err, "--detail must be key=value")
			return 2
		}
		if rec.Detail == nil {
			rec.Detail = map[string]string{}
		}
		rec.Detail[k] = v
	}
	e, err := tr.Append(ctx, rec)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Out, "appended entry %d (%s)\n", e.Seq, e.Hash[:16])
	return 0
}

func runAuditCheckpoint(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "audit checkpoint")
	var af auditFlags
	af.register(fs)
	key := fs.String("key", "", "private key `FILE` that signs the checkpoint (required)")
	if err := cli.ParseFlags(fs, args); err != nil || *key == "" {
		fmt.Fprintln(env.Err, "usage: cigua audit checkpoint --log DIR --key signing.key")
		return 2
	}
	tr, err := auditTrail(af, *key, nil)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	cp, err := tr.Checkpoint(ctx)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Out, "signed checkpoint at entry %d (%s)\n", cp.Seq, cp.Hash[:16])
	return 0
}

func runAuditVerify(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "audit verify")
	var af auditFlags
	af.register(fs)
	var keys cli.StringList
	fs.Var(&keys, "key", "public key `FILE` trusted for checkpoints (repeatable, required)")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	if err := cli.ParseFlags(fs, args); err != nil || len(keys) == 0 {
		fmt.Fprintln(env.Err, "usage: cigua audit verify --log DIR --key signer.pub")
		return 2
	}
	tr, err := auditTrail(af, "", keys)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	v, err := tr.Verify(ctx)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if *asJSON {
		b, _ := json.MarshalIndent(v, "", "  ")
		fmt.Fprintln(env.Out, string(b))
	} else if v.OK() {
		fmt.Fprintf(env.Out, "OK %s: %d entries, %d signed checkpoint(s), signed up to entry %d", af.log, v.Entries, v.Checkpoints, v.Covered)
		if tr.Anchor != nil {
			fmt.Fprintf(env.Out, ", %d anchored in %s", v.Anchored, af.rekor)
		}
		fmt.Fprintln(env.Out)
		if v.Covered < uint64(v.Entries) {
			fmt.Fprintf(env.Out, "  note: entries %d-%d are chained but not yet covered by a signed checkpoint\n", v.Covered+1, v.Entries)
		}
	} else {
		fmt.Fprintf(env.Out, "FAIL %s:\n", af.log)
		for _, p := range v.Problems {
			fmt.Fprintln(env.Out, "  -", p)
		}
	}
	if !v.OK() {
		return 1
	}
	return 0
}
