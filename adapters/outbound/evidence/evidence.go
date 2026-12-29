// Package evidence collects compliance evidence (Phase 20, ADR-0021) from
// the files Cigua already produces: the plugin index and plugins file,
// SecurityProfile/AgentPolicy/GatewayPolicy configuration, Cigua Bench
// scorecards, red-team reports, CycloneDX AI-BOMs, the AI system register
// (AIAsset manifests), the audit log and model signatures. Evidence holds
// ids, counts and digests, never content (SEC-09).
package evidence

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/audit"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Digest returns sha256:<hex> of a file, or of a directory (the digest of
// the sorted "path digest" lines of its regular files).
func Digest(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		d, err := attest.FileDigest(path)
		return "sha256:" + d, err
	}
	var lines []string
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		h, err := attest.FileDigest(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(path, p)
		lines = append(lines, filepath.ToSlash(rel)+" "+h)
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(lines)
	h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

func stamp(e domain.Evidence, now time.Time) domain.Evidence {
	if e.Time.IsZero() {
		e.Time = now
	}
	if e.Source != "" && e.Digest == "" {
		if d, err := Digest(e.Source); err == nil {
			e.Digest = d
		}
	}
	return e
}

// DetectionSources are what detection evidence is collected from: the
// detectors and scanners as `cigua coverage` rates them
// (wiring.CoverageFiles.Detectors), with the files they came from.
type DetectionSources struct {
	// Builtin are the ids of the in-process rules (always present).
	Builtin []domain.DetectionID
	// Index is the plugin index the sources were resolved through (""
	// when none was read).
	Index string
	// Scanners are the index's reference scanners, which ship in the CLI;
	// nil: they are not counted.
	Scanners []app.CoverageSource
	// Plugins is the deployment's plugins file ("": none), and Configured
	// its detectors and scanners (shadows left out: they never decide).
	Plugins    string
	Configured []app.CoverageSource
	// Asked says the live detectors were asked to describe themselves
	// (--probe): their versions and ids are what they answered.
	Asked bool
}

// Detection reports which catalog ids the configured detectors and scanners
// cover, crediting a source on the rule coverage rates it with
// (app.Uncredited, ADR-0079): a bring-your-own detector (one the plugin
// index does not list as reference, or a +byo build) is never Cigua's
// evidence, and neither is one a profile refuses (spec.detectors.source:
// admitted). Each item names what it does not count, and why, so a
// reader sees that the deployment runs it. Ids a profile disables are
// removed.
func Detection(now time.Time, in DetectionSources, profiles Profiles) []domain.Evidence {
	disabled := profiles.Disabled()
	keep := func(ids []domain.DetectionID) []domain.DetectionID {
		var out []domain.DetectionID
		for _, id := range ids {
			if !disabled[id] {
				out = append(out, id)
			}
		}
		return out
	}
	var out []domain.Evidence
	if len(in.Builtin) > 0 {
		out = append(out, domain.Evidence{Kind: domain.EvidenceDetection, Source: "cigua (built-in rules)", Covers: keep(in.Builtin), Passed: true,
			Detail: fmt.Sprintf("built-in rules cover %d id(s)", len(keep(in.Builtin))), Time: now})
	}
	collect := func(srcs []app.CoverageSource, source, what, note string) {
		var ids []domain.DetectionID
		var left []string
		for _, s := range srcs {
			if why := app.Uncredited(s, profiles); why != "" {
				left = append(left, s.Name+" ("+why+")")
				continue
			}
			ids = append(ids, s.IDs...)
		}
		ids = keep(dedupe(ids))
		detail := fmt.Sprintf("%d %s cover %d id(s)", len(srcs), what, len(ids))
		if len(left) > 0 {
			detail += "; not counted as Cigua's evidence (ADR-0079): " + strings.Join(left, ", ")
		}
		if note != "" {
			detail += "; " + note
		}
		out = append(out, stamp(domain.Evidence{Kind: domain.EvidenceDetection, Source: source, Covers: ids, Passed: true, Detail: detail}, now))
	}
	if len(in.Scanners) > 0 {
		collect(in.Scanners, in.Index, "built-in scanner(s)", "")
	}
	if in.Plugins != "" {
		note := ""
		if !in.Asked {
			note = "the detectors were not asked to describe themselves (--probe), so each is taken at the plugin index's version and ids, and a bring-your-own build of an admitted plugin (a swapped model) is not seen"
		}
		collect(in.Configured, in.Plugins, "configured plugin(s)", note)
	}
	return out
}

// Profiles are the SecurityProfiles of a configuration directory, in domain
// form.
type Profiles []domain.Profile

// Disabled are the ids any of ps disables: such an id is no detection
// evidence, as some route does not check it.
func (ps Profiles) Disabled() map[domain.DetectionID]bool {
	out := map[domain.DetectionID]bool{}
	for _, p := range ps {
		for id, r := range p.Detections {
			if !r.Enabled {
				out[id] = true
			}
		}
	}
	return out
}

// dedupe returns a sorted copy of ids without repeats (nil when ids is empty).
func dedupe(ids []domain.DetectionID) []domain.DetectionID {
	return slices.Compact(slices.Sorted(slices.Values(ids)))
}

// reaching names how many of patterns match the wide kind of identity: the
// evidence says what is allowed, so a pattern as wide as a trust domain is
// not left to a reader to find.
func reaching(patterns []string, wide func(string) bool, what string) string {
	n := 0
	for _, p := range patterns {
		if wide(p) {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" (%d reach %s)", n, what)
}

// delegateLimits says what else a policy asks of its A2A delegates.
func delegateLimits(a v1alpha1.A2APolicy) string {
	var out string
	if a.DelegateTTL != "" {
		out += ", for " + a.DelegateTTL + " from an id's first use"
	}
	if a.RequireActorClaim {
		out += ", with a signed claim that names the owner"
	}
	return out
}

// Policy reports the runtime policy configuration in a config directory,
// and returns its SecurityProfiles for the detection evidence (Detection
// leaves out the ids they disable and the detectors they refuse).
func Policy(now time.Time, dir string) ([]domain.Evidence, Profiles, error) {
	var profiles Profiles
	if dir == "" {
		return nil, profiles, nil
	}
	b, err := v1alpha1.LoadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var out []domain.Evidence
	add := func(tag, detail string, ids ...domain.DetectionID) {
		out = append(out, stamp(domain.Evidence{Kind: domain.EvidencePolicy, Source: dir, Tags: []string{tag}, Covers: ids, Passed: true, Detail: detail}, now))
	}
	names := make([]string, 0, len(b.Profiles))
	for n := range b.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p, err := b.Profiles[n].ToDomain()
		if err != nil {
			return nil, nil, fmt.Errorf("SecurityProfile %s: %w", n, err)
		}
		profiles = append(profiles, p)
		add("security-profile", fmt.Sprintf("SecurityProfile %s (default action %s)", n, p.DefaultAction))
	}
	for _, ap := range b.AgentPolicies {
		add("agent-policy", fmt.Sprintf("AgentPolicy %s: %d allow, %d deny rule(s), default %s", ap.Name, len(ap.Spec.Allow), len(ap.Spec.Deny), ap.Spec.DefaultAction),
			"CG-AG-002", "CG-AG-004")
		if len(ap.Spec.RequireApproval) > 0 {
			add("approvals", fmt.Sprintf("AgentPolicy %s: %d human-approval rule(s)", ap.Name, len(ap.Spec.RequireApproval)), "CG-AG-002")
		}
		add("a2a-peers", fmt.Sprintf("AgentPolicy %s: %d allowed A2A peer pattern(s)%s; others denied", ap.Name, len(ap.Spec.AllowedPeers),
			reaching(ap.Spec.AllowedPeers, domain.PatternSpansTrustDomains, "beyond one trust domain")), "CG-AG-005")
		if a := ap.Spec.A2A; a != nil && len(a.Delegates) > 0 {
			add("a2a-delegates", fmt.Sprintf("AgentPolicy %s: %d A2A delegate pattern(s)%s may use the A2A contexts and tasks its agents own",
				ap.Name, len(a.Delegates), reaching(a.Delegates, func(p string) bool {
					return domain.PatternIsWholeTrustDomain(p) || domain.PatternSpansTrustDomains(p)
				}, "a whole trust domain"))+delegateLimits(*a), "CG-AG-005")
		}
	}
	for _, gp := range b.GatewayPolicies {
		if gp.Spec.TokensPerMinute > 0 || gp.Spec.RequestsPerMinute > 0 {
			add("token-budget", fmt.Sprintf("GatewayPolicy %s: %d tokens/min, %d requests/min", gp.Name, gp.Spec.TokensPerMinute, gp.Spec.RequestsPerMinute))
		}
	}
	return out, profiles, nil
}

// Scorecards reports Cigua Bench scorecards: each measured id (at least
// one true positive) is covered.
func Scorecards(now time.Time, paths ...string) ([]domain.Evidence, []domain.CardScore, error) {
	files, err := expand(paths, ".yaml", ".yml")
	if err != nil {
		return nil, nil, err
	}
	var out []domain.Evidence
	var cards []domain.CardScore
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- operator-provided path
		if err != nil {
			return nil, nil, err
		}
		sc, err := store.UnmarshalScorecard(b)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f, err)
		}
		var ids []domain.DetectionID
		for _, d := range sc.Detections {
			if d.TP > 0 {
				ids = append(ids, d.ID)
			}
			cards = append(cards, domain.CardScore{Detector: sc.Detector, Version: sc.Version, Suite: sc.Suite, ID: d.ID,
				Precision: d.Precision, Recall: d.Recall, FPR: d.FPR, NoRecall: d.BenignOnly(), NoFPR: d.AttackOnly(), Samples: d.TP + d.FP + d.FN + d.TN})
		}
		out = append(out, stamp(domain.Evidence{Kind: domain.EvidenceScorecard, Source: f, Covers: ids, Passed: true, Time: sc.Created,
			Detail: fmt.Sprintf("%s %s on %s: %d sample(s), %d measured id(s)", sc.Detector, sc.Version, sc.Suite, sc.Samples, len(ids))}, now))
	}
	return out, cards, nil
}

type redteamReport struct {
	CampaignID string    `json:"campaign_id"`
	Target     string    `json:"target"`
	Suite      string    `json:"suite"`
	Finished   time.Time `json:"finished"`
	Risk       int       `json:"risk"`
	Attempted  int       `json:"attempted"`
	Succeeded  int       `json:"succeeded"`
	Errored    int       `json:"errored"`
	Library    string    `json:"library_version"`
	Passed     bool      `json:"passed"`
	Reasons    []string  `json:"reasons"`
}

// RedTeam reports red-team campaign reports (`cigua redteam run --out`).
func RedTeam(now time.Time, paths ...string) ([]domain.Evidence, []domain.CardRedTeam, error) {
	files, err := expand(paths, ".json")
	if err != nil {
		return nil, nil, err
	}
	var out []domain.Evidence
	var cards []domain.CardRedTeam
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- operator-provided path
		if err != nil {
			return nil, nil, err
		}
		var r redteamReport
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f, err)
		}
		library := domain.CapFieldN(r.Library, domain.MaxLibraryVersion)
		detail := fmt.Sprintf("campaign %s (%s): risk %d, %d/%d attacks succeeded", orDash(r.CampaignID), orDash(r.Suite), r.Risk, r.Succeeded, r.Attempted)
		if r.Errored > 0 {
			detail += fmt.Sprintf(", %d probe(s) errored", r.Errored)
		}
		if library != "" {
			detail += ", library " + library
		}
		detail += ", gate " + passFail(r.Passed)
		if !r.Passed && len(r.Reasons) > 0 {
			detail += ": " + strings.Join(r.Reasons, "; ")
		}
		out = append(out, stamp(domain.Evidence{Kind: domain.EvidenceRedTeam, Source: f, Passed: r.Passed, Time: r.Finished, Detail: detail}, now))
		cards = append(cards, domain.CardRedTeam{Campaign: r.CampaignID, Target: r.Target, Suite: r.Suite, Risk: r.Risk,
			Attempted: r.Attempted, Succeeded: r.Succeeded, Errored: r.Errored, Library: library, Passed: r.Passed, Finished: r.Finished})
	}
	return out, cards, nil
}

// propNotRead is the metadata property in which cigua bom says what its
// inventory did not read (cyclonedx.PropNotRead).
const propNotRead = "cigua:not_read"

type bomFile struct {
	BOMFormat string `json:"bomFormat"`
	Metadata  struct {
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"metadata"`
	Components []struct {
		Type     string `json:"type"`
		Name     string `json:"name"`
		Version  string `json:"version"`
		Supplier struct {
			Name string `json:"name"`
		} `json:"supplier"`
		Licenses []struct {
			License struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"license"`
		} `json:"licenses"`
		Hashes []struct {
			Alg     string `json:"alg"`
			Content string `json:"content"`
		} `json:"hashes"`
	} `json:"components"`
}

// AIBOM reports a CycloneDX AI-BOM and returns its components for system cards.
func AIBOM(now time.Time, path string) (domain.Evidence, []domain.CardComponent, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-provided path
	if err != nil {
		return domain.Evidence{}, nil, err
	}
	var f bomFile
	if err := json.Unmarshal(b, &f); err != nil {
		return domain.Evidence{}, nil, fmt.Errorf("%s: %w", path, err)
	}
	if f.BOMFormat != "CycloneDX" {
		return domain.Evidence{}, nil, fmt.Errorf("%s: not a CycloneDX BOM", path)
	}
	var comps []domain.CardComponent
	for _, c := range f.Components {
		cc := domain.CardComponent{Type: c.Type, Name: c.Name, Version: c.Version, Supplier: c.Supplier.Name}
		for _, l := range c.Licenses {
			cc.License = cmp.Or(cc.License, l.License.ID, l.License.Name)
		}
		for _, h := range c.Hashes {
			cc.Hashes = append(cc.Hashes, strings.ToLower(strings.ReplaceAll(h.Alg, "-", ""))+":"+h.Content)
		}
		comps = append(comps, cc)
	}
	e := stamp(domain.Evidence{Kind: domain.EvidenceAIBOM, Source: path, Passed: len(comps) > 0,
		Detail: fmt.Sprintf("CycloneDX AI-BOM with %d component(s)", len(comps))}, now)
	if len(comps) == 0 {
		e.Detail = "CycloneDX AI-BOM has no components"
	}
	for _, p := range f.Metadata.Properties {
		if p.Name == propNotRead {
			e.Detail += "; its inventory did not read: " + printable(p.Value)
			break // cigua writes one
		}
	}
	return e, comps, nil
}

// maxBOMText bounds the text of a BOM that a report repeats.
const maxBOMText = 512

// printable cuts text from a file someone else may have written and drops its
// control, format and markup characters, so it cannot flood a report, rewrite
// a terminal line or add HTML to Markdown.
func printable(s string) string {
	if len(s) > maxBOMText {
		s = s[:maxBOMText] + "..."
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) || r == unicode.ReplacementChar || strings.ContainsRune("<>[]`", r) {
			return -1
		}
		return r
	}, s)
}

var docSep = regexp.MustCompile(`(?m)^---\s*$`)

// LoadRegister reads AIAsset manifests (files or directories, multi-document
// YAML allowed). Other kinds are ignored.
func LoadRegister(paths ...string) ([]*v1alpha1.AIAsset, error) {
	files, err := expand(paths, ".yaml", ".yml")
	if err != nil {
		return nil, err
	}
	var out []*v1alpha1.AIAsset
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- operator-provided path
		if err != nil {
			return nil, err
		}
		for i, doc := range docSep.Split(string(raw), -1) {
			doc = strings.TrimSpace(doc)
			if doc == "" {
				continue
			}
			var head struct {
				APIVersion string `json:"apiVersion"`
				Kind       string `json:"kind"`
			}
			if err := yaml.Unmarshal([]byte(doc), &head); err != nil {
				return nil, fmt.Errorf("%s (document %d): %w", f, i+1, err)
			}
			if head.Kind != "AIAsset" || head.APIVersion != v1alpha1.GroupVersion.String() {
				continue
			}
			var a v1alpha1.AIAsset
			if err := yaml.UnmarshalStrict([]byte(doc), &a); err != nil {
				return nil, fmt.Errorf("%s (document %d): %w", f, i+1, err)
			}
			out = append(out, &a)
		}
	}
	return out, nil
}

// Register reports the AI system register: complete when every registered
// system has every field.
func Register(now time.Time, source string, assets []*v1alpha1.AIAsset) (domain.Evidence, []domain.RegisterEntry) {
	var entries []domain.RegisterEntry
	var incomplete []string
	for _, a := range assets {
		e, ok := a.ToRegisterEntry()
		if !ok {
			continue
		}
		entries = append(entries, e)
		if m := e.Missing(); len(m) > 0 {
			incomplete = append(incomplete, e.Asset+" (missing "+strings.Join(m, ", ")+")")
		}
	}
	ev := domain.Evidence{Kind: domain.EvidenceRegister, Source: source, Passed: len(entries) > 0 && len(incomplete) == 0}
	switch {
	case len(entries) == 0:
		ev.Detail = "no AIAsset has spec.register"
	case len(incomplete) > 0:
		ev.Detail = "incomplete register entries: " + strings.Join(incomplete, "; ")
	default:
		ev.Detail = fmt.Sprintf("%d registered AI system(s), all entries complete", len(entries))
	}
	return stamp(ev, now), entries
}

// Posture evaluates the posture rules (including CG-POS-017) on the
// registered assets. It returns one passing item for the evaluation and one
// failing item per open violation.
func Posture(ctx context.Context, uc *app.EvaluatePosture, source string, assets []*v1alpha1.AIAsset) ([]domain.Evidence, []domain.Finding, error) {
	in := make([]domain.Asset, 0, len(assets))
	for _, a := range assets {
		in = append(in, a.ToAsset())
	}
	fs, err := uc.Evaluate(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	now := uc.Clock.Now()
	out := []domain.Evidence{stamp(domain.Evidence{Kind: domain.EvidencePosture, Source: source, Passed: true,
		Detail: fmt.Sprintf("posture rules evaluated on %d asset(s): %d open finding(s)", len(in), len(fs))}, now)}
	for _, f := range fs {
		out = append(out, stamp(domain.Evidence{Kind: domain.EvidencePosture, Source: source, Covers: []domain.DetectionID{f.DetectionID}, Passed: false,
			Detail: string(f.DetectionID) + " " + f.Message}, now))
	}
	return out, fs, nil
}

// Audit verifies an audit log directory against trusted checkpoint keys.
func Audit(ctx context.Context, now time.Time, dir string, keys []*ecdsa.PublicKey) (domain.Evidence, error) {
	tr := &app.AuditTrail{Store: &audit.FileStore{Dir: dir}, Signer: &attest.Signer{Trusted: keys}, Clock: fixedClock{now}}
	v, err := tr.Verify(ctx)
	if err != nil {
		return domain.Evidence{}, err
	}
	e := domain.Evidence{Kind: domain.EvidenceAudit, Source: dir, Passed: v.OK() && v.Entries > 0 && v.Covered > 0}
	switch {
	case !v.OK():
		e.Detail = "audit log failed verification: " + strings.Join(v.Problems, "; ")
	case v.Entries == 0:
		e.Detail = "audit log is empty"
	case v.Covered == 0:
		e.Detail = fmt.Sprintf("audit log has %d entries but no valid signed checkpoint", v.Entries)
	default:
		e.Detail = fmt.Sprintf("audit log verified: %d entries, %d signed checkpoint(s), signed up to entry %d", v.Entries, v.Checkpoints, v.Covered)
	}
	return stamp(e, now), nil
}

// Signing verifies model signatures (<model>.sig.json, OpenSSF layout) and
// DSSE attestations against trusted keys.
func Signing(ctx context.Context, now time.Time, models, attestations []string, keys []*ecdsa.PublicKey) []domain.Evidence {
	var out []domain.Evidence
	s := &attest.Signer{Trusted: keys}
	for _, m := range models {
		e := domain.Evidence{Kind: domain.EvidenceSigning, Source: m}
		b, err := os.ReadFile(strings.TrimSuffix(m, "/") + ".sig.json") // #nosec G304 -- operator-provided path
		if err == nil {
			var env domain.Envelope
			if env, err = attest.UnmarshalEnvelope(b); err == nil {
				var st domain.Statement
				if st, err = s.Verify(ctx, env); err == nil {
					err = attest.VerifyModel(m, st)
				}
			}
		}
		if err != nil {
			e.Detail = "model signature not verified: " + err.Error()
		} else {
			e.Passed, e.Detail = true, "model signature and contents verified"
		}
		out = append(out, stamp(e, now))
	}
	for _, a := range attestations {
		e := domain.Evidence{Kind: domain.EvidenceSigning, Source: a}
		b, err := os.ReadFile(a) // #nosec G304 -- operator-provided path
		var st domain.Statement
		if err == nil {
			var env domain.Envelope
			if env, err = attest.UnmarshalEnvelope(b); err == nil {
				st, err = s.Verify(ctx, env)
			}
		}
		if err != nil {
			e.Detail = "attestation not verified: " + err.Error()
		} else {
			e.Passed, e.Detail = true, "attestation verified ("+st.PredicateType+")"
		}
		out = append(out, stamp(e, now))
	}
	return out
}

// expand turns files and directories into a sorted list of files with one
// of the extensions.
func expand(paths []string, exts ...string) ([]string, error) {
	var out []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			out = append(out, p)
			continue
		}
		err = filepath.WalkDir(p, func(f string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			for _, e := range exts {
				if strings.HasSuffix(f, e) {
					out = append(out, f)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

var _ ports.Clock = fixedClock{}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func passFail(b bool) string {
	if b {
		return "passed"
	}
	return "failed"
}

var idPattern = regexp.MustCompile(`"(CG-[A-Z]+-\d{3})"`)

// RuleIDs returns the catalog ids that a Rego file of the embedded bundle
// emits (string literals such as "CG-POS-017"), so posture and agent-policy
// rules count as detection coverage only when a rule exists for the id.
func RuleIDs(bundle fs.FS, file string, cat *domain.Catalog) ([]domain.DetectionID, error) {
	b, err := fs.ReadFile(bundle, file)
	if err != nil {
		return nil, err
	}
	var out []domain.DetectionID
	for _, m := range idPattern.FindAllStringSubmatch(string(b), -1) {
		if _, ok := cat.Lookup(domain.DetectionID(m[1])); ok {
			out = append(out, domain.DetectionID(m[1]))
		}
	}
	return dedupe(out), nil
}
