package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

const (
	// JudgeSource is the source of the findings that the judge adds, and
	// JudgeCheck names the pass when it fails as a whole.
	JudgeSource = "skill-judge"
	JudgeCheck  = "skill-judge"

	// DefaultJudgeInputTokens is the size limit of a request: above 100,000
	// input tokens the model's price is five times higher (ADR-0077).
	DefaultJudgeInputTokens = 100_000
	// DefaultJudgeWorkers is how many skills are rated at once.
	DefaultJudgeWorkers = 4

	// SkipSeverity is the severity of a rule finding that makes the judge
	// skip a skill: the highest there is, which no rating can raise.
	SkipSeverity = domain.SeverityCritical

	// maxJudgeFindings bounds the rules' findings that the judge is told of,
	// and maxFindingText the length of each one's message.
	maxJudgeFindings = 40
	maxFindingText   = 300
	// maxNamedLeft bounds the files that a finding names one by one.
	maxNamedLeft = 5
	// maxReadBytes is the largest file that is read to be sent: a file this
	// size cannot fit the limit anyway.
	maxReadBytes = 1 << 20
	// frameTokens is what the fixed lines of the request add to the planner's
	// count.
	frameTokens = 1500
	// listedTokens is what the list of files not sent can take per file, in
	// tokens.
	listedTokens = 60

	// notSentUnread is the reason of a file that was listed and could not be
	// read when its turn came.
	notSentUnread = "could not be read"

	// secretFindingText is the message that the judge is told for a finding
	// of a detection that means a secret: a scanner's own message can quote
	// the match, so none of it is sent.
	secretFindingText = "a scanner reports a secret here; the match and the file are not sent"
	// otherDetectionID and otherFindingText are what the judge is told for a
	// finding of a detection that is not in the catalog, in place of its id
	// and its message: a plugin may name its own detections anything and say
	// anything in them, a match included, and what it found is not known.
	otherDetectionID = "a scanner's own detection"
	otherFindingText = "a scanner reports a detection that is not in Cigua's catalog here; it may be a secret, so its id, its message and the file are not sent"
)

// holdKind is why the file of a rule's finding is held back from the judge.
type holdKind int

const (
	// holdNone: the finding is told in the rules' words, and its file is sent.
	holdNone holdKind = iota
	// holdSecret: a detection that the catalog marks holds_secret.
	holdSecret
	// holdOther: a detection that is not in the catalog, which may be a
	// secret, so it is held back as one is.
	holdOther
)

// holdFor is why the file of a finding of detection id is held back, by the
// catalog: a detection that it does not name is held back as a possible
// secret, so that a scanner with ids of its own sends none of what it found.
func holdFor(c *domain.Catalog, id domain.DetectionID) holdKind {
	e, ok := c.Lookup(id)
	if !ok {
		return holdOther
	}
	if e.HoldsSecret {
		return holdSecret
	}
	return holdNone
}

// SkillJudging is the LLM pass of the skill check (ADR-0077). It runs after
// the scanners, on every skill under a scanned folder, and only adds
// findings: a rating of normal adds none, and nothing here removes, lowers
// or waives a finding of a rule.
type SkillJudging struct {
	Source ports.SkillSource
	Judge  ports.SkillJudge
	// Workers is how many skills are rated at once (DefaultJudgeWorkers).
	Workers int
	// MaxInputTokens is the size limit of one request (DefaultJudgeInputTokens).
	MaxInputTokens int
	// Catalog says which detections mean that a file holds a secret
	// (CatalogEntry.HoldsSecret); a file with such a finding, or with one of a
	// detection that the catalog does not name, is never sent. ScanArtifact
	// gives its own when this is nil; with none, every finding is one that
	// the catalog does not name.
	Catalog *domain.Catalog
	// Secrets finds the values that the secret rules match in a text. Each
	// is taken out of every file's text, and of every finding's message,
	// before it is sent, with the tokens that look random
	// (domain.RedactSecrets), whether a rule reported it or not: a rule can
	// be off in the profile, and a scanner can fail or skip a file. With
	// none, only the tokens that look random are taken out.
	Secrets ports.SecretPatterns
}

// redact takes the secret-like values out of a text that is about to be
// sent, and counts them.
func (j *SkillJudging) redact(b []byte) ([]byte, int) {
	var known []domain.Span
	if j.Secrets != nil {
		known = j.Secrets.SecretSpans(b)
	}
	return domain.RedactSecrets(b, known)
}

// redactText is redact for a string. The whole text is redacted before it
// is cleaned or cut to a length: a value that a cut would end in the middle
// of is found whole.
func (j *SkillJudging) redactText(s string) (string, int) {
	b, n := j.redact([]byte(s))
	return string(b), n
}

// JudgeRun is what the pass did on one scanned folder.
type JudgeRun struct {
	// Judgments has one entry per skill found, in the order of the skills'
	// folders; Findings are the findings to add.
	Judgments []domain.SkillJudgment
	Findings  []domain.Finding
}

// skillWork is a skill with the findings of the rules that are in it.
type skillWork struct {
	ref domain.SkillRef
	// findings are indexes into the rules' findings, files the file of each
	// under the skill's folder ("" for the skill itself), and hold why each
	// one's file is held back, if it is.
	findings []int
	files    []string
	hold     []holdKind
	// critical are the ids of the findings at SkipSeverity in the skill or
	// at a folder above it.
	critical []string
}

// JudgeListing is the skills under a scanned folder and their files, as they
// were when it was taken, or why they could not be listed.
type JudgeListing struct {
	Skills []domain.SkillRef
	Err    error
}

// List takes the listing that a rating reads by. A scan takes it before its
// scanners run: each file is then listed as it was before any scanner read
// it, and the read refuses a file that changed since (SkillFile.Stamp), so
// a file that is swapped after a scanner read it is not sent as the file
// that the scanner saw. A file that appears after the listing is in no
// skill's listing and is never sent.
func (j *SkillJudging) List(ctx context.Context, t ports.ScanTarget) JudgeListing {
	skills, err := j.Source.Skills(ctx, t.Ref)
	return JudgeListing{Skills: skills, Err: err}
}

// Run is RunListed on a listing that is taken now.
func (j *SkillJudging) Run(ctx context.Context, t ports.ScanTarget, rules []domain.Finding, locs []string) JudgeRun {
	return j.RunListed(ctx, t, j.List(ctx, t), rules, locs)
}

// RunListed rates each skill of the listing with the rules' findings as
// context. locs[i] is where rules[i] is, as the scanner named it. A skill
// that the rules already flag at SkipSeverity is not sent; one that cannot
// be rated is recorded with the reason, and the rules' verdict stands.
func (j *SkillJudging) RunListed(ctx context.Context, t ports.ScanTarget, l JudgeListing, rules []domain.Finding, locs []string) JudgeRun {
	root := cmp.Or(t.Root, t.Ref)
	skills, err := l.Skills, l.Err
	if err != nil {
		jd := domain.SkillJudgment{Skill: ".", Status: domain.JudgeUnread, Detail: "the skills could not be listed: " + domain.CleanJudgeText(err.Error(), 160)}
		return JudgeRun{Judgments: []domain.SkillJudgment{jd}, Findings: []domain.Finding{notJudgedFinding(jd, domain.SkillRef{Name: filepath.Base(t.Ref)}, root)}}
	}
	// Each location is placed once, in every form that it can be read in:
	// the skip of a critical skill, the findings told to the judge and the
	// hold-back of secret files use the one answer.
	pl := newPlacer(j.Source, t, skills)
	spots := make([]spot, len(locs))
	for k, l := range locs {
		spots[k] = pl.locate(l)
	}
	hold := make([]holdKind, len(rules))
	for k := range rules {
		hold[k] = holdFor(j.Catalog, rules[k].DetectionID)
	}
	work := assign(skills, pl, rules, spots, hold)
	held := secretHolds(len(skills), hold, spots)
	// What is held back is settled for every skill before any is rated: a
	// file that is held back in one skill is held back under each name that
	// any skill lists for it.
	refs := make([]domain.SkillRef, len(work))
	withheld := make([][]domain.NotSent, len(work))
	for i := range work {
		refs[i], withheld[i] = withholdSecrets(work[i], held[i], j.Source.Fold)
	}
	pl.withholdOtherNames(skills, held, refs, withheld)
	out := make([]domain.SkillJudgment, len(work))
	var wg sync.WaitGroup
	next := make(chan int)
	for range min(max(j.Workers, 1), max(len(work), 1)) {
		wg.Go(func() {
			for i := range next {
				out[i] = j.rate(ctx, work[i], refs[i], withheld[i], rules)
			}
		})
	}
	for i := range work {
		select {
		case next <- i:
		case <-ctx.Done():
			out[i] = domain.SkillJudgment{Skill: skillName(work[i].ref), Status: domain.JudgeUnavailable, Detail: "the scan was cancelled"}
		}
	}
	close(next)
	wg.Wait()
	run := JudgeRun{Judgments: out}
	for i, jd := range out {
		if f, ok := judgeFinding(jd, work[i].ref, root); ok {
			run.Findings = append(run.Findings, f)
		}
		if jd.Status == domain.JudgeJudged && jd.InPart() || jd.Status != domain.JudgeJudged && jd.Status != domain.JudgeSkipped {
			run.Findings = append(run.Findings, notJudgedFinding(jd, work[i].ref, root))
		}
	}
	return run
}

func skillName(s domain.SkillRef) string { return cmp.Or(s.Rel, ".") }

// assign gives each rule finding to the skill whose folder holds it, or that
// it names, with its file under the skill; a finding at SkipSeverity also
// skips every skill under a folder that it names. A finding that cannot be
// placed is given to no skill, and skips none: sending that skill costs a
// request, and the rules' verdict stands. The file of a finding that is held
// back is the one that the listing names, never the scanner's text.
func assign(skills []domain.SkillRef, pl *placer, rules []domain.Finding, spots []spot, hold []holdKind) []skillWork {
	work := make([]skillWork, len(skills))
	for i, s := range skills {
		work[i].ref = s
	}
	for k := range rules {
		for _, h := range spots[k].hits {
			w := &work[h.skill]
			if rules[k].Severity >= SkipSeverity {
				w.critical = append(w.critical, string(rules[k].DetectionID))
			}
			if h.kind == hitAbove || slices.Contains(w.findings, k) {
				continue
			}
			w.findings = append(w.findings, k)
			w.hold = append(w.hold, hold[k])
			if hold[k] != holdNone {
				w.files = append(w.files, pl.listedName(h))
			} else {
				w.files = append(w.files, pl.name(h))
			}
		}
	}
	return work
}

// rate decides what to do with one skill: skip it, or send it.
func (j *SkillJudging) rate(ctx context.Context, w skillWork, ref domain.SkillRef, withheld []domain.NotSent, rules []domain.Finding) domain.SkillJudgment {
	jd := domain.SkillJudgment{Skill: skillName(w.ref), Unlisted: w.ref.Unlisted}
	if ids := slices.Clone(w.critical); len(ids) > 0 {
		slices.Sort(ids)
		ids = slices.Compact(ids)
		jd.Status = domain.JudgeSkipped
		jd.Detail = "the rules already found a finding at " + SkipSeverity.String() + " severity (" + strings.Join(ids, ", ") + "), which a rating cannot change"
		return jd
	}
	findings, inFindings := j.judgeFindings(w, rules)
	req := ports.JudgeRequest{Skill: w.ref.Name, Rel: w.ref.Rel, Unlisted: w.ref.Unlisted, Findings: findings}
	plan, _ := j.plan(ref, req.Findings, j.Judge.Overhead())
	plan.NotSent = append(plan.NotSent, withheld...)
	if !plan.SkillMD {
		jd.Left = plan.NotSent
		if i := slices.IndexFunc(withheld, func(n domain.NotSent) bool { return domain.IsSkillMD(n.Path) }); i >= 0 {
			jd.Status, jd.Detail = domain.JudgeUnread, "SKILL.md was not sent: "+withheld[i].Reason
			return jd
		}
		jd.Status, jd.Detail = domain.JudgeTooLarge, "SKILL.md was not sent: it is over the size limit, is binary, secret-like or a link"
		return jd
	}
	req.NotSent = plan.NotSent
	sizes := make(map[string]int64, len(plan.Send))
	for _, f := range plan.Send {
		sizes[f.Path] = f.Size
		b, err := j.Source.Read(ctx, w.ref, f, maxReadBytes)
		switch {
		case err != nil && domain.IsSkillMD(f.Path):
			jd.Status, jd.Detail = domain.JudgeUnread, "SKILL.md could not be read: "+domain.CleanJudgeText(err.Error(), 120)
			return jd
		case errors.Is(err, ports.ErrSkillFileChanged):
			req.NotSent = append(req.NotSent, domain.NotSent{Path: f.Path, Size: f.Size, Reason: domain.NotSentChanged})
		case err != nil:
			req.NotSent = append(req.NotSent, domain.NotSent{Path: f.Path, Size: f.Size, Reason: notSentUnread})
		case domain.HoldsPrivateKey(b):
			req.NotSent = append(req.NotSent, domain.NotSent{Path: f.Path, Size: f.Size, Reason: domain.NotSentSecret})
		default:
			// The text that is sent, and that the request's size is counted
			// from, is the redacted one.
			text, n := j.redact(b)
			req.Files = append(req.Files, ports.JudgeFile{Path: f.Path, Content: text, Redacted: n})
		}
	}
	if !slices.ContainsFunc(req.Files, func(f ports.JudgeFile) bool { return domain.IsSkillMD(f.Path) }) {
		jd.Status, jd.Detail, jd.Left = domain.JudgeUnread, "SKILL.md was not sent: it holds a private key", req.NotSent
		return jd
	}
	// The names in a request are text that is sent as well: the report keeps
	// them as they are on this machine, the model is given them redacted.
	send := j.redactNames(&req, &jd, sizes)
	jd.Redacted = addRedaction(jd.Redacted, domain.RedactedInFindings, inFindings)
	jd.Sent, jd.Left = len(req.Files), req.NotSent
	res, err := j.Judge.Judge(ctx, send)
	if err != nil {
		jd.Status, jd.Detail = domain.JudgeUnavailable, "the scan was cancelled"
		return jd
	}
	jd.Status, jd.Detail = res.Status, domain.CleanJudgeText(res.Detail, 200)
	if res.Status == domain.JudgeBudget {
		jd.Redacted = nil // the request did not start, so no text was sent
	}
	if res.Status == domain.JudgeJudged {
		jd.Verdict = citedFiles(res.Verdict, send.Files)
		for i, name := range jd.Verdict.Files {
			k := slices.IndexFunc(send.Files, func(f ports.JudgeFile) bool { return f.Path == name })
			jd.Verdict.Files[i] = req.Files[k].Path
		}
	}
	return jd
}

// addRedaction counts n values taken out of the text or the name of path.
func addRedaction(rs []domain.Redaction, path string, n int) []domain.Redaction {
	if n == 0 {
		return rs
	}
	if i := slices.IndexFunc(rs, func(r domain.Redaction) bool { return r.Path == path }); i >= 0 {
		rs[i].Values += n
		return rs
	}
	return append(rs, domain.Redaction{Path: path, Values: n})
}

// redactNames is the request to send for r: r with the secret-like values
// taken out of every name in it, the skill's name and folder and the names
// of the files sent and not sent. A file can be named after a token. What
// was taken out is counted in jd under the name as it is on this machine
// ("." for the skill's own), with what was taken out of each sent file's
// text, and the request says the counts.
//
// Two sent files must not read as one to the model, which cites files by
// name: a name that, redacted, is another sent file's gets a number in
// brackets at its end when that fits the length of the name as it was (a
// request is never longer than its size was planned), and its file is not
// sent otherwise (domain.NotSentSameName). r loses such a file too, so that
// its files stay those of the request, one for one, and its files not sent
// are in order; sizes are the sizes of its files as they were listed.
func (j *SkillJudging) redactNames(r *ports.JudgeRequest, jd *domain.SkillJudgment, sizes map[string]int64) ports.JudgeRequest {
	names, counts := make([]string, len(r.Files)), make([]int, len(r.Files))
	used := map[string]bool{}
	for i, f := range r.Files {
		if names[i], counts[i] = j.redactText(f.Path); counts[i] == 0 {
			used[names[i]] = true
		}
	}
	var keep, sent []ports.JudgeFile
	for i, f := range r.Files {
		name := names[i]
		if counts[i] > 0 {
			for k := 2; used[name] && k <= len(r.Files)+1; k++ {
				name = fmt.Sprintf("%s (%d)", names[i], k)
			}
			if used[name] || len(name) > len(f.Path) {
				r.NotSent = append(r.NotSent, domain.NotSent{Path: f.Path, Size: sizes[f.Path], Reason: domain.NotSentSameName})
				continue
			}
			used[name] = true
		}
		keep = append(keep, f)
		jd.Redacted = addRedaction(jd.Redacted, f.Path, f.Redacted+counts[i])
		f.Path, f.Redacted = name, f.Redacted+counts[i]
		sent = append(sent, f)
	}
	r.Files = keep
	slices.SortFunc(r.NotSent, func(a, b domain.NotSent) int { return strings.Compare(a.Path, b.Path) })
	out := *r
	out.Files = sent
	name := func(s, path string) string {
		t, n := j.redactText(s)
		jd.Redacted = addRedaction(jd.Redacted, path, n)
		out.NamesRedacted += n
		return t
	}
	out.Skill, out.Rel = name(r.Skill, "."), name(r.Rel, ".")
	out.NotSent = slices.Clone(r.NotSent)
	for i, n := range out.NotSent {
		out.NotSent[i].Path = name(n.Path, n.Path)
	}
	return out
}

// withholdSecrets takes out of a skill's files those that secretHolds holds
// back, whatever the file's name: they are never read or sent, and are named
// with the reason. held names files and folders under the skill's folder as
// keys ("" for all of it); a folder holds back every file under it, and with
// SKILL.md the skill is not judged. A file that a finding names counts before
// one under a folder that it names, and a secret before a detection that the
// catalog does not name.
func withholdSecrets(w skillWork, held []heldPlace, fold func(string) string) (domain.SkillRef, []domain.NotSent) {
	if len(held) == 0 {
		return w.ref, nil
	}
	ref := w.ref
	ref.Files = nil
	var out []domain.NotSent
	for _, f := range w.ref.Files {
		p := strings.ToLower(fold(f.Path))
		reason := ""
		for _, r := range []struct {
			kind  holdKind
			named bool
			why   string
		}{{holdSecret, true, domain.NotSentRuleSecret}, {holdOther, true, domain.NotSentRuleOther},
			{holdSecret, false, domain.NotSentRuleSecretNear}, {holdOther, false, domain.NotSentRuleOtherNear}} {
			if slices.ContainsFunc(held, func(h heldPlace) bool {
				return h.kind == r.kind && (h.rel == p || !r.named && (h.rel == "" || strings.HasPrefix(p, h.rel+"/")))
			}) {
				reason = r.why
				break
			}
		}
		if reason == "" {
			ref.Files = append(ref.Files, f)
			continue
		}
		out = append(out, domain.NotSent{Path: f.Path, Size: f.Size, Reason: reason})
	}
	return ref, out
}

// plan chooses the files of one skill to send under the size limit, and
// returns the tokens that the request holds besides them.
func (j *SkillJudging) plan(ref domain.SkillRef, findings []ports.JudgeFinding, overhead int) (domain.JudgePlan, int) {
	limit := cmp.Or(j.MaxInputTokens, DefaultJudgeInputTokens)
	spent := domain.PlanTokens(int64(overhead)) + frameTokens + findingsTokens(findings) + listedTokens*min(len(ref.Files), domain.MaxJudgeListed)
	return domain.PlanJudgePayload(ref.Files, limit, spent), spent
}

// JudgeEstimate is what one skill would cost to rate, known from the files'
// sizes alone: the plan of PlanJudgePayload, and an upper bound of the
// request's tokens. Nothing is read and nothing is sent.
type JudgeEstimate struct {
	// Skill is the skill's folder under the scanned one ("." for the scanned
	// folder), and Dir that folder as the scanners name it.
	Skill string
	Dir   string
	// Files and Sent count the files listed and the files that would be sent.
	Files, Sent int
	// Left names the files that would not be sent, and Unlisted counts the
	// files that no listing named.
	Left     []domain.NotSent
	Unlisted int
	// PromptTokens bounds the request's input tokens at one token a byte of
	// the text the model sees (domain.PromptTokenBound), the same bound that
	// the run reserves by, for whichever of the files a run sends. A skill whose SKILL.md does not fit is not sent at
	// all (TooLarge) and has none.
	PromptTokens int
	TooLarge     bool
}

// Estimate plans, for every skill under root, what a rating would send,
// without reading a file or calling the judge. The rules' findings, which
// the real request also holds, are not known here, so the bound makes room
// for the most that the request lets its lists hold (domain.JudgeFindingsBytes
// and JudgeNotSentBytes, which the judge keeps to). overhead is the judge's
// Overhead, in bytes; no Judge is needed, so no credential is. The bound is
// of the text the model sees, so it is what the run's reservation is at most.
// Which files a run sends is not known here either: a finding can hold back
// a file that the plan sends, and a larger file then takes its room. So the
// bound counts the files at their worst fill (domain.WorstFillBytes), not at
// the plan's, and Sent and Left say what is sent when nothing is held back.
func (j *SkillJudging) Estimate(ctx context.Context, root string, overhead int) ([]JudgeEstimate, error) {
	skills, err := j.Source.Skills(ctx, root)
	if err != nil {
		return nil, err
	}
	limit := cmp.Or(j.MaxInputTokens, DefaultJudgeInputTokens)
	out := make([]JudgeEstimate, 0, len(skills))
	for _, s := range skills {
		plan, _ := j.plan(s, nil, overhead)
		e := JudgeEstimate{Skill: skillName(s), Dir: filepath.ToSlash(filepath.Clean(filepath.Join(root, filepath.FromSlash(s.Rel)))),
			Files: len(s.Files), Sent: len(plan.Send), Left: plan.NotSent, Unlisted: s.Unlisted, TooLarge: !plan.SkillMD}
		if plan.SkillMD {
			// The files' part is the worst fill, with no room taken for
			// findings or for the list of files not sent: the run takes
			// such room, and so plans no more than this.
			bytes := int64(overhead) + domain.JudgeHeaderBytes + domain.JudgeFindingsBytes + domain.JudgeNotSentBytes +
				domain.WorstFillBytes(s.Files, limit, domain.PlanTokens(int64(overhead))+frameTokens)
			e.PromptTokens = int(domain.PromptTokenBound(bytes))
		}
		out = append(out, e)
	}
	return out, nil
}

// citedFiles keeps, of the files that a verdict names, those that were sent:
// a name that the model made up, or one of a file it was not given, is not
// shown as a file the reasons rest on.
func citedFiles(v domain.JudgeVerdict, sent []ports.JudgeFile) domain.JudgeVerdict {
	var keep []string
	for _, f := range v.Files {
		if slices.ContainsFunc(sent, func(s ports.JudgeFile) bool { return s.Path == f }) && !slices.Contains(keep, f) {
			keep = append(keep, f)
		}
	}
	v.Files = keep
	return v
}

// judgeFindings are the findings of the rules in a skill, worst first, in the
// form the judge is told them: as the rules said them, bounded, but for a
// secret finding, whose message is secretFindingText, and one of a detection
// that the catalog does not name, whose id and message are otherDetectionID
// and otherFindingText. Every id that is told is the catalog's or that one.
// It also counts the secret-like values that it took out of them.
func (j *SkillJudging) judgeFindings(w skillWork, rules []domain.Finding) ([]ports.JudgeFinding, int) {
	idx := make([]int, len(w.findings))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int { return cmp.Compare(rules[w.findings[b]].Severity, rules[w.findings[a]].Severity) })
	var out []ports.JudgeFinding
	total := 0
	for _, i := range idx {
		f, file := rules[w.findings[i]], w.files[i]
		if f.Severity <= domain.SeverityInfo {
			continue
		}
		if len(out) == maxJudgeFindings {
			break
		}
		// A rule's message can quote the line it matched, and the name of a
		// file that the listing does not give is the scanner's text: both
		// are redacted as a file's text is, whole, before they are cut to
		// their length.
		id, msg, n := string(f.DetectionID), "", 0
		switch w.hold[i] {
		case holdSecret:
			msg = secretFindingText
		case holdOther:
			id, msg = otherDetectionID, otherFindingText
		default:
			msg, n = j.redactText(f.Message)
			msg = domain.CleanJudgeText(msg, maxFindingText)
		}
		file, m := j.redactText(file)
		total += n + m
		out = append(out, ports.JudgeFinding{ID: id, Severity: f.Severity.String(), File: domain.CleanJudgeText(file, 200), Message: msg, Redacted: n + m})
	}
	return out, total
}

func findingsTokens(fs []ports.JudgeFinding) int {
	n := 0
	for _, f := range fs {
		n += domain.PlanTokens(int64(len(f.ID)+len(f.Severity)+len(f.File)+len(f.Message))) + 20
	}
	return n
}

// skillLocation is where a finding about the skill is reported: its SKILL.md.
func skillLocation(root string, s domain.SkillRef) string {
	name := ""
	for _, f := range s.Files {
		if domain.IsSkillMD(f.Path) {
			name = f.Path
		}
	}
	return filepath.ToSlash(filepath.Join(root, filepath.FromSlash(s.Rel), filepath.FromSlash(name)))
}

// judgeFinding is the finding for a verdict of malicious or suspicious. The
// reasons are the model's words, which a skill's text can influence: they are
// cleaned, bounded, and said to be model output wherever they are shown.
func judgeFinding(jd domain.SkillJudgment, s domain.SkillRef, root string) (domain.Finding, bool) {
	id := jd.Verdict.Class.Detection()
	if jd.Status != domain.JudgeJudged || id == "" {
		return domain.Finding{}, false
	}
	var reasons []string
	for _, r := range jd.Verdict.Reasons[:min(len(jd.Verdict.Reasons), domain.MaxJudgeReasons)] {
		if r = domain.CleanJudgeText(r, domain.MaxJudgeReasonLen); r != "" {
			reasons = append(reasons, r)
		}
	}
	msg := "an LLM judge rates this skill " + string(jd.Verdict.Class) + " (the judge's words, as data, not verified: " + strings.Join(reasons, "; ") + ")"
	if jd.InPart() {
		msg += "; judged in part: " + leftSummary(jd)
	}
	attrs := map[string]string{"judge": "llm", "judge_class": string(jd.Verdict.Class), "judged_in_part": fmt.Sprint(jd.InPart())}
	if len(jd.Verdict.Files) > 0 {
		attrs["judge_files"] = strings.Join(jd.Verdict.Files, ",")
	}
	loc := skillLocation(root, s)
	return domain.Finding{DetectionID: id, Message: msg, Resource: domain.Resource{Kind: "skill", Name: s.Name, Location: loc}, Attributes: attrs}, true
}

// notJudgedFinding is the finding for a skill that was not rated, or not rated
// in full. It carries the status and a cause without content, and the names of
// the files left out, cleaned.
func notJudgedFinding(jd domain.SkillJudgment, s domain.SkillRef, root string) domain.Finding {
	var msg string
	if jd.Status == domain.JudgeJudged {
		msg = "skill judged by the LLM judge in part: " + leftSummary(jd)
	} else {
		msg = "skill not judged by the LLM judge (" + string(jd.Status) + "): " + jd.Detail
		if files := leftFiles(jd); files != "" {
			msg += "; not sent: " + files
		}
		if r := redactedSummary(jd); r != "" {
			msg += "; " + r
		}
	}
	loc := skillLocation(root, s)
	return domain.Finding{DetectionID: domain.DetectionNotJudged, Message: msg, Resource: domain.Resource{Kind: "skill", Name: s.Name, Location: loc},
		Attributes: map[string]string{"judge": "llm", "judge_status": string(jd.Status), "not_sent": fmt.Sprint(len(jd.Left) + jd.Unlisted), "redacted": fmt.Sprint(jd.RedactedValues())}}
}

// leftSummary says what the model was not shown: the files not sent
// (leftFiles), then the values redacted from the text that was sent.
func leftSummary(jd domain.SkillJudgment) string {
	s, r := leftFiles(jd), redactedSummary(jd)
	if s != "" && r != "" {
		return s + "; " + r
	}
	return s + r
}

// leftFiles names the files not sent, a few of them, and counts the rest.
func leftFiles(jd domain.SkillJudgment) string {
	var names []string
	for _, l := range jd.Left[:min(len(jd.Left), maxNamedLeft)] {
		names = append(names, fmt.Sprintf("%s (%s)", domain.CleanJudgeText(l.Path, 80), l.Reason))
	}
	more := len(jd.Left) - len(names) + jd.Unlisted
	s := strings.Join(names, ", ")
	if more > 0 {
		s += fmt.Sprintf(" and %d more", more)
	}
	return s
}

// redactedSummary counts the secret-like values that were redacted, and
// names a few of the files they were in ("." is the skill's own name).
func redactedSummary(jd domain.SkillJudgment) string {
	if len(jd.Redacted) == 0 {
		return ""
	}
	var files []string
	for _, r := range jd.Redacted[:min(len(jd.Redacted), maxNamedLeft)] {
		files = append(files, domain.CleanJudgeText(r.Path, 80))
	}
	if n := len(jd.Redacted) - len(files); n > 0 {
		files = append(files, fmt.Sprintf("%d more", n))
	}
	return fmt.Sprintf("%d secret-like values redacted from the text sent (%s)", jd.RedactedValues(), strings.Join(files, ", "))
}
