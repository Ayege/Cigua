package app

import (
	"cmp"
	"context"
	"fmt"
	"path"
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
)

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
	// (CatalogEntry.HoldsSecret); a file with such a finding is never sent.
	// ScanArtifact gives its own when this is nil.
	Catalog *domain.Catalog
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
	ref      domain.SkillRef
	dir      string // the skill's folder as the scanners name it, slashes, with a trailing slash
	findings []int  // indexes into the rules' findings
}

// Run rates each skill under t with the rules' findings as context. locs[i]
// is where rules[i] is, as the scanner named it. A skill that the rules
// already flag at SkipSeverity is not sent; one that cannot be rated is
// recorded with the reason, and the rules' verdict stands.
func (j *SkillJudging) Run(ctx context.Context, t ports.ScanTarget, rules []domain.Finding, locs []string) JudgeRun {
	root := cmp.Or(t.Root, t.Ref)
	skills, err := j.Source.Skills(ctx, t.Ref)
	if err != nil {
		jd := domain.SkillJudgment{Skill: ".", Status: domain.JudgeUnread, Detail: "the skills could not be listed: " + domain.CleanJudgeText(err.Error(), 160)}
		return JudgeRun{Judgments: []domain.SkillJudgment{jd}, Findings: []domain.Finding{notJudgedFinding(jd, domain.SkillRef{Name: filepath.Base(t.Ref)}, root)}}
	}
	// Every place is named one way, once: the root and the locations come
	// relative to the working directory, as typed or absolute, and a skill's
	// folder and a finding's location are compared in that one form.
	at := make([]string, len(locs))
	for k, l := range locs {
		at[k] = domain.PlacePath(t.Cwd, l)
	}
	work := assign(skills, domain.PlacePath(t.Cwd, root), rules, at)
	out := make([]domain.SkillJudgment, len(work))
	var wg sync.WaitGroup
	next := make(chan int)
	for range min(max(j.Workers, 1), max(len(work), 1)) {
		wg.Go(func() {
			for i := range next {
				out[i] = j.rate(ctx, work[i], rules, at)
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

// folderKey is a place as domain.PlacePath names it, with a trailing slash, so
// that a prefix test on two of them is a test of folders and not of names.
func folderKey(placed string) string { return strings.TrimSuffix(placed, "/") + "/" }

// assign gives each rule finding to the deepest skill whose folder holds it.
// root and at (one entry for each finding) are as domain.PlacePath names them.
func assign(skills []domain.SkillRef, root string, rules []domain.Finding, at []string) []skillWork {
	work := make([]skillWork, len(skills))
	for i, s := range skills {
		work[i].ref = s
		work[i].dir = folderKey(path.Join(root, s.Rel))
	}
	for k := range rules {
		loc := folderKey(at[k])
		best := -1
		for i, w := range work {
			if strings.HasPrefix(loc, w.dir) && (best < 0 || len(w.dir) > len(work[best].dir)) {
				best = i
			}
		}
		if best >= 0 {
			work[best].findings = append(work[best].findings, k)
		}
	}
	return work
}

// rate decides what to do with one skill: skip it, or send it.
func (j *SkillJudging) rate(ctx context.Context, w skillWork, rules []domain.Finding, at []string) domain.SkillJudgment {
	jd := domain.SkillJudgment{Skill: skillName(w.ref), Unlisted: w.ref.Unlisted}
	var ids []string
	for _, k := range w.findings {
		if rules[k].Severity >= SkipSeverity {
			ids = append(ids, string(rules[k].DetectionID))
		}
	}
	if len(ids) > 0 {
		slices.Sort(ids)
		ids = slices.Compact(ids)
		jd.Status = domain.JudgeSkipped
		jd.Detail = "the rules already found a finding at " + SkipSeverity.String() + " severity (" + strings.Join(ids, ", ") + "), which a rating cannot change"
		return jd
	}
	req := ports.JudgeRequest{Skill: w.ref.Name, Rel: w.ref.Rel, Unlisted: w.ref.Unlisted, Findings: judgeFindings(w, rules, at)}
	ref, withheld := j.withholdSecrets(w, rules, at)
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
	for _, f := range plan.Send {
		b, err := j.Source.Read(ctx, w.ref, f, maxReadBytes)
		switch {
		case err != nil && domain.IsSkillMD(f.Path):
			jd.Status, jd.Detail = domain.JudgeUnread, "SKILL.md could not be read: "+domain.CleanJudgeText(err.Error(), 120)
			return jd
		case err != nil:
			req.NotSent = append(req.NotSent, domain.NotSent{Path: f.Path, Size: f.Size, Reason: notSentUnread})
		case domain.HoldsPrivateKey(b):
			req.NotSent = append(req.NotSent, domain.NotSent{Path: f.Path, Size: f.Size, Reason: domain.NotSentSecret})
		default:
			req.Files = append(req.Files, ports.JudgeFile{Path: f.Path, Content: b})
		}
	}
	if !slices.ContainsFunc(req.Files, func(f ports.JudgeFile) bool { return domain.IsSkillMD(f.Path) }) {
		jd.Status, jd.Detail, jd.Left = domain.JudgeUnread, "SKILL.md was not sent: it holds a private key", req.NotSent
		return jd
	}
	slices.SortFunc(req.NotSent, func(a, b domain.NotSent) int { return strings.Compare(a.Path, b.Path) })
	jd.Sent, jd.Left = len(req.Files), req.NotSent
	res, err := j.Judge.Judge(ctx, req)
	if err != nil {
		jd.Status, jd.Detail = domain.JudgeUnavailable, "the scan was cancelled"
		return jd
	}
	jd.Status, jd.Detail = res.Status, domain.CleanJudgeText(res.Detail, 200)
	if res.Status == domain.JudgeJudged {
		jd.Verdict = citedFiles(res.Verdict, req.Files)
	}
	return jd
}

// withholdSecrets takes out of a skill's files those that carry a finding of
// a detection that the catalog says means a plaintext secret, whatever the
// file's name: they are never read or sent, and are named with the reason. A
// finding is matched to a file by its location under the skill's folder, in
// any case (a disk that ignores case names the same file in either). A
// finding located at a folder, which says that a secret is somewhere in it
// and not where, holds back every file under it: the skill's own folder holds
// back them all (and with SKILL.md the skill is not judged), and so does a
// folder above it, such as the scanned folder. at is as in assign.
func (j *SkillJudging) withholdSecrets(w skillWork, rules []domain.Finding, at []string) (domain.SkillRef, []domain.NotSent) {
	var held []string
	for k := range rules {
		if !j.Catalog.HoldsSecret(rules[k].DetectionID) {
			continue
		}
		loc := folderKey(at[k])
		if rel, ok := strings.CutPrefix(loc, w.dir); ok {
			held = append(held, strings.ToLower(strings.TrimSuffix(rel, "/")))
		} else if strings.HasPrefix(w.dir, loc) {
			held = append(held, "")
		}
	}
	if len(held) == 0 {
		return w.ref, nil
	}
	ref := w.ref
	ref.Files = nil
	var out []domain.NotSent
	for _, f := range w.ref.Files {
		p := strings.ToLower(f.Path)
		if slices.ContainsFunc(held, func(h string) bool { return h == "" || p == h || strings.HasPrefix(p, h+"/") }) {
			out = append(out, domain.NotSent{Path: f.Path, Size: f.Size, Reason: domain.NotSentRuleSecret})
			continue
		}
		ref.Files = append(ref.Files, f)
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
	// the run reserves by. A skill whose SKILL.md does not fit is not sent at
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
func (j *SkillJudging) Estimate(ctx context.Context, root string, overhead int) ([]JudgeEstimate, error) {
	skills, err := j.Source.Skills(ctx, root)
	if err != nil {
		return nil, err
	}
	out := make([]JudgeEstimate, 0, len(skills))
	for _, s := range skills {
		plan, _ := j.plan(s, nil, overhead)
		e := JudgeEstimate{Skill: skillName(s), Dir: filepath.ToSlash(filepath.Clean(filepath.Join(root, filepath.FromSlash(s.Rel)))),
			Files: len(s.Files), Sent: len(plan.Send), Left: plan.NotSent, Unlisted: s.Unlisted, TooLarge: !plan.SkillMD}
		if plan.SkillMD {
			bytes := int64(overhead) + domain.JudgeHeaderBytes + domain.JudgeFindingsBytes + domain.JudgeNotSentBytes
			for _, f := range plan.Send {
				bytes += domain.FileBytesBound(f)
			}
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
// form the judge is told them: as the rules said them, bounded.
func judgeFindings(w skillWork, rules []domain.Finding, at []string) []ports.JudgeFinding {
	idx := slices.Clone(w.findings)
	slices.SortStableFunc(idx, func(a, b int) int { return cmp.Compare(rules[b].Severity, rules[a].Severity) })
	var out []ports.JudgeFinding
	for _, k := range idx {
		f := rules[k]
		if f.Severity <= domain.SeverityInfo {
			continue
		}
		if len(out) == maxJudgeFindings {
			break
		}
		file, _ := strings.CutPrefix(folderKey(at[k]), w.dir)
		file = strings.TrimSuffix(file, "/")
		out = append(out, ports.JudgeFinding{ID: string(f.DetectionID), Severity: f.Severity.String(), File: domain.CleanJudgeText(file, 200),
			Message: domain.CleanJudgeText(f.Message, maxFindingText)})
	}
	return out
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
		if jd.InPart() {
			msg += "; not sent: " + leftSummary(jd)
		}
	}
	loc := skillLocation(root, s)
	return domain.Finding{DetectionID: domain.DetectionNotJudged, Message: msg, Resource: domain.Resource{Kind: "skill", Name: s.Name, Location: loc},
		Attributes: map[string]string{"judge": "llm", "judge_status": string(jd.Status), "not_sent": fmt.Sprint(len(jd.Left) + jd.Unlisted)}}
}

// leftSummary names the files not sent, a few of them, and counts the rest.
func leftSummary(jd domain.SkillJudgment) string {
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
