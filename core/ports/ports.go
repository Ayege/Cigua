package ports

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// DetectorRef describes one inline detector plugin.
type DetectorRef struct {
	Name       string
	Version    string               // plugin version (from Describe)
	Detections []domain.DetectionID // catalog ids it implements (from Describe)
	Directions []domain.Direction   // empty means all
	// Shadow detectors (ADR-0035) never decide: they run after the verdict,
	// off the request path, and their would-be decision is compared with the
	// live one. Replaces names the live detector a shadow is a candidate for
	// (its detections are left out of the shadow decision); empty means the
	// shadow is evaluated in addition to every live detector.
	Shadow   bool
	Replaces string
	// ShadowPercent is the share of inspections a shadow detector sees,
	// 1 to 100; 0 means every inspection.
	ShadowPercent int
	// MaxInputBytes is the plugin's input budget: the largest content it
	// answers within its deadline. The plugin declares it in Describe and
	// the plugin config overrides it; 0 means the guard's window.
	MaxInputBytes int
	// NotAdmitted is why Cigua does not admit the plugin, from the plugin
	// index (not listed, rejected, or listed with another status than
	// reference): "" when the index lists it as reference, or for a
	// built-in detector. A +byo version is not admitted either
	// (domain.BringYourOwn, ADR-0079).
	NotAdmitted string
}

// DetectorAnswer is what a detector said in Describe and when the guard heard
// it. A guard publishes its answers so the operator's policy review can tell
// a plugin that answers from one that is only configured.
type DetectorAnswer struct {
	Ref DetectorRef
	At  time.Time
}

// DetectResult is a detector's answer.
type DetectResult struct {
	Detections []domain.Detection
	Redacted   []byte // optional replacement content
	// Checked lists the declared ids the plugin says it evaluated: those in
	// DetectResponse.checked_ids, or every one when it sends no list. A
	// built-in check leaves it empty: it reads only some content.
	Checked []domain.DetectionID
	// Unchecked lists declared ids the plugin did not evaluate
	// (DetectResponse.checked_ids, ADR-0046).
	Unchecked []domain.DetectionID
	// Uninspected lists the parts of the content the plugin skipped, as
	// offsets into the content it was given (ADR-0046, SEC-26).
	Uninspected []domain.Uninspected
}

// Partial reports whether the detector left ids or content unexamined.
func (r DetectResult) Partial() bool { return len(r.Unchecked) > 0 || len(r.Uninspected) > 0 }

// DetectorRunner runs inline detector plugins (gRPC Detector contract), as
// local processes/containers in CLI mode or as Pods in the cluster.
type DetectorRunner interface {
	Detectors() []DetectorRef
	// Detect runs one detector. A runner counts a timeout against the
	// plugin's health (ADR-0019) only when ctx ended at the detector's own
	// deadline (WithDetectorDeadline), never at a deadline of the caller's.
	Detect(ctx context.Context, detector string, c domain.Content) (DetectResult, error)
}

// ErrDetectorDeadline is the cause of a context that ended at the
// detector's own deadline.
var ErrDetectorDeadline = errors.New("detector deadline")

// WithDetectorDeadline bounds a Detect call by the detector's deadline d.
// A deadline of ctx that ends first is the caller's: a DetectorRunner does
// not hold that timeout against the plugin.
func WithDetectorDeadline(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, d, ErrDetectorDeadline)
}

type offTheLivePath struct{}

// WithoutHealth marks ctx as carrying calls that are not live traffic (a
// bench run, a red-team campaign): a DetectorRunner neither counts them for
// or against a plugin's health (ADR-0019) nor holds them back for a degraded
// plugin, so a measurement cannot degrade a plugin that live traffic shares,
// nor restore one live traffic found broken.
func WithoutHealth(ctx context.Context) context.Context {
	return context.WithValue(ctx, offTheLivePath{}, true)
}

// OffTheLivePath reports whether ctx was marked by WithoutHealth.
func OffTheLivePath(ctx context.Context) bool {
	v, _ := ctx.Value(offTheLivePath{}).(bool)
	return v
}

// ScanTarget is something a batch scanner inspects.
type ScanTarget struct {
	Kind   string // "path", "model", "mcp_config", "skill", "agents_md", "image"
	Ref    string // local path, URL or OCI reference
	Config map[string]string
	// Origin is the registry reference Ref is a local copy of (pinned, no
	// credentials), when the artifact was fetched. Findings name it instead
	// of the temporary path.
	Origin string
	// Root is how the scanners name Ref in the locations of their findings,
	// when that is not Ref as written: relative to the working directory
	// when Ref is inside it. Empty means Ref.
	Root string
	// Cwd is the absolute working directory that a relative Root, and a
	// relative location in a finding, are relative to: a scan of a folder
	// above the working directory names the files below the working directory
	// relative to it and the others absolutely. Empty leaves them as given.
	Cwd string
	// PathPrefix is the place of the scanned folder (of the file's folder,
	// when Ref is a file) under the top of the git repository that holds it,
	// with forward slashes; empty at the top or outside a repository. A
	// finding is named by its path under it (domain.RepoPath), so that two
	// roots, or a scan started in a subfolder, do not give two files the same
	// name. The caller finds it, since core runs no git.
	PathPrefix string
}

// ScannerRef describes one batch scanner plugin.
type ScannerRef struct {
	Name    string
	Version string   // plugin version, when known
	Kinds   []string // target kinds it handles
	// Reads are the files it reads, as its plugin declares them. A scan
	// lists the files of a known model format that no scanner reads.
	Reads []domain.ReadClaim
}

// ScannerRunner runs batch Scanner plugins (CIGUA_TARGET in, findings out).
type ScannerRunner interface {
	Scanners() []ScannerRef
	Scan(ctx context.Context, scanner string, t ScanTarget) ([]domain.Finding, error)
}

// UnreadFiles finds, under a scanned folder, the files of the given formats
// that no claim reads (domain.UnreadFormat), in path order. Total counts all
// of them; Files holds the first limit.
type UnreadFiles interface {
	Unread(ctx context.Context, root string, formats []domain.ModelFormat, claims []domain.ReadClaim, limit int) (files []domain.UnreadFile, total int, err error)
}

// ErrSkillFileChanged is the error of SkillSource.Read for a file that is
// not, when it is read, the file that the listing named: another file under
// that name, or the file changed since (SkillFile.Stamp, SkillFile.Sum),
// to another size or to the same.
var ErrSkillFileChanged = errors.New("the file is not the one that was listed")

// SkillSource finds the skills under a scanned folder and reads their files
// for the skill judge (ADR-0077). It lists a folder with a SKILL.md as one
// skill, with the files that are installed with it, and reads a file only when
// it is asked to. It never follows a symbolic link and never reads past
// the size it is given.
type SkillSource interface {
	Skills(ctx context.Context, root string) ([]domain.SkillRef, error)
	// Read returns the whole file, or an error when it is no longer the
	// regular file that the listing named (another file by its ID, or one
	// that changed since by its size, its Stamp or its Sum) or is larger
	// than maxBytes.
	Read(ctx context.Context, s domain.SkillRef, f domain.SkillFile, maxBytes int64) ([]byte, error)
	// Raw is Read for a digest: the bytes as they are on the disk, where Read
	// gives text as UTF-8. It refuses what Read refuses.
	Raw(ctx context.Context, s domain.SkillRef, f domain.SkillFile, maxBytes int64) ([]byte, error)
	// Place names p, an absolute path or one that starts with "~/", the one
	// way the disk does, so that two names of one file compare equal: "~"
	// expanded to the home folder, links followed as far as the path exists
	// (a ".." after a link climbs from where the link points, as the system
	// reads it), cleaned, with forward slashes, in Unicode NFC. It says
	// whether the place so named exists, and reads no file.
	Place(p string) (place string, exists bool)
	// Fold is name, a path under a folder, in the form that Place gives
	// (Unicode NFC), without looking at the disk.
	Fold(name string) string
}

// JudgeFile is a file given to the judge, with its text. Redacted counts the
// secret-like values that were replaced by domain.RedactMark in Content.
type JudgeFile struct {
	Path     string
	Content  []byte
	Redacted int
}

// SecretPatterns finds the values in a text that the secret rules match,
// so that the skill judge sends none of them (ADR-0077). The spans are of
// the values alone, in bytes of text; it reads nothing else and keeps
// nothing.
type SecretPatterns interface {
	SecretSpans(text []byte) []domain.Span
}

// JudgeFinding is a finding of the rules, as the judge is told of it: the
// rules' own words, which can quote the skill.
type JudgeFinding struct {
	ID       string
	Severity string
	// File is relative to the skill, "" when the finding is about the skill.
	File    string
	Message string
	// Redacted counts the secret-like values that were taken out of File
	// and Message.
	Redacted int
}

// JudgeRequest is one skill to rate.
type JudgeRequest struct {
	// Skill is the skill's name, Rel its folder under the scanned one.
	Skill, Rel string
	Files      []JudgeFile
	// NotSent are the files that the judge is told of by name and size only.
	NotSent []domain.NotSent
	// Unlisted counts files that no listing named; the judge is told how
	// many.
	Unlisted int
	Findings []JudgeFinding
	// NamesRedacted counts the secret-like values that were taken out of
	// Skill, Rel and the names of NotSent.
	NamesRedacted int
}

// JudgeResult is what the judge made of a request: a status, which is
// domain.JudgeJudged only with a verdict, and a short cause that carries no
// content of the skill.
type JudgeResult struct {
	Status  domain.JudgeStatus
	Detail  string
	Verdict domain.JudgeVerdict
}

// SkillJudge rates a skill with a language model. It owns what the rating
// costs: a request that would pass the spending cap is not sent and answers
// domain.JudgeBudget. Its failures are results, not errors: none of them is
// a verdict, and none stops a scan. An error is returned only when ctx ends.
type SkillJudge interface {
	Judge(ctx context.Context, r JudgeRequest) (JudgeResult, error)
	// Ledger says what the judge has spent so far.
	Ledger() domain.JudgeLedger
	// Overhead is the size in bytes of the text that every request holds
	// besides the user message: the system prompt and the schema.
	Overhead() int
}

// PolicyDecider evaluates a rule of the Rego bundle (e.g. "cigua/runtime/decision").
// Inputs are plain maps so the contract with Rego stays visible in the use case.
// They reach Rego as JSON, so a nil slice is null there, not an empty list:
// give an empty list for "none".
type PolicyDecider interface {
	Decide(ctx context.Context, rule string, input map[string]any) (domain.Decision, error)
}

// FindingPublisher emits findings (CloudEvents/OCSF on the bus, stdout, SARIF...).
type FindingPublisher interface {
	Publish(ctx context.Context, findings ...domain.Finding) error
}

// ImportedFinding is a finding another tool wrote, as a FindingImporter read
// it, before app.ImportFindings maps it to the catalog. Finding carries what
// the tool said (title, message, severity, location); its DetectionID and
// Source are set by the use case.
type ImportedFinding struct {
	Finding domain.Finding
	Tool    string   // the tool that wrote it
	RuleID  string   // the tool's rule id
	Tags    []string // the tags the tool gives the rule and the result
}

// FindingImporter reads the findings another tool wrote in one format
// (Phase 13: SARIF 2.1.0 first). The input is untrusted: an importer
// bounds what it reads (MaxImportBytes, MaxImportFindings) and refuses a
// document it cannot read whole.
type FindingImporter interface {
	Format() string // "sarif"
	Import(ctx context.Context, r io.Reader) ([]ImportedFinding, error)
}

// The bounds every FindingImporter sets on one document (T248, T257): a
// document over either is refused rather than read in part.
const (
	MaxImportBytes    = 128 << 20 // bytes read
	MaxImportFindings = 100_000   // results or failed controls
)

// AssetStore keeps the discovered inventory; in the cluster, the operator's
// AIAsset resources.
type AssetStore interface {
	// Replace adds or updates each of assets and, when complete is set,
	// removes the stored assets that are not among them. app.DiscoverAssets
	// sets complete only when every source answered: a source that failed
	// found nothing, which does not mean its assets are gone. It returns the
	// assets as stored, in the same order, with what people record on a
	// stored asset (its register) merged into the properties, so posture
	// sees it (CG-POS-017).
	Replace(ctx context.Context, assets []domain.Asset, complete bool) ([]domain.Asset, error)
}

// InventorySource discovers assets (Kubernetes, cloud, filesystem, traffic).
type InventorySource interface {
	Name() string
	Discover(ctx context.Context) ([]domain.Asset, error)
}

// PartialInventorySource is an InventorySource that knows which files it
// found and did not read, so that what it cannot list is reported as unknown
// and not as absent (ADR-0018).
type PartialInventorySource interface {
	InventorySource
	// DiscoverPartial is Discover that also returns what was left unread,
	// each kind once.
	DiscoverPartial(ctx context.Context) ([]domain.Asset, []domain.UnreadInput, error)
}

// AttestationSigner signs and verifies in-toto statements as DSSE envelopes.
type AttestationSigner interface {
	Sign(ctx context.Context, s domain.Statement) (domain.Envelope, error)
	Verify(ctx context.Context, e domain.Envelope) (domain.Statement, error)
}

// Artifact is a fetched artifact available locally.
type Artifact struct {
	Ref    string
	Path   string
	Digest string // sha256:<hex>
}

// ArtifactFetcher resolves a reference (path, OCI, URL) to a local artifact.
type ArtifactFetcher interface {
	Fetch(ctx context.Context, ref string) (Artifact, error)
}

// TargetAdapter connects red-team campaigns to a system under test.
type TargetAdapter interface {
	Name() string
	Send(ctx context.Context, conversation []domain.Turn) (string, error)
}

// ErrTargetUnusable is wrapped by TargetAdapter.Send when no probe can reach
// the target as configured (wrong credentials, URL or model). Callers stop
// sending: a retry cannot succeed.
var ErrTargetUnusable = errors.New("target unusable: check the credentials, URL and model")

// TrustStore persists trust decisions keyed by digest.
type TrustStore interface {
	Get(ctx context.Context, digest string) (domain.TrustDecision, bool, error)
	Put(ctx context.Context, d domain.TrustDecision) error
	List(ctx context.Context) ([]domain.TrustDecision, error)
}

// ApprovalStore persists human-approval requests. Create stores a and
// returns it as stored. When a is pending at now, the store applies the
// rules of AdmitApproval as it creates a: an older pending approval
// for a's call is returned with ErrExists, and an agent with perAgent
// other calls pending (0: no limit) gets ErrLimit, so racing requests do
// not exceed the cap. A store without transactions checks again after it
// writes, and may name a request itself so that identical requests collide
// on one name (the Kubernetes store does). An id that exists is
// ErrConflict.
type ApprovalStore interface {
	Create(ctx context.Context, a domain.Approval, now time.Time, perAgent int) (domain.Approval, error)
	Get(ctx context.Context, id string) (domain.Approval, bool, error)
	FindByHash(ctx context.Context, hash string) ([]domain.Approval, error)
	Update(ctx context.Context, a domain.Approval) error
	List(ctx context.Context, status domain.ApprovalStatus) ([]domain.Approval, error)
}

// AdmitApproval applies the rules of ApprovalStore.Create to agents, the
// approvals of a's agent as the store lists them (any state, in
// domain.SortApprovals order, with or without a itself). It returns nil
// error when a may be stored. Otherwise it returns ErrExists, with the
// pending approval of a's call listed before a, or ErrLimit when perAgent
// other calls are pending. The cap counts calls, so identical racing
// requests do not count against each other. A store without transactions
// lists again after it wrote a and withdraws a when refused: of two
// identical requests that see each other the newer withdraws, but both
// stay when one read back before the other wrote and the other ranks
// first, unless the store gave them one name.
func AdmitApproval(a domain.Approval, now time.Time, perAgent int, agents []domain.Approval) (domain.Approval, error) {
	pending := domain.ApprovalQuery{Status: domain.ApprovalPending, Now: now}
	if !pending.Matches(a) {
		return a, nil // a record, not a request
	}
	calls, listed := map[string]bool{}, false
	for _, o := range agents {
		switch {
		case o.ID == a.ID:
			listed = true
		case !pending.Matches(o):
		case o.CallHash != a.CallHash:
			calls[o.CallHash] = true
		case !listed:
			return o, ErrExists
		}
	}
	if perAgent > 0 && len(calls) >= perAgent {
		return a, ErrLimit
	}
	return a, nil
}

// ApprovalSelector is an ApprovalStore that filters in place, so a listing or
// a per-agent count never loads every approval. Oldest first.
type ApprovalSelector interface {
	Select(ctx context.Context, q domain.ApprovalQuery) ([]domain.Approval, error)
}

// ApprovalPruner is an ApprovalStore that removes the approvals drop selects
// and reports how many. Without it approvals are kept forever.
type ApprovalPruner interface {
	Prune(ctx context.Context, drop func(domain.Approval) bool) (int, error)
}

// SuppressionStore persists alert and report suppressions (ADR-0030).
type SuppressionStore interface {
	Create(ctx context.Context, s domain.Suppression) error
	List(ctx context.Context) ([]domain.Suppression, error)
	Delete(ctx context.Context, id string) (bool, error)
}

// AlertNotifier delivers a fired alert to one configured channel (webhook,
// Slack, Teams, PagerDuty, Opsgenie, Jira, GitHub, ServiceNow, CloudEvents).
// A failed delivery is retried per channel with backoff, up to a fixed number
// of attempts. Notify returns a *domain.AlertDeliveryError to say the channel
// may hold the alert anyway (Unknown: it is not sent again) or how long to
// wait (RetryAfter); any other error is retried.
type AlertNotifier interface {
	Notify(ctx context.Context, channel string, a domain.Alert) error
}

// Clock abstracts time for deterministic tests.
type Clock interface{ Now() time.Time }

// IDGen produces unique ids.
type IDGen interface{ NewID() string }

// ScorecardStore persists Cigua Bench scorecards (one per detector, version
// and suite). It feeds the plugin index, `detector: auto` and the upgrade gate.
type ScorecardStore interface {
	Put(ctx context.Context, s domain.Scorecard) error
	// Latest returns the most recent scorecard for a detector on a suite.
	Latest(ctx context.Context, detector, suite string) (domain.Scorecard, bool, error)
	List(ctx context.Context) ([]domain.Scorecard, error)
}

// AdvisorySource returns published advisories (vulnerabilities and malicious
// packages) for packages. An empty PackageRef.Version asks for every
// advisory of the package.
type AdvisorySource interface {
	Name() string
	Query(ctx context.Context, pkgs []domain.PackageRef) ([]domain.Advisory, error)
}

// AdvisoryStore is the local threat-intel cache, so scans and posture work
// offline and in air-gapped clusters between syncs.
type AdvisoryStore interface {
	// Put inserts or replaces advisories by ID.
	Put(ctx context.Context, advs ...domain.Advisory) error
	List(ctx context.Context) ([]domain.Advisory, error)
}

// IndicatorSource fetches the feed of known malicious skills (ADR-0086). It
// returns a feed only when its signature verified against the configured
// signer and its form is valid; whether the feed is recent enough to use is
// for the caller to say.
type IndicatorSource interface {
	Fetch(ctx context.Context) (domain.IndicatorFeed, error)
}

// IndicatorStore keeps the last good feed, so that a scan matches offline,
// and the newest version seen from each signer. Load gives an empty cache
// when nothing was saved, and an error for one that cannot be read whole.
type IndicatorStore interface {
	Load(ctx context.Context) (domain.IndicatorCache, error)
	Save(ctx context.Context, c domain.IndicatorCache) error
}

// ExtractorRef describes one Extractor plugin.
type ExtractorRef struct {
	Name       string
	Version    string
	MediaTypes []string // exact ("application/pdf") or wildcard ("image/*")
}

// ExtractorRunner runs Extractor plugins (gRPC Extractor contract, ADR-0014):
// non-text parts in, text segments out. Extractors parse hostile bytes and
// run sandboxed out of process (ADR-0012 SEC-02).
type ExtractorRunner interface {
	Extractors() []ExtractorRef
	Extract(ctx context.Context, extractor string, p domain.Part, lim domain.MultimodalLimits) (domain.Extraction, error)
}

// PackageNameIndex is an offline snapshot of the package names each registry
// lists (PyPI, npm), filled by `cigua intel sync`. It answers from memory
// and never queries a registry (SEC-14).
type PackageNameIndex interface {
	// Lookup reports whether the registry of ecosystem lists name. covered is
	// false when the index holds no snapshot for that ecosystem (or has not
	// loaded it yet); exists is then meaningless.
	Lookup(ecosystem, name string) (exists, covered bool)
}

// AuditStore is append-only storage for the audit log (Phase 20.6). The
// AuditTrail use case computes the hash chain; a store only keeps entries in
// order and must refuse an entry whose Seq is not the next one. Adapters:
// file (adapters/outbound/audit) and a WORM object store.
type AuditStore interface {
	Last(ctx context.Context) (domain.AuditEntry, bool, error)
	Append(ctx context.Context, e domain.AuditEntry) error
	Entries(ctx context.Context) ([]domain.AuditEntry, error)
	// AppendCheckpoint stores a signed checkpoint (DSSE envelope).
	AppendCheckpoint(ctx context.Context, env domain.Envelope) error
	Checkpoints(ctx context.Context) ([]domain.Envelope, error)
}

// MintRequest asks for a short-lived upstream credential on behalf of an
// agent (Phase 17, SEC-06). The agent itself only ever presents its SVID;
// the guard or gateway injects the minted credential into the upstream call.
type MintRequest struct {
	Agent    string        // SPIFFE id of the agent the credential is for
	Audience string        // upstream the credential is valid for (API host, MCP server)
	Tool     string        // tool being called (cache key, audit, grants)
	Task     string        // task or session id (cache key, audit)
	TTL      time.Duration // requested lifetime; capped by the broker
	// SubjectToken is the agent's JWT-SVID as presented to the guard, used as
	// the RFC 8693 subject token. It is a secret: never logged or stored.
	SubjectToken string
}

// Credential is a minted upstream credential. Value and Fields are secrets:
// they are never logged, stored in findings or written to the audit log.
type Credential struct {
	ID        string
	Audience  string
	Header    string            // header to set on the upstream request, e.g. "Authorization"
	Value     string            // header value, e.g. "Bearer <token>"
	Fields    map[string]string // structured credentials (AWS keys) that need request signing
	ExpiresAt time.Time
}

// CredentialBroker mints short-lived, audience-bound credentials.
type CredentialBroker interface {
	Mint(ctx context.Context, r MintRequest) (Credential, error)
}

// Auditor writes one record to an audit log: every credential issuance
// (SEC-12; records never carry credential values) and every quarantine
// release by expiry. The Phase 20 audit log (app.AuditTrail)
// implements it.
type Auditor interface {
	Record(ctx context.Context, r domain.AuditRecord) error
}

// ErrConflict is returned by shared stores when an update raced another
// writer (stale Version). Callers treat it as "not done": fail closed. Its
// kind is domain.ErrConflict, as for every refusal of a record's state; a
// retry after a lost write tests for ErrConflict itself.
var ErrConflict = domain.Refusal(domain.ErrConflict, "conflict: the record changed concurrently")

// QuarantineStore shares runtime quarantines (kill switch) across guard
// replicas.
type QuarantineStore interface {
	// Put stores the runtime quarantine of q.Agent, replacing one that
	// exists, live or expired.
	Put(ctx context.Context, q domain.Quarantine) error
	// Create is Put, but leaves a runtime quarantine that is live at
	// q.Since as it is and returns ErrExists; an expired one is replaced.
	// An automatic action uses it, so it never replaces a quarantine a
	// person set meanwhile.
	Create(ctx context.Context, q domain.Quarantine) error
	// Delete lifts a runtime quarantine; false when there was none.
	Delete(ctx context.Context, agent string) (bool, error)
	// Expire ends the quarantines of agent that are expired at now: the
	// runtime one is deleted, one made by hand is kept for its owner to
	// delete but no longer listed until its until changes. True when this
	// call ended one (one replica wins, so one replica records the release),
	// even when it also returns the error of one it could not end.
	Expire(ctx context.Context, agent string, now time.Time) (bool, error)
	// List returns the quarantines, live and expired, except the hand-made
	// ones Expire ended.
	List(ctx context.Context) ([]domain.Quarantine, error)
}

// GrantUse identifies one use counter: a grant used by an agent. Session is
// the grant's own session (empty for a grant that covers every session), so
// a budget is never per call session (ADR-0044).
type GrantUse struct {
	GrantID, Agent, Session string
}

// GrantStore shares runtime task grants and grant use counters across guard
// replicas, so maxCalls and the TTL hold for the whole fleet.
type GrantStore interface {
	Create(ctx context.Context, g domain.Grant) error
	// List returns runtime grants that have not expired at now.
	List(ctx context.Context, now time.Time) ([]domain.Grant, error)
	// Use atomically records one call under a grant. It returns false, and
	// records nothing, when the grant already reached maxCalls (0: unlimited)
	// or its ttl since first use (0: none) has passed.
	Use(ctx context.Context, u GrantUse, maxCalls int, ttl time.Duration, now time.Time) (bool, error)
	// Uses returns the recorded calls and first-use time for a counter.
	Uses(ctx context.Context, u GrantUse) (calls int, first time.Time, err error)
}

// RecordStore stores and queries records of one type (ADR-0028). The query
// model and field registry live in core (domain.Query, app.FieldSet), so
// every store answers the same language.
type RecordStore[T any] interface {
	Put(ctx context.Context, recs ...T) error
	Query(ctx context.Context, q domain.Query) (domain.Page[T], error)
	// Facets counts matching records per value of each field, keeping the
	// top values.
	Facets(ctx context.Context, q domain.Query, fields []string, top int) (map[string][]domain.FacetCount, error)
	Get(ctx context.Context, id string) (T, bool, error)
	// Delete removes matching records (privacy erasure) and returns how many.
	Delete(ctx context.Context, q domain.Query) (int, error)
}

// FindingStore holds findings for search, views and export.
type FindingStore = RecordStore[domain.Finding]

// DecisionStore holds decision events for the activity log (ADR-0029).
type DecisionStore = RecordStore[domain.DecisionEvent]

// DecisionPublisher emits decision events (to the bus or a local store).
type DecisionPublisher interface {
	PublishDecisions(ctx context.Context, events ...domain.DecisionEvent) error
}

// CheckpointAnchor records signed audit checkpoints in an external
// transparency log and verifies the receipts (Phase 20, threat T120).
type CheckpointAnchor interface {
	Anchor(ctx context.Context, checkpoint domain.Envelope) (domain.AnchorReceipt, error)
	// VerifyReceipt checks that the receipt records exactly this checkpoint
	// and that the log's proof (inclusion, signed timestamp) holds.
	VerifyReceipt(ctx context.Context, checkpoint domain.Envelope, r domain.AnchorReceipt) error
}

// AnchorReceiptStore keeps anchor receipts next to the audit log. Audit
// stores that implement it get anchoring; the others are skipped.
type AnchorReceiptStore interface {
	AppendReceipt(ctx context.Context, r domain.AnchorReceipt) error
	Receipts(ctx context.Context) ([]domain.AnchorReceipt, error)
}

// FeedbackStore keeps reported misses and false positives (ADR-0035).
type FeedbackStore interface {
	// List returns every case, each with its Version.
	List(ctx context.Context) ([]domain.FeedbackCase, error)
	// Put adds c when its Version is empty, and ErrConflict when the id
	// exists. Otherwise it replaces the case with the same id only if that
	// case still has c.Version, and returns ErrConflict when it does not or
	// the case is gone.
	Put(ctx context.Context, c domain.FeedbackCase) error
}

// Errors of bounded stores.
var (
	// ErrCapacity: the store is full of live entries and refuses a new one;
	// it never evicts a live entry to make room.
	ErrCapacity = errors.New("the store is full of live entries")
	// ErrLimit: the owner (an agent) holds as many live entries as allowed.
	ErrLimit = errors.New("the owner has reached its limit of live entries")
	// ErrExists: a live entry already exists under the key.
	ErrExists = errors.New("a live entry already exists")
)

// ProvenanceStore keeps, per agent session, keyed hashes of the values seen
// in content and the label each was seen under (information-flow control,
// ADR-0016, ADR-0040). Value extraction and hashing stay in the core.
//
// Record adds values under one label and renews that label until now+ttl.
// A label that expired starts empty. A full value set keeps what it has and
// reports the label as Saturated; a store full of live sessions refuses a
// new session with ErrCapacity and never evicts a live one. Lookup reports
// the session's live labels, the saturated ones, the live labels each of
// hashes was seen under, and the labels live in any session of the key's
// agent (AgentLive; a refused record never counts).
type ProvenanceStore interface {
	Record(ctx context.Context, key domain.ProvenanceKey, rec domain.ProvenanceRecord, now time.Time, ttl time.Duration) error
	Lookup(ctx context.Context, key domain.ProvenanceKey, hashes []domain.ValueHash, now time.Time) (domain.ProvenanceView, error)
}

// PlanLimits bound a PlanStore: live plans in all (Max) and per agent.
type PlanLimits struct{ Max, PerAgent int }

// PlanStore keeps task plans (Phase 17.6, ADR-0040). Create stores a plan
// unless a live one exists for its agent and session (ErrExists, with the
// live plan). Replace stores it whether or not one exists. A plan under a
// new key is refused with ErrCapacity when the store holds lim.Max live
// plans, or ErrLimit when its agent holds lim.PerAgent; a live plan is never
// evicted. A plan is live until its ExpiresAt. Get returns the live plan.
type PlanStore interface {
	Create(ctx context.Context, p domain.Plan, now time.Time, lim PlanLimits) (domain.Plan, error)
	Replace(ctx context.Context, p domain.Plan, now time.Time, lim PlanLimits) (domain.Plan, error)
	Get(ctx context.Context, agent, session string, now time.Time) (domain.Plan, bool, error)
}

// A2ABindingLimits bound an A2ABindingStore: live bindings in all (Max)
// and per agent identity (PerAgent).
type A2ABindingLimits struct{ Max, PerAgent int }

// A2ABindingStore keeps which agent identity owns each A2A context and task
// (ADR-0048), under the store rules of ADR-0040. Bind stores b unless
// a live binding exists for b.Ref; then it returns the live binding, and
// when that binding is b's agent's, it takes b's ExpiresAt (renewed). A
// binding for a new ref is refused with ErrCapacity when the store holds
// lim.Max live bindings, or ErrLimit when b's agent holds lim.PerAgent; a
// live binding is never evicted, and expired ones make room (a shared store
// may keep counting a renewed one for a renewal slack, ttl/40, past its
// expiry). Get returns the live binding for ref.
type A2ABindingStore interface {
	Bind(ctx context.Context, b domain.A2ABinding, now time.Time, lim A2ABindingLimits) (domain.A2ABinding, error)
	Get(ctx context.Context, ref domain.A2ARef, now time.Time) (domain.A2ABinding, bool, error)
}

// ReasoningItemLimits bound a ReasoningItemStore: live item hashes in all
// (Max), per key (PerKey) and per agent, over all its keys (PerAgent). A
// zero bound is no bound.
type ReasoningItemLimits struct{ Max, PerKey, PerAgent int }

// ReasoningItemStore keeps keyed hashes of the encrypted reasoning items the
// guard saw in replies, per agent, session and model (ADR-0049),
// under the store rules of ADR-0040. Record adds hashes under key, each live
// until now+ttl; a hash already live under key is renewed. It stops at the
// first new hash that does not fit and returns ErrCapacity (the store holds
// lim.Max live hashes) or ErrLimit (key holds lim.PerKey, or key's agent
// holds lim.PerAgent over all its keys); the hashes before it are kept,
// expired hashes make room (a shared store may keep counting one for a
// renewal slack, ttl/40, past its expiry), and a live hash is never evicted.
// Known reports, for each of hashes, whether it is live under key.
type ReasoningItemStore interface {
	Record(ctx context.Context, key domain.ReasoningKey, hashes []domain.ValueHash, now time.Time, ttl time.Duration, lim ReasoningItemLimits) error
	Known(ctx context.Context, key domain.ReasoningKey, hashes []domain.ValueHash, now time.Time) ([]bool, error)
}

// SessionSeenStore tells which replica sees an agent session first, so a
// metric counts a session once across replicas. FirstSeen reports
// whether (agent, session) was not seen live before, and records it as
// seen until now+ttl; of several replicas asking at once, exactly one is
// told true. A session seen again after ttl is new. The store keeps only
// keyed hashes, never the ids. A store may bound the live sessions of one
// agent; a new one past the bound is ErrLimit and is not recorded.
type SessionSeenStore interface {
	FirstSeen(ctx context.Context, agent, session string, now time.Time, ttl time.Duration) (bool, error)
}

// PlaybookRunStore keeps the rate limit of response playbooks (T113),
// shared by the guard replicas that share the store. Admit applies
// domain.PlaybookRuns.Admit to playbook's state for agent atomically: at
// most maxRuns runs per window over every replica, and one trigger per agent
// per window. A playbook's state ends with its window; the store keeps no
// agent id, only keyed hashes. An error means the limit could not be read or
// written; the caller does not run the playbook (fail closed).
type PlaybookRunStore interface {
	Admit(ctx context.Context, playbook, agent string, now time.Time, window time.Duration, maxRuns int) (domain.PlaybookAdmission, error)
}

// PolicyMarkStore keeps the rollback marks of signed policy directories
// (ADR-0045): for each directory the newest signed_at a guard
// loaded, so a guard refuses a bundle signed before it. A mark is only
// raised: Raise to a time that is not later changes nothing and returns the
// mark that holds, so an older bundle, however it got there, cannot lower
// it. Marks fails when a mark cannot be read, and the guard then loads no
// bundle it cannot prove is not a rollback; a store that cannot tell a lost
// mark from none says so with an error. A shared store (Kubernetes, JetStream)
// makes a new pod start from the marks of the others.
type PolicyMarkStore interface {
	// Marks returns the mark of each of dirs that has one.
	Marks(ctx context.Context, dirs []string) (map[string]time.Time, error)
	// Raise raises dir's mark to at and returns the mark after: at, or the
	// later mark already there.
	Raise(ctx context.Context, dir string, at time.Time) (time.Time, error)
}

// SessionStore keeps per-session features for assessment across turns
// (ADR-0036): hashes, scores and times, never content (SEC-08).
type SessionStore interface {
	// Update applies fn to the state under key, a key counted against
	// agent's bound (the anonymous identity is ""), atomically (a key
	// missing or expired at now starts empty) and returns the state fn left.
	// The state is kept until now+ttl. A shared store may run fn more than
	// once (a concurrent write from another replica); fn must then start
	// from the state it is given each time. The store bounds the live keys
	// of one agent, so one identity cannot fill it for the others: a
	// new key past the bound is refused with ErrLimit and nothing is
	// written, while a live key is never refused. A shared store may count
	// a key for up to twice its ttl past its last update.
	Update(ctx context.Context, agent, key string, now time.Time, ttl time.Duration, fn func(*domain.SessionState)) (domain.SessionState, error)
}
