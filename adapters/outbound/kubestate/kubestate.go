// Package kubestate keeps guard state in Kubernetes resources so every guard
// replica shares it (ADR-0027): approvals (ToolApproval), runtime grants
// (AgentGrant), grant use counters (GrantUsage) and runtime quarantines
// (AgentQuarantine). Updates are compare-and-swap on resourceVersion: a
// single-use approval or a maxCalls counter can never be overspent by two
// replicas racing; the loser gets ports.ErrConflict and fails closed.
package kubestate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Labels used for lookups.
const (
	labelCallHash = "cigua.dev/call-hash"
	// labelAgent holds hashLabel(agent): a SPIFFE id is not a valid label
	// value. One agent's approvals are listed by it.
	labelAgent   = "cigua.dev/agent-hash"
	labelManaged = "cigua.dev/managed-by"
	managedBy    = "cigua-guard"
	annotationBy = "cigua.dev/quarantined-by"
	// annotationDecidedBy is Approval.DecidedBy. An annotation, not a spec
	// field: a cluster with an older CRD would prune an unknown field.
	annotationDecidedBy = "cigua.dev/decided-by"
	// annotationHeld is Approval.Held as JSON, an annotation for the same
	// reason.
	annotationHeld = "cigua.dev/held"
	// annotationAt is when Put last quarantined the agent: an upsert keeps
	// the object, so its creationTimestamp is the first quarantine's.
	annotationAt = "cigua.dev/quarantined-at"
	// annotationEnded marks a hand-made AgentQuarantine whose end a guard
	// recorded: its value is the spec.until that ended.
	annotationEnded = "cigua.dev/expiry-recorded"
)

// Store implements ports.ApprovalStore, ports.QuarantineStore and
// ports.GrantStore. Reads should go through a cache-backed client (informers)
// so the hot path never waits on the API server.
type Store struct {
	// Client writes and serves cached reads (quarantines, grants: the hot
	// path).
	Client client.Client
	// Direct, when set, serves the reads behind a compare-and-swap
	// (approvals, use counters) straight from the API server, so a lagging
	// cache never turns an approved call into a spurious conflict.
	Direct    client.Reader
	Namespace string
}

func (s *Store) direct() client.Reader {
	if s.Direct != nil {
		return s.Direct
	}
	return s.Client
}

var (
	_ ports.ApprovalStore    = (*Store)(nil)
	_ ports.ApprovalSelector = (*Store)(nil)
	_ ports.ApprovalPruner   = (*Store)(nil)
	_ ports.QuarantineStore  = quarantines{}
	_ ports.GrantStore       = grants{}
)

// hashLabel is a short hash of v that is valid as a name part and a label
// value.
func hashLabel(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:10])
}

func name(prefix, key string) string { return prefix + "-" + hashLabel(key) }

func shortHash(h string) string {
	if len(h) > 63 {
		return h[:63]
	}
	return h
}

func conflict(err error) error {
	if apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("%w: %v", ports.ErrConflict, err)
	}
	return err
}

// ---------------------------------------------------------------- approvals

func toApproval(t *v1alpha1.ToolApproval) domain.Approval {
	a := domain.Approval{ID: t.Name, CallHash: t.Spec.CallHash, Agent: t.Spec.Agent, Server: t.Spec.Server, Tool: t.Spec.Tool,
		Session: t.Spec.Session, Status: domain.ApprovalStatus(t.Spec.Status), Reason: t.Spec.Reason, Approver: t.Spec.Approver,
		Created: t.Spec.Created.Time, ExpiresAt: t.Spec.ExpiresAt.Time, Version: t.ResourceVersion,
		DecidedBy: t.Annotations[annotationDecidedBy], Held: heldFrom(t.Annotations)}
	if t.Spec.Decided != nil {
		a.Decided = t.Spec.Decided.Time
	}
	if t.Spec.Arguments != "" {
		_ = json.Unmarshal([]byte(t.Spec.Arguments), &a.Arguments)
	}
	return a
}

func fromApproval(a domain.Approval, ns string) (*v1alpha1.ToolApproval, error) {
	args, err := json.Marshal(a.Arguments)
	if err != nil {
		return nil, err
	}
	t := &v1alpha1.ToolApproval{
		ObjectMeta: metav1.ObjectMeta{Name: a.ID, Namespace: ns, ResourceVersion: a.Version,
			Labels: map[string]string{labelCallHash: shortHash(a.CallHash), labelAgent: hashLabel(a.Agent), labelManaged: managedBy}},
		Spec: v1alpha1.ToolApprovalSpec{CallHash: a.CallHash, Agent: a.Agent, Server: a.Server, Tool: a.Tool, Session: a.Session,
			Arguments: string(args), Status: string(a.Status), Reason: a.Reason, Approver: a.Approver,
			Created: metav1.NewTime(a.Created), ExpiresAt: metav1.NewTime(a.ExpiresAt)},
	}
	if !a.Decided.IsZero() {
		d := metav1.NewTime(a.Decided)
		t.Spec.Decided = &d
	}
	if a.DecidedBy != "" {
		t.Annotations = map[string]string{annotationDecidedBy: a.DecidedBy}
	}
	if a.Held != nil {
		if t.Annotations == nil {
			t.Annotations = map[string]string{}
		}
		t.Annotations[annotationHeld] = heldAnnotation(a.Held)
	}
	return t, nil
}

// maxHeldAnnotation keeps the detail well under the API server's bound on an
// object's annotations.
const maxHeldAnnotation = 200 << 10

// unreadHeld stands for a detail that cannot be kept or read: what was to be
// masked is not known, so every argument is.
func unreadHeld() *domain.HoldDetail { return &domain.HoldDetail{SensitiveAll: true, Cut: true} }

func heldAnnotation(h *domain.HoldDetail) string {
	b, err := json.Marshal(h)
	if err != nil || len(b) > maxHeldAnnotation {
		b, _ = json.Marshal(unreadHeld()) // a struct of two flags marshals
	}
	return string(b)
}

// heldFrom is nil for a resource written before the detail was kept.
func heldFrom(annotations map[string]string) *domain.HoldDetail {
	s, ok := annotations[annotationHeld]
	if !ok {
		return nil
	}
	var h domain.HoldDetail
	if len(s) > maxHeldAnnotation || json.Unmarshal([]byte(s), &h) != nil {
		return unreadHeld()
	}
	return &h
}

const (
	// nameAttempts bounds the names one request tries: a name is taken
	// again only by an approval of the call that finished after the
	// request listed the agent's approvals.
	nameAttempts = 4
	// withdrawTimeout bounds the delete that withdraws a refused request.
	withdrawTimeout = 10 * time.Second
)

// Create implements ports.ApprovalStore. Kubernetes has no transaction over
// several objects. A request (a pending approval) is checked against the
// agent's approvals as the API server lists them and named after its call
// and the call's requests listed so far, so identical racing requests
// derive one name and the API server creates one of them; the others
// return it. The id a carries is kept for a record only. Then the
// agent's approvals are listed again, which shows every request that
// created before this one read back, and a request that check refuses
// withdraws its own resource. Of the requests that stay, the last one
// created saw all the others, so the cap holds; racing requests at the cap
// may all be refused, and one that returned an identical request's
// approval may find it withdrawn. Two identical requests derive different
// names only when a prune removed the call's newest approval between
// their listings; then the newer that sees the other withdraws (ADR-0027).
func (s *Store) Create(ctx context.Context, a domain.Approval, now time.Time, perAgent int) (domain.Approval, error) {
	a.Version = ""
	if a.StatusAt(now) != domain.ApprovalPending {
		return s.create(ctx, a) // a record, not a request
	}
	agents, got, err := s.admit(ctx, a, now, perAgent)
	if err != nil {
		return got, err
	}
	if a, err = s.createRequest(ctx, a, now, agents); err != nil {
		return a, err
	}
	if _, got, err := s.admit(ctx, a, now, perAgent); err != nil {
		s.withdraw(ctx, a)
		return got, err
	}
	return a, nil
}

// admit applies ports.AdmitApproval to a's agent's approvals as the API
// server lists them, and returns them.
func (s *Store) admit(ctx context.Context, a domain.Approval, now time.Time, perAgent int) ([]domain.Approval, domain.Approval, error) {
	agents, err := s.selectFrom(ctx, s.direct(), domain.ApprovalQuery{Agent: a.Agent})
	if err != nil {
		return nil, a, err
	}
	got, err := ports.AdmitApproval(a, now, perAgent, agents)
	return agents, got, err
}

// createRequest creates request a under the first free name of its call
// from the generation after agents' and returns it as stored. A pending
// approval of the call under that name is returned with ErrExists.
func (s *Store) createRequest(ctx context.Context, a domain.Approval, now time.Time, agents []domain.Approval) (domain.Approval, error) {
	prefix, gen := requestNames(a.CallHash, agents)
	for range nameAttempts {
		a.ID = prefix + strconv.Itoa(gen)
		created, err := s.create(ctx, a)
		if !errors.Is(err, ports.ErrConflict) {
			return created, err
		}
		held, ok, err := s.Get(ctx, a.ID)
		switch {
		case err != nil:
			return a, err
		case ok && held.CallHash == a.CallHash && held.StatusAt(now) == domain.ApprovalPending:
			return held, ports.ErrExists // an identical request created it first
		case ok:
			gen++ // finished since the listing, or another call's: the next name
		}
	}
	return a, fmt.Errorf("%w: no free name for a request of call %s", ports.ErrConflict, a.CallHash)
}

// create creates a's ToolApproval as given and returns it as stored.
func (s *Store) create(ctx context.Context, a domain.Approval) (domain.Approval, error) {
	t, err := fromApproval(a, s.Namespace)
	if err != nil {
		return a, err
	}
	if err := conflict(s.Client.Create(ctx, t)); err != nil {
		return a, err
	}
	return toApproval(t), nil
}

// requestNames returns the name prefix of the ToolApprovals requested for
// the call hash and the generation of its next request: one past the
// highest among agents. Every request of the call derives the same prefix,
// so the API server's name uniqueness keeps one of two identical requests.
func requestNames(hash string, agents []domain.Approval) (prefix string, gen int) {
	h := sha256.Sum256([]byte(hash))
	prefix = "approval-" + hex.EncodeToString(h[:16]) + "-"
	for _, a := range agents {
		if g, ok := strings.CutPrefix(a.ID, prefix); ok {
			if n, err := strconv.Atoi(g); err == nil && n >= gen {
				gen = n + 1
			}
		}
	}
	return prefix, gen
}

// withdraw deletes the ToolApproval of refused request a, also when the
// request's context ended (its caller left), and only at the version
// created, so a decision made in between stays.
func (s *Store) withdraw(ctx context.Context, a domain.Approval) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), withdrawTimeout)
	defer cancel()
	s.drop(ctx, a)
}

// drop deletes a's ToolApproval at a's version and returns 1, or 0 when the
// delete fails.
func (s *Store) drop(ctx context.Context, a domain.Approval) int {
	t := &v1alpha1.ToolApproval{ObjectMeta: metav1.ObjectMeta{Name: a.ID, Namespace: s.Namespace}}
	return s.gone(ctx, t, client.Preconditions{ResourceVersion: &a.Version})
}

// Get implements ports.ApprovalStore.
func (s *Store) Get(ctx context.Context, id string) (domain.Approval, bool, error) {
	var t v1alpha1.ToolApproval
	if err := s.direct().Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: id}, &t); err != nil {
		if apierrors.IsNotFound(err) {
			return domain.Approval{}, false, nil
		}
		return domain.Approval{}, false, err
	}
	return toApproval(&t), true, nil
}

// FindByHash implements ports.ApprovalStore.
func (s *Store) FindByHash(ctx context.Context, hash string) ([]domain.Approval, error) {
	return s.approvals(ctx, s.direct(), func(a domain.Approval) bool { return a.CallHash == hash },
		client.MatchingLabels{labelCallHash: shortHash(hash)})
}

// Update implements ports.ApprovalStore: a compare-and-swap on Version.
func (s *Store) Update(ctx context.Context, a domain.Approval) error {
	if a.Version == "" {
		return fmt.Errorf("%w: update without a version", ports.ErrConflict)
	}
	t, err := fromApproval(a, s.Namespace)
	if err != nil {
		return err
	}
	return conflict(s.Client.Update(ctx, t))
}

// List implements ports.ApprovalStore.
func (s *Store) List(ctx context.Context, st domain.ApprovalStatus) ([]domain.Approval, error) {
	return s.approvals(ctx, s.Client, func(a domain.Approval) bool { return st == "" || a.Status == st })
}

// Select implements ports.ApprovalSelector: one agent's approvals are
// listed by its label, so a per-agent count never loads every ToolApproval.
// A ToolApproval without the label gets it when the
// guard starts (LabelApprovals).
func (s *Store) Select(ctx context.Context, q domain.ApprovalQuery) ([]domain.Approval, error) {
	return s.selectFrom(ctx, s.Client, q)
}

// selectFrom is Select from r.
func (s *Store) selectFrom(ctx context.Context, r client.Reader, q domain.ApprovalQuery) ([]domain.Approval, error) {
	var by []client.ListOption
	if q.Agent != "" {
		by = append(by, client.MatchingLabels{labelAgent: hashLabel(q.Agent)})
	}
	return s.approvals(ctx, r, q.Matches, by...)
}

// LabelApprovals adds the agent label to the ToolApprovals written before it
// existed, so one agent's listing, and with it the per-agent cap, counts
// them. The guard calls it once at start. Each update is at the
// version listed: one that conflicts or finds nothing was updated (which
// labels it) or deleted meanwhile. It returns how many it labelled.
func (s *Store) LabelApprovals(ctx context.Context) (int, error) {
	unlabelled, err := labels.NewRequirement(labelAgent, selection.DoesNotExist, nil)
	if err != nil {
		return 0, err
	}
	var l v1alpha1.ToolApprovalList
	if err := s.direct().List(ctx, &l, client.InNamespace(s.Namespace),
		client.MatchingLabelsSelector{Selector: labels.NewSelector().Add(*unlabelled)}); err != nil {
		return 0, err
	}
	n := 0
	for i := range l.Items {
		t := &l.Items[i]
		metav1.SetMetaDataLabel(&t.ObjectMeta, labelAgent, hashLabel(t.Spec.Agent))
		if err := s.Client.Update(ctx, t); err != nil {
			if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
				continue
			}
			return n, err
		}
		n++
	}
	return n, nil
}

// Prune implements ports.ApprovalPruner. A finished approval never
// changes again, so the cached listing is enough; each delete is
// conditional on the version listed, and one that fails is left for the
// next prune.
func (s *Store) Prune(ctx context.Context, drop func(domain.Approval) bool) (int, error) {
	as, err := s.approvals(ctx, s.Client, drop)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range as {
		n += s.drop(ctx, a)
	}
	return n, nil
}

// approvals lists the ToolApprovals in the namespace that the options
// select and keep accepts, in domain.SortApprovals order.
func (s *Store) approvals(ctx context.Context, r client.Reader, keep func(domain.Approval) bool, opts ...client.ListOption) ([]domain.Approval, error) {
	var l v1alpha1.ToolApprovalList
	if err := r.List(ctx, &l, append([]client.ListOption{client.InNamespace(s.Namespace)}, opts...)...); err != nil {
		return nil, err
	}
	var out []domain.Approval
	for i := range l.Items {
		if a := toApproval(&l.Items[i]); keep(a) {
			out = append(out, a)
		}
	}
	return domain.SortApprovals(out), nil
}

// -------------------------------------------------------------- quarantines

// Put implements ports.QuarantineStore. The AgentQuarantine resource is the
// same kind operators create by hand, so a runtime kill switch is visible
// with kubectl and lifted by deleting it. Put is an upsert: an entry that
// exists (live or expired) takes the new reason, actor, time and expiry.
func (s *Store) Put(ctx context.Context, q domain.Quarantine) error {
	return s.putQuarantine(ctx, q, func(*v1alpha1.AgentQuarantine) bool { return true })
}

// CreateQuarantine is ports.QuarantineStore.Create (via QuarantineStore()):
// Put, unless the entry Put wrote for the agent is live at q.Since, which
// stays as it is (ports.ErrExists). An expired one is replaced at the
// resourceVersion read, so an entry renewed meanwhile is never overwritten.
func (s *Store) CreateQuarantine(ctx context.Context, q domain.Quarantine) error {
	return s.putQuarantine(ctx, q, func(cur *v1alpha1.AgentQuarantine) bool { return expired(cur, q.Since) })
}

// putQuarantine creates the entry of q.Agent, or updates the one that
// exists when replace allows it: ports.ErrExists when it does not.
func (s *Store) putQuarantine(ctx context.Context, q domain.Quarantine, replace func(*v1alpha1.AgentQuarantine) bool) error {
	key := client.ObjectKey{Namespace: s.Namespace, Name: name("q", q.Agent)}
	spec := v1alpha1.AgentQuarantineSpec{Agent: q.Agent, Reason: q.Reason}
	if !q.Until.IsZero() {
		spec.Until = q.Until.UTC().Format(time.RFC3339)
	}
	notes := map[string]string{annotationBy: q.By, annotationAt: q.Since.UTC().Format(time.RFC3339Nano)}
	for attempt := 0; attempt < 5; attempt++ {
		r := &v1alpha1.AgentQuarantine{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace,
				Labels: map[string]string{labelManaged: managedBy}, Annotations: maps.Clone(notes)},
			Spec: spec,
		}
		err := s.Client.Create(ctx, r)
		if !apierrors.IsAlreadyExists(err) {
			return err
		}
		var cur v1alpha1.AgentQuarantine
		if err := s.direct().Get(ctx, key, &cur); err != nil {
			if apierrors.IsNotFound(err) {
				continue // lifted meanwhile: create it again
			}
			return err
		}
		if !replace(&cur) {
			return fmt.Errorf("%w: quarantine %s", ports.ErrExists, key.Name)
		}
		cur.Spec = spec
		if cur.Annotations == nil {
			cur.Annotations = map[string]string{}
		}
		maps.Copy(cur.Annotations, notes)
		if err := s.Client.Update(ctx, &cur); err == nil {
			return nil
		} else if !apierrors.IsConflict(err) && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return fmt.Errorf("%w: quarantine %s", ports.ErrConflict, key.Name)
}

// Delete implements ports.QuarantineStore.
func (s *Store) Delete(ctx context.Context, agent string) (bool, error) {
	r := &v1alpha1.AgentQuarantine{ObjectMeta: metav1.ObjectMeta{Name: name("q", agent), Namespace: s.Namespace}}
	if err := s.Client.Delete(ctx, r); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Expire implements ports.QuarantineStore: it deletes the expired entry Put
// wrote and marks the expired hand-made ones of agent.
func (s *Store) Expire(ctx context.Context, agent string, now time.Time) (bool, error) {
	deleted, err := s.expireOwn(ctx, agent, now)
	if err != nil {
		return false, err
	}
	marked, err := s.markHandMade(ctx, agent, now)
	return deleted || marked, err
}

// expireOwn deletes the entry Put wrote for agent if it is expired at now.
// The fresh object is read first and deleted at that resourceVersion, so a
// quarantine renewed meanwhile stays.
func (s *Store) expireOwn(ctx context.Context, agent string, now time.Time) (bool, error) {
	var r v1alpha1.AgentQuarantine
	if err := s.direct().Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: name("q", agent)}, &r); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	if !expired(&r, now) {
		return false, nil // no end, or live again
	}
	rv := r.ResourceVersion
	if err := s.Client.Delete(ctx, &r, client.Preconditions{ResourceVersion: &rv}); err != nil {
		if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
			return false, nil // another replica was first, or it was renewed
		}
		return false, err
	}
	return true, nil
}

// markHandMade marks each hand-made AgentQuarantine of agent that is expired
// at now with the until it reached (annotationEnded). Its owner deletes it;
// the mark only says its release was recorded. Each update is at the
// resourceVersion read, so one replica marks it.
func (s *Store) markHandMade(ctx context.Context, agent string, now time.Time) (bool, error) {
	var l v1alpha1.AgentQuarantineList
	if err := s.Client.List(ctx, &l, client.InNamespace(s.Namespace)); err != nil {
		return false, err
	}
	marked := false
	for i := range l.Items {
		r := &l.Items[i]
		if r.Spec.Agent != agent || own(r) || ended(r) || !expired(r, now) {
			continue
		}
		metav1.SetMetaDataAnnotation(&r.ObjectMeta, annotationEnded, r.Spec.Until)
		if err := s.Client.Update(ctx, r); err != nil {
			if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
				continue // another replica was first, or its owner changed or deleted it
			}
			return marked, err
		}
		marked = true
	}
	return marked, nil
}

// own reports whether Put wrote r.
func own(r *v1alpha1.AgentQuarantine) bool {
	return r.Labels[labelManaged] == managedBy && r.Name == name("q", r.Spec.Agent)
}

// ended reports whether a guard recorded the end of r's current until.
func ended(r *v1alpha1.AgentQuarantine) bool {
	return r.Spec.Until != "" && r.Annotations[annotationEnded] == r.Spec.Until
}

// untilOf is r's spec.until; zero when it has none or it does not parse.
func untilOf(r *v1alpha1.AgentQuarantine) time.Time {
	t, err := time.Parse(time.RFC3339, r.Spec.Until)
	if err != nil {
		return time.Time{}
	}
	return t
}

// expired reports whether r has an until that now has reached.
func expired(r *v1alpha1.AgentQuarantine, now time.Time) bool {
	u := untilOf(r)
	return !u.IsZero() && !now.Before(u)
}

// ListQuarantines returns every AgentQuarantine in the namespace, including
// hand-made ones, except those whose end Expire recorded
// (ports.QuarantineStore.List via QuarantineStore()). Source is "api" for
// the entries Put wrote, the only ones Expire deletes. Since is when Put
// last wrote the entry, else the object's creation time.
func (s *Store) ListQuarantines(ctx context.Context) ([]domain.Quarantine, error) {
	var l v1alpha1.AgentQuarantineList
	if err := s.Client.List(ctx, &l, client.InNamespace(s.Namespace)); err != nil {
		return nil, err
	}
	out := make([]domain.Quarantine, 0, len(l.Items))
	for i := range l.Items {
		r := &l.Items[i]
		if !own(r) && ended(r) {
			continue
		}
		q := domain.Quarantine{Agent: r.Spec.Agent, Reason: r.Spec.Reason, By: r.Annotations[annotationBy],
			Since: r.CreationTimestamp.Time, Until: untilOf(r), Source: "crd"}
		if at, err := time.Parse(time.RFC3339Nano, r.Annotations[annotationAt]); err == nil {
			q.Since = at
		}
		if own(r) {
			q.Source = "api"
		}
		if q.By == "" {
			q.By = "AgentQuarantine " + r.Name
		}
		out = append(out, q)
	}
	return out, nil
}

// QuarantineStore adapts Store to ports.QuarantineStore (its List and
// Create names collide with the approval ones).
func (s *Store) QuarantineStore() ports.QuarantineStore { return quarantines{s} }

type quarantines struct{ s *Store }

func (q quarantines) Put(ctx context.Context, e domain.Quarantine) error { return q.s.Put(ctx, e) }
func (q quarantines) Create(ctx context.Context, e domain.Quarantine) error {
	return q.s.CreateQuarantine(ctx, e)
}
func (q quarantines) Delete(ctx context.Context, agent string) (bool, error) {
	return q.s.Delete(ctx, agent)
}
func (q quarantines) Expire(ctx context.Context, agent string, now time.Time) (bool, error) {
	return q.s.Expire(ctx, agent, now)
}
func (q quarantines) List(ctx context.Context) ([]domain.Quarantine, error) {
	return q.s.ListQuarantines(ctx)
}

// ------------------------------------------------------------------- grants

// CreateGrant stores a runtime grant (ports.GrantStore.Create via GrantStore()).
func (s *Store) CreateGrant(ctx context.Context, g domain.Grant) error {
	r := &v1alpha1.AgentGrant{
		ObjectMeta: metav1.ObjectMeta{Name: g.ID, Namespace: s.Namespace, Labels: map[string]string{labelManaged: managedBy}},
		Spec: v1alpha1.AgentGrantSpec{Agent: g.Agent, Tools: v1alpha1.ToolRulesFromDomain(g.Tools), TTLSeconds: int64(g.TTL / time.Second),
			MaxCalls: g.MaxCalls, DataScopes: g.DataScopes, Session: g.Session, GrantedBy: g.GrantedBy, ExpiresAt: metav1.NewTime(g.ExpiresAt)},
	}
	return conflict(s.Client.Create(ctx, r))
}

// ListGrants returns live runtime grants (ports.GrantStore.List via GrantStore()).
func (s *Store) ListGrants(ctx context.Context, now time.Time) ([]domain.Grant, error) {
	var l v1alpha1.AgentGrantList
	if err := s.Client.List(ctx, &l, client.InNamespace(s.Namespace)); err != nil {
		return nil, err
	}
	var out []domain.Grant
	for _, r := range l.Items {
		if !now.Before(r.Spec.ExpiresAt.Time) {
			continue
		}
		out = append(out, domain.Grant{ID: r.Name, Agent: r.Spec.Agent, Tools: v1alpha1.ToolRulesToDomain(r.Spec.Tools),
			TTL: time.Duration(r.Spec.TTLSeconds) * time.Second, MaxCalls: r.Spec.MaxCalls, DataScopes: r.Spec.DataScopes,
			Session: r.Spec.Session, GrantedBy: r.Spec.GrantedBy, ExpiresAt: r.Spec.ExpiresAt.Time})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func usageName(u ports.GrantUse) string { return name("u", u.GrantID+"\x00"+u.Agent+"\x00"+u.Session) }

// Use implements ports.GrantStore: create the counter on first use, then
// compare-and-swap increments. A conflict is retried a few times against the
// fresh value; the limits are checked on every attempt.
func (s *Store) Use(ctx context.Context, u ports.GrantUse, maxCalls int, ttl time.Duration, now time.Time) (bool, error) {
	key := client.ObjectKey{Namespace: s.Namespace, Name: usageName(u)}
	for attempt := 0; attempt < 5; attempt++ {
		var r v1alpha1.GrantUsage
		err := s.direct().Get(ctx, key, &r)
		if apierrors.IsNotFound(err) {
			if maxCalls < 0 {
				return false, nil
			}
			r = v1alpha1.GrantUsage{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace, Labels: map[string]string{labelManaged: managedBy}},
				Spec: v1alpha1.GrantUsageSpec{GrantID: u.GrantID, Agent: u.Agent, Session: u.Session, Calls: 1, FirstUse: metav1.NewTime(now)}}
			if err := s.Client.Create(ctx, &r); err == nil {
				return true, nil
			} else if !apierrors.IsAlreadyExists(err) {
				return false, err
			}
			continue // another replica created it first: re-read
		}
		if err != nil {
			return false, err
		}
		if maxCalls > 0 && r.Spec.Calls >= maxCalls {
			return false, nil
		}
		if ttl > 0 && now.Sub(r.Spec.FirstUse.Time) > ttl {
			return false, nil
		}
		r.Spec.Calls++
		if err := s.Client.Update(ctx, &r); err == nil {
			return true, nil
		} else if !apierrors.IsConflict(err) {
			return false, err
		}
	}
	return false, fmt.Errorf("%w: grant counter %s", ports.ErrConflict, key.Name)
}

// Uses implements ports.GrantStore.
func (s *Store) Uses(ctx context.Context, u ports.GrantUse) (int, time.Time, error) {
	var r v1alpha1.GrantUsage
	if err := s.direct().Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: usageName(u)}, &r); err != nil {
		if apierrors.IsNotFound(err) {
			return 0, time.Time{}, nil
		}
		return 0, time.Time{}, err
	}
	return r.Spec.Calls, r.Spec.FirstUse.Time, nil
}

// GrantStore adapts Store to ports.GrantStore.
func (s *Store) GrantStore() ports.GrantStore { return grants{s} }

type grants struct{ s *Store }

func (g grants) Create(ctx context.Context, x domain.Grant) error { return g.s.CreateGrant(ctx, x) }
func (g grants) List(ctx context.Context, now time.Time) ([]domain.Grant, error) {
	return g.s.ListGrants(ctx, now)
}
func (g grants) Use(ctx context.Context, u ports.GrantUse, maxCalls int, ttl time.Duration, now time.Time) (bool, error) {
	return g.s.Use(ctx, u, maxCalls, ttl, now)
}
func (g grants) Uses(ctx context.Context, u ports.GrantUse) (int, time.Time, error) {
	return g.s.Uses(ctx, u)
}

// ---------------------------------------------------------- garbage collection

// Collect deletes grant objects that can never matter again:
//   - AgentGrants expired more than grace ago;
//   - GrantUsage counters of runtime grants that no longer exist;
//   - counters whose session is not their grant's. A grant counts
//     every session of an agent in one counter, or only its own session
//     when it names one (app.useOf, ADR-0044); before ADR-0044 the key was
//     the call's session, and those counters are never read again.
//
// policyGrants are the AgentPolicy grants loaded now (ids
// "<policy>/<grant>"), with the session each names. The counters of a
// policy grant that is not among them are kept, so a policy grant's
// maxCalls budget never silently resets while a replica's configuration
// lags or a policy comes back. ToolApprovals are removed by the approval
// use case through Prune, after its retention and never while a denial
// stands. Only objects first used more than grace ago go. Deletes are
// idempotent: every replica may run Collect concurrently.
func (s *Store) Collect(ctx context.Context, now time.Time, grace time.Duration, policyGrants map[string]string) (deleted int, err error) {
	cutoff := now.Add(-grace)
	var gl v1alpha1.AgentGrantList
	if err := s.Client.List(ctx, &gl, client.InNamespace(s.Namespace)); err != nil {
		return deleted, err
	}
	session := map[string]string{} // grant id -> its session, for the grants in effect
	maps.Copy(session, policyGrants)
	for i := range gl.Items {
		if gl.Items[i].Spec.ExpiresAt.Time.Before(cutoff) {
			deleted += s.gone(ctx, &gl.Items[i])
			continue
		}
		session[gl.Items[i].Name] = gl.Items[i].Spec.Session
	}
	var ul v1alpha1.GrantUsageList
	if err := s.Client.List(ctx, &ul, client.InNamespace(s.Namespace)); err != nil {
		return deleted, err
	}
	for i := range ul.Items {
		u := ul.Items[i].Spec
		if !u.FirstUse.Time.Before(cutoff) {
			continue
		}
		// A runtime grant's id has no "/"; a policy grant's is "<policy>/<grant>".
		sess, known := session[u.GrantID]
		if (known && sess != u.Session) || (!known && !strings.Contains(u.GrantID, "/")) {
			deleted += s.gone(ctx, &ul.Items[i])
		}
	}
	return deleted, nil
}

func (s *Store) gone(ctx context.Context, o client.Object, opts ...client.DeleteOption) int {
	if err := s.Client.Delete(ctx, o, opts...); err == nil {
		return 1
	}
	return 0
}
