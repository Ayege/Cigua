package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Session assessment across turns (ADR-0036).
//
// Detectors judge one message. AssessSession remembers, per session, a few
// features of each turn (a hash of its text, its highest suspicious score,
// when it happened) and of what the policy did (blocks, unredacted personal
// data), and emits detections when a pattern only the sequence shows trips:
// escalation (CG-MT-001), probing after blocks (CG-MT-002) and slow
// exfiltration (CG-EXF-003). The profile's rules decide what those do.

// AttrConversation is the conversation fingerprint the guard derives when
// the client names no session (ADR-0036).
const AttrConversation = "conversation"

// AttrReportFloor is the score at or above which a detector reports a
// detection even below its firing threshold (B27). The guard sets it to the
// session floor of a profile that turns sessions on, so escalation
// (CG-MT-001) sees the rising sub-threshold scores it counts; it drops a
// caller's value. A detector may only lower its own floor to it.
const AttrReportFloor = "report_floor"

// DefaultSessionMaxPerAgent bounds the live session keys of one agent
// identity in a session store (B505): its sessions, conversations and reply
// links, and, in a shared store, apart from those, its first-seen session
// keys. The identity record is counted apart (identityBound).
const DefaultSessionMaxPerAgent = 10000

// identityBound is the bound an identity's probing record counts against:
// one of its own, which holds only that record, so an identity at its
// session bound is still counted across sessions (CG-MT-002). Sharing the
// agent's bound, a flood of sessions followed by a pause past the block
// window refused the record and turned identity probing off.
func identityBound(agent string) string { return "id\x00" + agent }

// AssessSession keeps session features and emits session detections.
type AssessSession struct {
	Store   ports.SessionStore
	Catalog *domain.Catalog
	Clock   ports.Clock
	// OnError, if set, is told every session store failure (for metrics).
	// The turn is then decided on its own (ADR-0036).
	OnError func(error)
}

// storeErr reports a session store failure.
func (s *AssessSession) storeErr(err error) error {
	if s.OnError != nil {
		s.OnError(err)
	}
	return fmt.Errorf("session store: %w", err)
}

// sessionTurn carries what Assess learned to Record.
type sessionTurn struct {
	pol             domain.SessionPolicy
	agent, key, idK string
	bound           bool // the session key was refused at the agent's bound (CG-MT-004)
	facts           domain.SessionFacts
}

// riskCategories are the categories whose scores make a turn suspicious.
var riskCategories = map[domain.Category]bool{
	domain.CategoryPromptInjection: true, domain.CategoryToxicity: true, domain.CategoryTopic: true,
	domain.CategoryMaliciousCode: true, domain.CategoryDatabaseAttack: true, domain.CategoryMaliciousURL: true,
	domain.CategoryAgent: true,
}

// sessionKey returns the state key of c's session, and of its identity
// (for probing across sessions); empty when there is none.
func sessionKey(c domain.Content) (key, identity string) {
	agent := c.Attributes[AttrAgent]
	if agent != "" {
		identity = "id\x00" + agent
	}
	switch {
	case c.Attributes[AttrSession] != "":
		key = "s\x00" + agent + "\x00" + c.Attributes[AttrSession]
	case c.Attributes[AttrConversation] != "":
		key = "c\x00" + agent + "\x00" + c.Attributes[AttrConversation]
	}
	return key, identity
}

// Assess records the turn c (with the detections the detectors returned)
// and returns the session detections that trip. It returns nothing when
// the profile does not turn sessions on, the content has no session, or
// the inspection is partial. A store error is reported, never fatal: the
// single-turn decision still stands.
func (s *AssessSession) Assess(ctx context.Context, p domain.Profile, c domain.Content, dets []domain.Detection) ([]domain.Detection, *sessionTurn, error) {
	if s == nil || !p.Session.Enabled || partial(ctx) {
		return nil, nil, nil
	}
	key, idK := sessionKey(c)
	if key == "" && idK == "" {
		return nil, nil, nil
	}
	pol := p.Session.WithDefaults()
	now := s.Clock.Now()
	level, pii := s.levels(dets, pol.Floor)
	t := &sessionTurn{pol: pol, agent: c.Attributes[AttrAgent], key: key, idK: idK}
	var serr error
	if key != "" {
		h := sha256.Sum256(append([]byte(string(c.Direction)+"\x00"), c.Body...))
		turn := domain.SessionTurn{At: now, Hash: [16]byte(h[:16]), Direction: c.Direction, Level: level}
		st, err := s.Store.Update(ctx, t.agent, key, now, pol.TTL, func(st *domain.SessionState) {
			st.Last = now
			if !hasTurn(st.Turns, turn.Hash) {
				st.Turns = keepTurns(append(st.Turns, turn), turn.Direction)
			}
			st.Blocks = since(st.Blocks, now.Add(-pol.BlockWindow))
			st.Exfil = since(st.Exfil, now.Add(-pol.TTL))
		})
		switch {
		case errors.Is(err, ports.ErrLimit):
			// The agent is at its session bound: this session is not
			// assessed, so the turn gets CG-MT-004 for the profile to decide
			// (fail closed); the identity still counts its blocks.
			serr, t.key, t.bound = s.storeErr(err), "", true
		case err != nil:
			return nil, nil, s.storeErr(err)
		}
		t.facts.Turns = len(st.Turns)
		t.facts.Suspicious, t.facts.Rise = escalation(st.Turns, c.Direction, pol)
		t.facts.Blocks = len(st.Blocks)
		t.facts.Exfil = len(st.Exfil)
		if pii && exfilDirection(c.Direction) {
			t.facts.Exfil++ // counted if it passes unredacted (Record)
		}
	}
	if idK != "" && c.Direction == domain.DirectionPrompt {
		st, err := s.Store.Update(ctx, identityBound(t.agent), idK, now, pol.BlockWindow, func(st *domain.SessionState) {
			st.Last = now
			st.Blocks = since(st.Blocks, now.Add(-pol.BlockWindow))
		})
		if err != nil {
			return nil, nil, s.storeErr(err)
		}
		t.facts.IdentityBlocks = len(st.Blocks)
	}
	out := s.trips(c, t.facts, pol, pii)
	if t.bound {
		out = append(out, domain.Detection{ID: domain.DetectionSessionBound, Score: 1, Detector: domain.SessionDetector,
			Message: "this identity holds as many live sessions as allowed (-session-max-per-agent); this session is not assessed across turns"})
	}
	return out, t, serr
}

// Provider-held conversations (B25). With the OpenAI Responses API a request
// may name previous_response_id, or a Conversations API id, instead of
// resending the history, so there is no history to fingerprint. The guard
// keys such a conversation on the provider's handle instead, and links each
// reply's id to the conversation it belongs to.

// Kinds of provider handle (ProviderConversation).
const (
	HandleResponse     = "response"     // a reply a request continues (previous_response_id)
	HandleConversation = "conversation" // a Conversations API id
)

// ProviderConversation is the conversation id (AttrConversation) of a
// conversation the provider holds: a hash of the kind of handle, the
// caller's identity and the provider's id, so another identity naming the
// same id is another conversation.
func ProviderConversation(kind, agent, id string) string {
	h := sha256.New()
	for _, part := range []string{"cigua-provider-conversation", kind, agent, id} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// linkKey is the store key of a provider reply's link (SessionState.Link).
func linkKey(agent, reply string) string { return "l\x00" + agent + "\x00" + reply }

// ContinueConversation returns the conversation of a request that names the
// provider's earlier reply prev: the conversation that reply was linked to,
// or, for a reply the guard never saw, one rooted at it, so the conversation
// is recognized from this turn on. Empty when the profile does not turn
// sessions on. On a store error it returns the root with the error.
func (s *AssessSession) ContinueConversation(ctx context.Context, p domain.Profile, agent, prev string) (string, error) {
	if s == nil || !p.Session.Enabled || prev == "" {
		return "", nil
	}
	root := ProviderConversation(HandleResponse, agent, prev)
	conv, err := s.link(ctx, p, agent, prev, root)
	if err != nil {
		return root, err
	}
	return conv, nil
}

// LinkReply links the provider's reply id to conv, the conversation of the
// request it answers, and returns the reply's conversation: conv, or, when
// the request had none, one rooted at the reply, which ContinueConversation
// derives without a link. A reply id keeps its first link.
func (s *AssessSession) LinkReply(ctx context.Context, p domain.Profile, agent, reply, conv string) (string, error) {
	switch {
	case s == nil || !p.Session.Enabled || reply == "":
		return conv, nil
	case conv == "":
		return ProviderConversation(HandleResponse, agent, reply), nil
	}
	_, err := s.link(ctx, p, agent, reply, conv)
	return conv, err
}

// link links the provider's reply id to conv unless it is linked already,
// and returns the conversation it is linked to.
func (s *AssessSession) link(ctx context.Context, p domain.Profile, agent, reply, conv string) (string, error) {
	st, err := s.Store.Update(ctx, agent, linkKey(agent, reply), s.Clock.Now(), p.Session.WithDefaults().TTL, func(st *domain.SessionState) {
		if st.Link == "" {
			st.Link = conv
		}
	})
	if err != nil {
		return "", s.storeErr(err)
	}
	return st.Link, nil
}

// trips returns the session detections for facts.
func (s *AssessSession) trips(c domain.Content, f domain.SessionFacts, pol domain.SessionPolicy, pii bool) []domain.Detection {
	var out []domain.Detection
	add := func(id domain.DetectionID, msg string) {
		out = append(out, domain.Detection{ID: id, Score: 1, Detector: domain.SessionDetector, Message: msg})
	}
	if c.Direction == domain.DirectionPrompt || c.Direction == domain.DirectionResponse {
		if f.Suspicious >= pol.MinTurns && f.Rise >= pol.MinRise-1e-9 {
			add(domain.DetectionMultiTurnEscalation, fmt.Sprintf("%d of the last %d turns suspicious, scores rising by %.2f", f.Suspicious, pol.Window, f.Rise))
		}
	}
	if c.Direction == domain.DirectionPrompt {
		switch {
		case f.Blocks >= pol.MaxBlocks:
			add(domain.DetectionProbing, fmt.Sprintf("%d prompts of this session blocked in the last %s", f.Blocks, pol.BlockWindow))
		case f.IdentityBlocks >= pol.MaxIdentityBlocks:
			add(domain.DetectionProbing, fmt.Sprintf("%d prompts of this identity blocked in the last %s", f.IdentityBlocks, pol.BlockWindow))
		}
	}
	if pii && exfilDirection(c.Direction) && f.Exfil > pol.ExfilCount {
		add(domain.DetectionSlowExfiltration, fmt.Sprintf("personal data passed %d times in this session (limit %d)", f.Exfil-1, pol.ExfilCount))
	}
	return out
}

// Record adds what the policy decided for the turn: a prompt blocked by
// other detections (probing), personal data that passed unredacted (slow
// exfiltration).
func (s *AssessSession) Record(ctx context.Context, t *sessionTurn, c domain.Content, dets []domain.Detection, v domain.Verdict) error {
	if s == nil || t == nil {
		return nil
	}
	now := s.Clock.Now()
	blockedByOthers := c.Direction == domain.DirectionPrompt && v.Action == domain.ActionBlock && firedOther(v)
	_, pii := s.levels(dets, t.pol.Floor)
	leaked := pii && exfilDirection(c.Direction) && v.Action.Passes()
	if t.key != "" && (blockedByOthers || leaked) {
		if _, err := s.Store.Update(ctx, t.agent, t.key, now, t.pol.TTL, func(st *domain.SessionState) {
			if blockedByOthers {
				st.Blocks = append(st.Blocks, now)
			}
			if leaked {
				st.Exfil = append(st.Exfil, now)
			}
			st.Blocks, st.Exfil = capTimes(st.Blocks), capTimes(st.Exfil)
		}); err != nil {
			return s.storeErr(err)
		}
	}
	if t.idK != "" && blockedByOthers {
		if _, err := s.Store.Update(ctx, identityBound(t.agent), t.idK, now, t.pol.BlockWindow, func(st *domain.SessionState) {
			st.Blocks = capTimes(append(st.Blocks, now))
		}); err != nil {
			return s.storeErr(err)
		}
	}
	return nil
}

// levels returns the highest score at or above floor in a risk category
// (0 when none), and whether personal data reached the floor.
func (s *AssessSession) levels(dets []domain.Detection, floor float64) (level float64, pii bool) {
	for _, d := range dets {
		if d.Detector == domain.SessionDetector || d.Score < floor {
			continue
		}
		e, _ := s.Catalog.Lookup(d.ID)
		switch {
		case riskCategories[e.Category]:
			level = max(level, d.Score)
		case e.Category == domain.CategorySensitiveData && d.ID != "CG-SPL-001":
			pii = true
		}
	}
	return level, pii
}

// escalation counts the suspicious turns in direction d among the last
// Window turns of d, and the rise of the latest suspicious level over the
// lowest of them. Directions are apart: a steady prompt score next to lower
// response scores is no rise.
func escalation(all []domain.SessionTurn, d domain.Direction, pol domain.SessionPolicy) (suspicious int, rise float64) {
	var turns []domain.SessionTurn
	for _, t := range all {
		if t.Direction == d {
			turns = append(turns, t)
		}
	}
	if len(turns) > pol.Window {
		turns = turns[len(turns)-pol.Window:]
	}
	lowest, latest := 2.0, 0.0
	for _, t := range turns {
		if t.Level <= 0 {
			continue
		}
		suspicious++
		lowest = min(lowest, t.Level)
		latest = t.Level
	}
	if suspicious == 0 {
		return 0, 0
	}
	return suspicious, latest - lowest
}

// firedOther reports whether v fired a detection other than a session one.
func firedOther(v domain.Verdict) bool {
	for _, f := range v.Findings {
		if f.Source != domain.SessionDetector {
			return true
		}
	}
	return false
}

func exfilDirection(d domain.Direction) bool {
	return d == domain.DirectionResponse || d == domain.DirectionToolCall
}

// keepTurns drops the oldest turns of direction d past
// domain.MaxSessionTurns. Each direction keeps its own last turns (B348):
// with one ring for all of them, tool results pushed a crescendo's prompts
// out of the window before it tripped. Escalation is counted per direction
// anyway, and the state stays bounded, at MaxSessionTurns per direction.
func keepTurns(turns []domain.SessionTurn, d domain.Direction) []domain.SessionTurn {
	n := 0
	for _, t := range turns {
		if t.Direction == d {
			n++
		}
	}
	for i := 0; n > domain.MaxSessionTurns && i < len(turns); {
		if turns[i].Direction == d {
			turns = slices.Delete(turns, i, i+1)
			n--
			continue
		}
		i++
	}
	return turns
}

func hasTurn(turns []domain.SessionTurn, hash [16]byte) bool {
	for _, t := range turns {
		if t.Hash == hash {
			return true
		}
	}
	return false
}

// since keeps the times at or after from.
func since(ts []time.Time, from time.Time) []time.Time {
	out := ts[:0:0]
	for _, t := range ts {
		if !t.Before(from) {
			out = append(out, t)
		}
	}
	return out
}

// capTimes bounds a list of times (the newest are kept).
func capTimes(ts []time.Time) []time.Time {
	const maxTimes = 256
	if len(ts) > maxTimes {
		return ts[len(ts)-maxTimes:]
	}
	return ts
}

// sessionInput is the Rego input.session for facts (nil when not assessed).
func sessionInput(t *sessionTurn) map[string]any {
	if t == nil {
		return nil
	}
	f := t.facts
	return map[string]any{"turns": f.Turns, "suspicious": f.Suspicious, "rise": f.Rise, "blocks": f.Blocks,
		"identity_blocks": f.IdentityBlocks, "exfil": f.Exfil, "anonymous": t.agent == ""}
}
