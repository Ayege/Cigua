package app

import (
	"context"
	"maps"
	"slices"

	"github.com/ayege/cigua/core/domain"
)

// What a prompt-injection finding does (ADR-0088). Who wrote the text decides,
// not the id: a detector reports a jailbreak and an order in a web page under
// the same one.

// injectionDecision is the profile the runtime rule decides a content with, and
// what follows from its findings.
type injectionDecision struct {
	profile domain.Profile
	// ids are the injection ids the settings cover here. Without a gap their
	// action in profile is flag.
	ids map[domain.DetectionID]bool
	// restrict: a finding under ids marks the session.
	restrict bool
	// gap says why findings in untrusted content keep the profile's action
	// though it asks to restrict: nothing could hold a call.
	gap string
}

// IDGoalHijack is the catalog id for content that redirects an agent.
const IDGoalHijack domain.DetectionID = "CG-AG-001"

// flagsOnly reports an id that the settings here only flag.
func (d injectionDecision) flagsOnly(id domain.DetectionID) bool { return d.gap == "" && d.ids[id] }

// isInjection reports an id that says a text gives the model orders. The check
// of unread HTML (IDHTMLUnchecked) has its own setting.
func (uc *InspectContent) isInjection(id domain.DetectionID) bool {
	e, _ := uc.Catalog.Lookup(id)
	return id == IDGoalHijack || e.Category == domain.CategoryPromptInjection && id != IDHTMLUnchecked
}

// injectionRules applies p.Injection to the detections of c, labelled by
// labelProvenance.
func (uc *InspectContent) injectionRules(p domain.Profile, c domain.Content, dets []domain.Detection) injectionDecision {
	d := injectionDecision{profile: p}
	ids := uc.lowerable(p, dets)
	if len(ids) == 0 {
		return d
	}
	switch injectionChannel(p, c) {
	case channelUser:
		d.ids = ids
	case channelContent:
		d.ids, d.restrict = ids, true
		if d.gap = uc.holdGap(c); d.gap != "" {
			return d
		}
	default:
		return d
	}
	d.profile.Detections = maps.Clone(p.Detections)
	if d.profile.Detections == nil {
		d.profile.Detections = map[domain.DetectionID]domain.DetectionRule{}
	}
	for id := range ids {
		r := p.Rule(id)
		r.Action = domain.ActionFlag
		d.profile.Detections[id] = r
	}
	return d
}

// lowerable are the injection ids of dets whose action is p's default one and
// stricter than flag. The built-in rule for tool definitions matches wordings no
// honest description has, so an id it reports keeps its action.
func (uc *InspectContent) lowerable(p domain.Profile, dets []domain.Detection) map[domain.DetectionID]bool {
	ids := map[domain.DetectionID]bool{}
	for _, d := range dets {
		if r := p.Rule(d.ID); uc.isInjection(d.ID) && r.Enabled && !r.ActionSet && r.Action > domain.ActionFlag {
			ids[d.ID] = true
		}
	}
	for _, d := range dets {
		if d.Detector == DetectorToolDescriptions && d.Score >= p.Rule(d.ID).Threshold {
			delete(ids, d.ID)
		}
	}
	return ids
}

type channel int

const (
	channelOther   channel = iota // the profile's action applies
	channelUser                   // what a trusted user wrote, or the model answered them
	channelContent                // text the user did not write, or may not have
)

// injectionChannel is which of p's injection settings covers c.
func injectionChannel(p domain.Profile, c domain.Content) channel {
	prompt := c.Direction == domain.DirectionPrompt
	if prompt && !p.Injection.TrustsUser() {
		return channelOther // files and pasted text are the attacker's too
	}
	switch domain.Provenance(c.Attributes[AttrProvenance]) {
	case domain.ProvUser:
		return channelUser
	case domain.ProvModel:
		// A chat reply that repeats a prompt which passed must pass too.
		if c.Direction == domain.DirectionResponse && c.Protocol == domain.ProtocolLLMChat && p.Injection.TrustsUser() {
			return channelUser
		}
	case domain.ProvUnknown, domain.ProvUntrusted:
		// A reply is read by the user, unless another agent wrote it.
		read := prompt || c.Direction == domain.DirectionToolResult ||
			c.Direction == domain.DirectionResponse && c.Protocol == domain.ProtocolA2A
		if read && p.Injection.Restricts() {
			return channelContent
		}
	}
	return channelOther
}

// holdGap says why a mark on c's session would hold no call here, or "".
func (uc *InspectContent) holdGap(c domain.Content) string {
	if uc.AgentPolicy == nil || uc.Flow == nil || uc.Flow.Store == nil {
		return "this guard does not decide the agent's tool calls"
	}
	pol, ok := uc.AgentPolicy(c.Attributes[AttrAgent])
	if !ok {
		return "no AgentPolicy covers the agent"
	}
	if gap := HoldGap(pol); gap != "" {
		return "AgentPolicy " + pol.Name + " " + gap
	}
	if c.Attributes[AttrSession] == "" {
		return "the exchange has no session id"
	}
	return ""
}

// HoldGap says why flow control under pol would hold no call of a session that
// read hostile content, or "": it has no tool classes, only monitors, or allows
// no tool that is privileged or egress.
func HoldGap(pol domain.AgentPolicy) string {
	sensitive := func(server, tool string) bool {
		c := ClassOf(pol.ToolClasses, server, tool)
		return c == domain.ClassPrivileged || c == domain.ClassEgress
	}
	allowed := func(r domain.ToolRule) bool { return sensitive(orStar(r.Server), orStar(r.Tool)) }
	switch {
	case len(pol.ToolClasses) == 0:
		return "has no toolClasses"
	case pol.FlowMode == domain.FlowMonitor:
		return "only monitors flows (flow.mode)"
	case slices.ContainsFunc(pol.Allow, allowed), slices.ContainsFunc(pol.RequireApproval, allowed),
		pol.DefaultAction != domain.ActionBlock && sensitive("*", "*"):
		return ""
	}
	return "allows no privileged or egress tool"
}

// restrict marks c's session when a lowered finding fired and the content goes
// on, before anyone can act on it. A mark that cannot be stored holds nothing,
// so the content is blocked.
func (uc *InspectContent) restrict(ctx context.Context, c domain.Content, d injectionDecision, fired map[string]bool, v *domain.Verdict) {
	hit := false
	for id := range fired {
		hit = hit || d.ids[domain.DetectionID(id)]
	}
	switch {
	case !hit || !d.restrict:
	case d.gap != "":
		v.Reasons = append(v.Reasons, "default action kept, the session is not restricted: "+d.gap)
	case v.Action < domain.ActionRequireApproval:
		var found []domain.Detection
		for _, x := range v.Detections {
			if d.ids[x.ID] && fired[string(x.ID)] {
				found = append(found, x)
			}
		}
		if err := uc.Flow.flag(ctx, c, found); err != nil {
			v.Action = domain.ActionBlock
			v.Reasons = append(v.Reasons, "the session could not be marked as having read a prompt injection; blocked (fail closed): "+err.Error())
			return
		}
		v.Reasons = append(v.Reasons, "the session read a possible prompt injection: flow control now holds its privileged and egress calls")
	}
}
