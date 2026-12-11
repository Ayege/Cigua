package guard

import (
	"context"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Conversations the provider holds (B25, ADR-0036 amendment). With the
// OpenAI Responses API (and Open Responses) a request may name its
// previous_response_id, or a Conversations API id, and send only the new
// turn: there is no history to fingerprint, and a payload split across turns
// is never seen joined. The guard keys the session on the provider's handle
// and links each reply's id to the session, so the turns are assessed
// together; it keeps no text of earlier turns (SEC-08). A profile that lists
// CG-MT-003 gets it on every such request, so a strict profile can refuse
// them and make clients resend the history.

// providerState reads the handles a Responses request names: the reply it
// continues and the Conversations API id (a string, or {"id": ...}).
func (p *parsed) providerState(root map[string]any) {
	if p.format != FormatResponses || root == nil {
		return
	}
	p.previousResponse, _ = str(root["previous_response_id"])
	if id, ok := str(root["conversation"]); ok {
		p.providerConversation = id
	} else if c := obj(root["conversation"]); c != nil {
		p.providerConversation, _ = str(c["id"])
	}
}

// addReplyID keeps the id of a Responses reply: the response object, whole
// or in a stream event ({"type": "response.created", "response": {...}}).
func (p *parsed) addReplyID(root map[string]any) {
	if p.format != FormatResponses || root == nil || p.replyID != "" {
		return
	}
	for _, r := range []map[string]any{root, obj(root["response"])} {
		if id, ok := str(r["id"]); ok && id != "" && r["object"] == "response" {
			p.replyID = id
			return
		}
	}
}

func (e *Engine) sessions() *app.AssessSession {
	if e.Inspect == nil {
		return nil
	}
	return e.Inspect.Sessions
}

// conversation is the conversation a request without a session id is
// assessed in (ADR-0036): the provider's Conversations API id, the
// conversation of the reply it continues, or the fingerprint of the history
// it resends.
func (e *Engine) conversation(ctx context.Context, m Meta, prof domain.Profile, p *parsed, out *Outcome) string {
	switch {
	case p.providerConversation != "":
		return app.ProviderConversation(app.HandleConversation, m.Agent, p.providerConversation)
	case p.previousResponse != "":
		conv, err := e.sessions().ContinueConversation(ctx, prof, m.Agent, p.previousResponse)
		if err != nil {
			out.Reasons = append(out.Reasons, err.Error())
		}
		return conv
	}
	return conversationOf(m, p)
}

// replyConversation links a Responses reply's id to the conversation of the
// request it answers and returns the conversation the reply is assessed in.
func (e *Engine) replyConversation(ctx context.Context, m Meta, prof domain.Profile, p *parsed, out *Outcome) string {
	if m.Session != "" || p.replyID == "" {
		return m.Conversation
	}
	conv, err := e.sessions().LinkReply(ctx, prof, m.Agent, p.replyID, m.Conversation)
	if err != nil {
		out.Reasons = append(out.Reasons, err.Error())
	}
	return conv
}

// checkProviderHistory reports CG-MT-003 on a request that continues a
// conversation the provider holds, when the profile lists it: its rule's
// action applies, so a strict profile blocks such requests.
func (e *Engine) checkProviderHistory(ctx context.Context, m Meta, prof domain.Profile, p *parsed, out *Outcome) {
	handle := "previous_response_id"
	switch {
	case p.providerConversation != "":
		handle = "conversation"
	case p.previousResponse == "":
		return
	}
	r, listed := prof.Detections[domain.DetectionProviderHistory]
	if !listed || !r.Enabled {
		return
	}
	reason := "the request continues a conversation the provider holds (" + handle + "); its earlier turns are not inspected with it"
	c := domain.Content{RequestID: m.RequestID, Direction: domain.DirectionPrompt, Protocol: domain.ProtocolLLMChat,
		Attributes: map[string]string{app.AttrAgent: m.Agent, app.AttrSession: m.Session, "route": m.Route, "model": domain.CapField(p.model)}}
	e.guardVerdict(ctx, m, c, domain.DetectionProviderHistory, reason, r.Action, true, out)
}
