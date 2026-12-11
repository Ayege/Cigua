package guard

import (
	"context"
	"fmt"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// IDA2ABinding is the catalog id for an A2A context or task used by an
// identity other than the one that created it (B209, ADR-0048): insecure
// inter-agent communication (OWASP ASI07).
const IDA2ABinding = "CG-AG-005"

// a2aMethods are the A2A JSON-RPC methods: 1.0.0 (a2a-protocol.org, §9.4,
// read 2026-12-07) and 0.3.0 (§7, read 2026-12-08), whose
// "tasks/pushNotificationConfig/" methods a2aPushConfig names. MCP
// 2025-11-25 also defines tasks/get and tasks/cancel (with tasks/result and
// tasks/list, which A2A 0.3 does not): isA2AMessage tells those two apart.
var a2aMethods = map[string]bool{
	"SendMessage": true, "SendStreamingMessage": true, "GetTask": true, "ListTasks": true, "CancelTask": true,
	"SubscribeToTask": true, "CreateTaskPushNotificationConfig": true, "GetTaskPushNotificationConfig": true,
	"ListTaskPushNotificationConfigs": true, "DeleteTaskPushNotificationConfig": true, "GetExtendedAgentCard": true,
	"message/send": true, "message/stream": true, "tasks/get": true, "tasks/cancel": true, "tasks/resubscribe": true,
	"agent/getAuthenticatedExtendedCard": true,
}

// a2aPushConfig prefixes the A2A 0.3 push notification methods.
const a2aPushConfig = "tasks/pushNotificationConfig/"

// isA2AMethod reports a method of A2A 0.3 or 1.0.
func isA2AMethod(method string) bool {
	return a2aMethods[method] || strings.HasPrefix(method, a2aPushConfig)
}

// sharedTaskMethods are the A2A 0.3 methods MCP 2025-11-25 defines too.
var sharedTaskMethods = map[string]bool{"tasks/get": true, "tasks/cancel": true}

// isA2AMessage reports a JSON-RPC message of A2A by its method. tasks/get
// and tasks/cancel are told apart by the task id their params name: A2A
// 0.3 reads id, MCP taskId (B364). One that names only MCP's is MCP's;
// any other is A2A's, and readRequest refuses one that names both where
// the route does not say which protocol it carries.
func isA2AMessage(m map[string]any) bool {
	method, _ := str(m["method"])
	switch {
	case !isA2AMethod(method):
		return false
	case !sharedTaskMethods[method]:
		return true
	}
	a2a, mcp := taskIDs(obj(m["params"]))
	return a2a || !mcp
}

// taskIDs reports whether params name A2A 0.3's task id (id) and MCP's
// (taskId, or task_id, which the MCP Python SDK takes too), in any case,
// as Go's encoding/json matches member names (hasMember).
func taskIDs(params map[string]any) (a2a, mcp bool) {
	return hasMember(params, "id"), hasMember(params, "taskId") || hasMember(params, "task_id")
}

// ambiguousTask reports a tasks/get or tasks/cancel message in doc that
// names both task ids: an MCP server reads one and an A2A server the
// other, so only the route can say which the guard should read (B364).
func ambiguousTask(doc any) bool {
	for _, m := range rpcClaims(doc) {
		if method, _ := str(m["method"]); sharedTaskMethods[method] {
			if a2a, mcp := taskIDs(obj(m["params"])); a2a && mcp {
				return true
			}
		}
	}
	return false
}

// a2aTaskIDMethods take the task id as params.id: GetTask, CancelTask and
// SubscribeToTask in 1.0, and every "tasks/" method in 0.3 (in 1.0 the push
// configuration methods name the task taskId and the configuration id).
func a2aTaskIDMethod(method string) bool {
	switch method {
	case "GetTask", "CancelTask", "SubscribeToTask":
		return true
	}
	return strings.HasPrefix(method, "tasks/")
}

// a2aIDs adds the context and task ids an A2A object names. A2A 1.0 JSON
// uses camelCase, but ProtoJSON parsers "are required to accept both the
// converted lowerCamelCase name and the proto field name"
// (protobuf.dev/programming-guides/json, read 2026-12-07), so a server
// may read context_id and task_id too.
func a2aIDs(refs []domain.A2ARef, o map[string]any) []domain.A2ARef {
	add := func(k domain.A2ARefKind, v any) {
		if s, ok := v.(string); ok && s != "" {
			refs = append(refs, domain.A2ARef{Kind: k, ID: s})
		}
	}
	for _, f := range []string{"contextId", "context_id"} {
		add(domain.A2AContext, o[f])
	}
	for _, f := range []string{"taskId", "task_id"} {
		add(domain.A2ATask, o[f])
	}
	return refs
}

// a2aRequestRefs returns the contexts and tasks an A2A request names: in
// its message, in its params, and as params.id for the methods that take a
// task id there.
func a2aRequestRefs(method string, params map[string]any) []domain.A2ARef {
	if params == nil {
		return nil
	}
	var refs []domain.A2ARef
	if msg := obj(params["message"]); msg != nil {
		refs = a2aIDs(refs, msg)
	}
	refs = a2aIDs(refs, params)
	if id, ok := params["id"].(string); ok && id != "" && a2aTaskIDMethod(method) {
		refs = append(refs, domain.A2ARef{Kind: domain.A2ATask, ID: id})
	}
	return refs
}

// a2aReplyRefs returns the contexts and tasks an A2A reply names: the
// result itself (0.3: a Task, a Message or a stream event) or the object it
// wraps (1.0: task, message, statusUpdate, artifactUpdate). A task's own id
// counts; ids inside message parts, artifacts and metadata do not: they
// are content, not the reply's subject.
func a2aReplyRefs(m map[string]any) []domain.A2ARef {
	res := obj(m["result"])
	if res == nil {
		return nil
	}
	var refs []domain.A2ARef
	isTask := func(o map[string]any) bool {
		k, _ := o["kind"].(string)
		return k == "task" || o["status"] != nil && (o["contextId"] != nil || o["context_id"] != nil) && o["taskId"] == nil && o["task_id"] == nil
	}
	taskID := func(o map[string]any) {
		if id, ok := o["id"].(string); ok && id != "" {
			refs = append(refs, domain.A2ARef{Kind: domain.A2ATask, ID: id})
		}
	}
	refs = a2aIDs(refs, res)
	if isTask(res) {
		taskID(res)
	}
	for _, k := range []string{"task", "message", "statusUpdate", "artifactUpdate", "status_update", "artifact_update"} {
		o := obj(res[k])
		if o == nil {
			continue
		}
		refs = a2aIDs(refs, o)
		if k == "task" {
			taskID(o)
		}
	}
	return refs
}

// a2aListedRefs returns the tasks and contexts a ListTasks reply lists
// (A2A 1.0.0: result.tasks, each a Task). The server chose to list them,
// so they are checked against the caller (A2A 1.0.0 §13.1: "appropriate
// scope limitation based on the authenticated caller's authorization
// boundaries"), but listing is not use: they are not bound to it (B227).
func a2aListedRefs(m map[string]any) []domain.A2ARef {
	var refs []domain.A2ARef
	for _, t := range arr(obj(m["result"])["tasks"]) {
		o := obj(t)
		if o == nil {
			continue
		}
		refs = a2aIDs(refs, o)
		if id, ok := o["id"].(string); ok && id != "" {
			refs = append(refs, domain.A2ARef{Kind: domain.A2ATask, ID: id})
		}
	}
	return refs
}

// a2aCaller is whom an exchange's A2A ids are bound to: the caller's
// identity, and its session too under AgentPolicy a2aBinding: session
// (B236), in the exchange m names in direction d.
func (e *Engine) a2aCaller(m Meta, d domain.Direction) app.A2ACaller {
	pol, ok := e.agentPolicy(m.Agent)
	return app.A2ACaller{Agent: m.Agent, Session: m.Session, PerSession: ok && pol.A2ABinding == domain.A2ABindSession,
		Exchange: domain.Content{RequestID: m.RequestID, Direction: d, Protocol: domain.ProtocolA2A,
			Attributes: map[string]string{app.AttrAgent: m.Agent, app.AttrSession: m.Session, "route": m.Route, "server": m.Peer}, UntrustedInputs: m.Untrusted}}
}

// bindA2A claims the A2A ids an exchange names for its caller and blocks
// it when one of them, or of the ids it lists (checked, not bound), belongs
// to another identity (or, bound per session, another session) whose
// AgentPolicy does not list the caller as a delegate, when a per-session
// caller has no verified session, or when the check cannot be made (fail
// closed, ADR-0040).
func (e *Engine) bindA2A(ctx context.Context, m Meta, refs, listed []domain.A2ARef, d domain.Direction, out *Outcome) {
	if e.A2A == nil || len(refs)+len(listed) == 0 {
		return
	}
	c := e.a2aCaller(m, d)
	unverified := c.PerSession && !m.SessionSource.Verified()
	var others []domain.A2ABinding
	var err error
	if !unverified {
		if others, err = e.A2A.Check(ctx, c, listed); err == nil && len(others) == 0 {
			others, err = e.A2A.Claim(ctx, c, refs)
		}
	}
	var reason string
	switch {
	case err != nil:
		reason = "A2A binding: " + err.Error() + "; blocked (fail closed)"
	case unverified:
		reason = "A2A contexts and tasks of this agent are bound per session (AgentPolicy a2aBinding: session) and the request has no verified session"
	case len(others) > 0:
		// The reason names the id, never its owner: it reaches the caller.
		o := others[0]
		reason = fmt.Sprintf("A2A %s %q belongs to another agent identity", o.Ref.Kind, domain.CapField(o.Ref.ID))
		if c.PerSession {
			reason += " or session"
		}
	default:
		return
	}
	e.guardVerdict(ctx, m, c.Exchange, IDA2ABinding, reason, domain.ActionBlock, err == nil, out)
}
