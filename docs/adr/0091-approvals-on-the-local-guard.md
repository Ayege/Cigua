# ADR-0091: the local guard decides held calls on a second loopback port

- Status: Accepted
- Date: 2026-12-29
- Related: ADR-0016 (flow control), ADR-0029 (decision log), ADR-0040
  (fail closed), threats T15, T325

## Context

The first release promises that a developer can try flow control on the local
reverse proxy (`cigua guard --local`) without a cluster: a held call, its
reason, and a person who decides it. The local guard created approvals and had
no way to decide one, so `approve` refused exactly what `strict` refuses. It
also printed only the decisions that were not `allow`, so nothing could check
that every tool call had one decision.

The developer's machine is a harder place than a cluster. The agent under the
guard runs on the same host, often as the same user, and often has a shell, so
it can reach a loopback port.

## Decision

1. `--api-listen ADDR` serves a second listener with the approval routes of the
   Scan API, and its search routes when `--store-dir` keeps a store. It serves
   no scan, tool call, grant, plan or quarantine route. The proxy port serves no
   approval route.
2. It is off by default. It is a surface that releases held calls, and a guard
   that only inspects needs none.
3. It starts only on a loopback address, only when `CIGUA_APPROVER_KEYS` names
   an approver key, and never when `--upstream` is that same port. Keys come
   from the guard's environment; no flag takes one, so none shows in a process
   list.
4. Listing and deciding need an approver key; search needs a query or approver
   key. The decision event of an approval names the key's holder.
5. A tool call that names the listener's port (`:PORT` in any argument) is
   blocked in every flow mode, `monitor` included: it protects the guard, not
   the flow. Flow control alone does not hold such a call in `taint` mode when
   nothing in it came from untrusted content.
6. `--store-dir` keeps every decision, without content (ADR-0029), in a
   directory only its owner can open.

## What stops an agent approving its own call

The approver key. Without it every route answers 401. It must not be in the
agent's environment or in a file the agent can read. **With one operating
system user this rests on where the key lives, and it is weaker than a separate
reviewer:** a process of the same user can read the guard's environment on the
usual systems, and then decide. Run the agent as another user, or in a
container or sandbox that does not see the guard's processes and files, when an
agent that looks for the key is in scope.

The port rule of decision 5 is a second line, for calls the model emits as tool
calls. It does not see an address built at run time (a shell variable, an
encoded command), a port written apart from the host (`nc 127.0.0.1 8788`), or
a request the agent's process makes without a tool call.

## Amendment 1: the local guard needs an AgentPolicy (2026-12-30)

A local guard with no `AgentPolicy` decided no tool call and recorded none,
while it looked like a guard in front of the agent. The release promises the
opposite on this path. The maintainer decided that it does not start: `cigua
guard --local` exits with status 2 and one line that names the fix.
`--allow-no-agent-policy` starts it for content inspection only, and it says
that tool calls are not decided. The guard reads `--config` once, so the check
at start holds for as long as it runs.

The cluster guard keeps its behaviour. Its policies arrive after it starts, so
a refusal to start would stop an install before the operator has rendered
anything; the [runtime guard page](../runtime-guard.md#before-there-is-an-agentpolicy)
says what it does until then.

## Alternatives

- **Approval routes on the proxy port:** one port less, and the agent's own base
  URL would reach them.
- **A prompt on the guard's terminal:** nothing to reach over the network, but
  no console, CLI or script could decide, and a guard run as a service has no
  terminal.
- **Point developers at `cigua-guard`:** it has approvals, and it is not the
  proxy a coding assistant talks to.
