# Follow an incident from an asset

A held tool call, the untrusted content it took an argument from, the finding
on that content and the approval that waits are four records. Cigua ties them
into one incident, links the incident to the inventory, and says for every
link what it rests on. In this guide you run that over made-up records on
your machine: list the incidents, read why one has its priority, walk from an
asset to its findings and incidents and back, and export the incidents for a
SIEM.

> **Status:** preview. Built from source and not part of v0.1, which is the scanner and the CI gate.
>
> **Time:** 10 minutes
>
> **You need:** the binaries from [Before you start](README.md#before-you-start)
> (`make build`) and `jq`.
>
> **You'll learn:**
> - what an incident groups, and what it leaves out;
> - the difference between a recorded relation and a suggested one;
> - how to read the graph as a list, in the terminal and in the console.

The records are in
[`examples/incident-graph`](../../examples/incident-graph/README.md). They are
made up: two agents, one posture finding, two runtime findings, six decisions
and one pending approval. Nothing here measures how well Cigua correlates
real traffic.

## 1. List the incidents

`cigua correlate` reads files that other commands wrote: findings as OCSF
lines, decisions as JSON lines, the approvals list and the inventory.

```
./bin/cigua correlate --findings examples/incident-graph/findings.ocsf.jsonl --decisions examples/incident-graph/decisions.jsonl --approvals examples/incident-graph/approvals.json --inventory examples/incident-graph/inventory.json
```

You should see two incidents, the more urgent one first:

```
INCIDENT          PRIORITY       SEVERITY  MEMBERS  AGENT                                            SESSION                    TITLE
473567a22aacf7a9  critical (40)  critical  4        spiffe://example.org/ns/agents/sa/support-agent  s-4f2                      Untrusted content, then a held call to refund
8142cda3afb274d6  medium (20)    medium    1        spiffe://example.org/ns/agents/sa/notes-agent    abc (named by the client)  Untrusted content, then a blocked call to send_mail
```

One rule opens an incident in this slice: an agent read untrusted content,
and flow control then held or blocked one of its tool calls. Four findings
went in and two incidents came out. The other findings are still findings; an
incident never replaces the records it groups.

## 2. Read why it has that priority

Below the table, each incident explains itself:

```
473567a22aacf7a9  Untrusted content, then a held call to refund
  A held call waits for a decision.
  Priority critical, 40 points (formula v1):
    +40  Worst severity. The worst member is critical.
     –  A path from a public route. Not evaluated: no strong key ties the agent to an inventoried workload yet.
  Members:
    2030-03-04T09:00:00Z  inspection:d-3001  Content a held argument matched
    2030-03-04T09:00:00Z  finding:f-2001  Finding on content a held argument matched
    2030-03-04T09:01:00Z  call:d-3002  Held by flow control after untrusted content
    2030-03-04T09:01:00Z  approval:ap-7c1  The approval of the held call
  Possibly related asset: support-agent (agent-c074e37c358f)
```

- Every factor adds points and none lowers them. The priority is never below
  the severity of the worst member.
- A factor Cigua could not evaluate is listed with the reason and counts for
  nothing. It is not guessed.
- Each member says why it belongs. The held call `refund` took its `account`
  argument from the result of an earlier tool call, and the guard recorded
  that source when it held the call. That record is the evidence, not the
  session id.

The second incident shows the other case:

```
  2 more records share the session id, which the client chose; they count for nothing.
```

The client chose the session id `abc`, so anybody could have sent it. Cigua
then groups only what recorded evidence reaches from the blocked call. The
session's other records, one of them a critical finding, are listed as
related and raise neither the severity nor the priority. For the first
incident the gateway set the session, so the whole session is one incident.

## 3. Walk from an asset to its findings and incidents

`--graph` prints what is around one entity, as a list:

```
./bin/cigua correlate --findings examples/incident-graph/findings.ocsf.jsonl --decisions examples/incident-graph/decisions.jsonl --approvals examples/incident-graph/approvals.json --inventory examples/incident-graph/inventory.json --graph asset:agent-c074e37c358f
```

You should see the entities, then the relations between them:

```
Asset agent-c074e37c358f
  asset:agent-c074e37c358f  support-agent  [agent]
  incident:473567a22aacf7a9  Untrusted content, then a held call to refund  [priority critical]  critical
  finding:f-1001  Agent without AgentPolicy  [CG-POS-010]  medium
```

```
  Asset support-agent has finding Agent without AgentPolicy (recorded; joined on asset_id agent-c074e37c358f)
  Incident Untrusted content, then a held call to refund may relate to asset support-agent (suggested; joined on spiffe_id spiffe://example.org/ns/agents/sa/support-agent. The inventory derives this identity from the workload's namespace and service account; SPIRE did not confirm it.)
```

Every relation ends with how it is known:

| Word | Meaning |
|---|---|
| recorded | Joined on a key Cigua computed or a verified party set: an asset id, a decision or approval id, a request id together with the agent, a session the gateway set, the source the guard recorded for a held argument |
| suggested | Joined on a name, a path, a session id the client chose, or an identity the inventory derived. A suggestion never groups records, adds no points and never marks an asset as touched |

The posture finding names the asset's id, so that relation is recorded. The
incident reaches the asset only through an identity the inventory derived
from the namespace and the service account, so it reads "may relate to" and
the incident says "possibly related asset".

## 4. Walk back from a finding

Any entity of a list can be the next starting point. `--depth 1` keeps to its
direct relations:

```
./bin/cigua correlate --findings examples/incident-graph/findings.ocsf.jsonl --decisions examples/incident-graph/decisions.jsonl --approvals examples/incident-graph/approvals.json --inventory examples/incident-graph/inventory.json --graph finding:f-2001 --depth 1
```

```
Finding f-2001
  finding:f-2001  Indirect prompt injection  [CG-PI-003]  high
  incident:473567a22aacf7a9  Untrusted content, then a held call to refund  [priority critical]  critical
  inspection:d-3001  tool result (untrusted)  [flag]  critical
  call:d-3002  refund on billing  [require_approval]
```

The relations name the argument and where its value was first seen, never the
value. The approval in `approvals.json` holds the account number the agent
sent; it is in no output of this guide.

## 5. Export the incidents for a SIEM

`--format ocsf` writes one OCSF 1.8 Incident Finding (class 2005) per line,
with the grouped records as `related_events` and the relations as an
`attack_graph`:

```
./bin/cigua correlate --findings examples/incident-graph/findings.ocsf.jsonl --decisions examples/incident-graph/decisions.jsonl --approvals examples/incident-graph/approvals.json --inventory examples/incident-graph/inventory.json --format ocsf -o incidents.ocsf.jsonl
jq -c '{class_uid, severity, priority, status, entities: (.finding_info_list[0].attack_graph.nodes | length)}' incidents.ocsf.jsonl
```

```
{"class_uid":2005,"severity":"Critical","priority":"Critical","status":"New","entities":4}
{"class_uid":2005,"severity":"Medium","priority":"Medium","status":"New","entities":1}
```

The status is always `New`: incidents are computed each time and not stored
yet, so nobody can assign or close one in Cigua.

## 6. The same in the console

With a findings store connected, the [console](07-console.md) computes the
same incidents over the stored records of the last 24 hours, 1 hour or 7
days:

- **Incidents** lists them by priority. An incident's page shows the
  priority with its reasons, the assets, the records, and how the records are
  tied.
- An asset's page in **Inventory** has a card **Findings and incidents**
  with a link to what is around the asset.
- The graph page draws the entity, what relates to it and one step further.
  Each box is a link, so Tab moves through them and Enter opens the graph
  around that one. "Skip the drawing and go to the list" and **List only**
  give the same content as two tables, which can be downloaded as CSV or
  JSON. Suggested relations are dashed in the drawing and say "suggested" in
  the list.

![The console's graph view: an asset, its findings and incident, and the records the incident groups](../assets/console-graph.png)

## What you learned

- An incident groups the records that evidence ties to a held or blocked
  call, and counts a client-chosen session id for nothing.
- A relation is recorded or suggested, and says which key it was joined on.
- The priority is a sum of stated reasons that never lowers a severity.
- `cigua correlate` works on exported files; the console works on the store.

## Limits

- One rule, no rules of your own yet, and no measured claim: the data here is
  made up.
- Incidents are not stored, alerted on or sent to a playbook.
- A blocked call records the names of its arguments and no sources, so only a
  held call has the "took an argument from" relation.
- No strong key ties an agent's identity to an inventoried workload yet, so
  an incident's assets read "possibly related" unless a finding names the
  asset's id.

## Next steps

- Hold calls and record where their arguments came from:
  [Try flow control](21-try-flow-control.md).
- Produce the files this guide reads:
  [Search findings and decisions](12-search-findings-and-decisions.md) and
  [Inventory and posture](06-inventory-and-posture.md).
- Design: [ADR-0081](../adr/0081-correlation.md), amendment 1.
