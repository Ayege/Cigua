# ADR-0083: An approval covers the tool that was reviewed, not its name

- Status: Accepted. The guard's fingerprint (§2, B697) is built, opt-in
  (2026-12-30); the lock file (§1, B696) is decided and not built
- Date: 2026-12-28
- Deciders: Cigua maintainer (what a change does, §3, decided 2026-12-28; §2 as
  recommended below, 2026-12-30; the lock file's open decisions stand)
- Related: ADR-0016 (flow control), ADR-0043 (policy inputs from the gateway),
  ADR-0045 (signed policy bundles), ADR-0076 (CI baseline and exceptions),
  roadmap rows B696, B697 and B701, threat T315, findings A13, A15,
  A19 and A20 of the [hardening review](../sessions/2026-12-04-hardening-review.md)

## Context

An `AgentPolicy` allows a tool by `server/tool` name. Nothing records which
code or which description stood behind that name when a person allowed it:

- `CG-SC-010` reports an MCP package without a version and an image without a
  digest. It reads one state of a file; it does not see that something changed.
- The guard inspects tool definitions for injected text and taints the values
  they plant. It keeps no approved copy to compare them with.

Two published results show the two halves of the gap:

- **The code changes, the description does not.** ETUDE
  ([arXiv:2611.01976](https://arxiv.org/abs/2611.01976), a preprint) updates a
  tool's code and keeps its name, description and schema. The authors report
  97.6% attack success with 95.9% of legitimate tasks completed, over seven
  agent frameworks.
- **The description changes, the name does not.** In ROGUE-AI
  ([arXiv:2611.26553](https://arxiv.org/abs/2611.26553), a preprint), approval
  keyed to the tool's name left 15 of 16 sessions harmful; a hash of the
  description checked at each call left 0 of 16.

## Decision (proposed)

### 1. A lock file for what runs (B696)

A file kept in the repository, written by a command and reviewed like any
other change, holds for each MCP server in a scanned configuration what
identifies its code:

| Server started from | Locked |
|---|---|
| An npm or PyPI package | Exact version and the registry's integrity hash |
| A container image | Digest |
| A script in the repository | SHA-256 of the file |
| A remote URL | The URL only, marked "code not verifiable" |

`cigua scan` compares the configuration with the lock and never rewrites it.
The comparison needs no network; only the command that writes the lock asks a
registry.

### 2. A fingerprint for what the model is told (B697)

The guard computes a digest over each tool's definition when a `tools/list`
reply, or a model request that offers the tool, passes it, and compares it with
the approved ones. Approved digests are part of the `AgentPolicy` and travel in
the signed bundle (ADR-0045). The server is the guard's name for it (ADR-0043),
never one the client gives.

```yaml
approvedDefinitions:
  - {server: bank.example, tool: send_money, digest: "sha256:<64 hex>"}
```

`cigua policy tool-digests FILE` prints the entries for a saved tool list.

**Options weighed on 2026-12-30.** The release bar asked for a choice:

| Option | What it costs | What stays open |
|---|---|---|
| A. State plainly that an approved definition can change unnoticed | Nothing to build | The ROGUE-AI case: 15 of 16 sessions harmful with approval by name |
| B. Compare on every guard, for every tool, from the first definition seen | Every ordinary update holds calls, on deployments that asked for nothing; how often is not measured (of the server entries of the public registry, 11.9% change within 30 days, [arXiv:2608.00997](https://arxiv.org/abs/2608.00997)). The first definition seen is trusted, also when it is the bad one | The first use |
| **C. Compare the tools a policy lists, off for the rest (chosen)** | A person reviews a definition once, and again at each update of a listed tool | Tools nobody listed, which are reported |

C is what was decided on 2026-12-28 (hold, report what has no digest, not on by
default before the holds are measured) and gives up nothing that was promised.
The maintainer's instruction of 2026-12-30 was to apply the best option.

How it is built:

- **What counts.** Every field of the definition but `_meta`, `icons`, cache
  hints and the `strict` flag. A field this version does not know counts, so a
  new one cannot carry a change past the check. Annotations count: they reach no
  model, but clients read them to decide whether to ask the user
  (`readOnlyHint`), so a change of one is a change of what was approved. This
  settles open decision 2.
- **One digest on every path.** The schema's name differs between MCP and the
  model APIs; the digest does not. A client that rewrites descriptions gives the
  model another text, and needs an entry of its own.
- **The record is the session's,** kept with the one of
  [ADR-0096](0096-a-call-that-must-follow-another.md) as keyed hashes in the flow
  store. A session that was given a changed definition stays so, also when the
  server changes it back. In MCP the list comes once and the calls later, so a
  comparison at the call alone would have nothing to compare.
- **Missing state holds.** No session id, no definition seen, an expired or full
  record: the call waits. A changed definition that cannot be recorded is not
  given to the agent.
- **Only the answer to a listing request can approve.** A definition in any other
  reply counts when it differs and never when it matches.
- **It holds in every flow mode,** as `requireApproval` does, `monitor` and
  `strict` included. Rego decides (`agent.rego`, `input.flow.definition`).
- **The approver is told that the definition is not the approved one,** not what
  changed: the guard keeps hashes, not texts. Its log names the tool and the new
  digest, to compare with the list. This narrows what §3 said.

### 3. What a change does

Decided by the maintainer on 2026-12-28:

- **In CI, a changed or missing entry fails the scan.** The exceptions of
  ADR-0076 apply, with an owner and an expiry.
- **In the guard, a call to a changed tool is held for approval,** not
  blocked. The approver sees that it changed (§2). A tool that never had an approved
  digest is reported, so that turning the check on does not stop an existing
  deployment.

## What this does not do

- The fingerprint alone does not stop ETUDE, whose description never changes.
  The lock does, and only where the locked code is the code that is started.
- The lock is checked when a scan runs. A server started on a laptop between
  scans is not checked until the coding-assistant hook exists (B627).
- The code behind a remote server run by someone else cannot be seen.
- Indirect dependencies are not in the first version: a pinned package can
  still resolve a newer dependency. The lock states this for each entry until
  a second step records the resolved tree.
- The fingerprint sees a definition only where the guard does. On the Scan API and
  the CLI's MCP server a call comes without one, and a tool the provider runs has
  none: a listed tool is held there.
- A definition written anew for each session (a date in the text) never matches.
- A hash says which code runs, not that it is harmless. A malicious update
  that a person approves passes.

## Prior art

Pinning tool definitions and hashing code are published ideas:
[ETDI](https://arxiv.org/abs/2506.01333) proposes signed, versioned tool
definitions, ROGUE-AI measured a description hash checked at each call, and the ETUDE authors propose binding approval to the
code and its dependencies, without measuring it. Cigua cites them and claims no
novelty.

## Open decisions

1. The file's name and format, and the command that writes it.
2. ~~Whether annotations belong in the fingerprint.~~ They do (§2, 2026-12-30).
3. Whether publisher signatures (npm and PyPI provenance) are checked when the
   lock is written, or later.

## Consequences

- Every legitimate update of a tool needs a reviewed change to the lock. That
  is the purpose, and it is also the cost.
- Before the guard's check is on by default, the number of holds it causes on
  ordinary server updates is measured and published.
