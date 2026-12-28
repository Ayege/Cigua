# ADR-0083: An approval covers the tool that was reviewed, not its name

- Status: Proposed (2026-12-28; nothing is built yet)
- Date: 2026-12-28
- Deciders: Cigua maintainer (what a change does, §3, decided 2026-12-28; the
  rest is open)
- Related: ADR-0016 (flow control), ADR-0043 (policy inputs from the gateway),
  ADR-0045 (signed policy bundles), ADR-0076 (CI baseline and exceptions),
  roadmap rows B696, B697 and B701, threat T315 (planned), findings A13, A15,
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

The guard computes a digest over the canonical form of each tool's name,
description, input schema and annotations when a `tools/list` reply passes it,
and compares it with the approved one. Approved digests are policy input and
travel in the signed bundle (ADR-0045). The server is the gateway's name for
it (ADR-0043), never one the client gives.

### 3. What a change does

Decided by the maintainer on 2026-12-28:

- **In CI, a changed or missing entry fails the scan.** The exceptions of
  ADR-0076 apply, with an owner and an expiry.
- **In the guard, a call to a changed tool is held for approval,** not
  blocked. The approver sees what changed. A tool that never had an approved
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
- A hash says which code runs, not that it is harmless. A malicious update
  that a person approves passes.

## Prior art

Pinning tool definitions and hashing code are published ideas: ETDI proposes
signed tool definitions, and the ETUDE authors propose binding approval to the
code and its dependencies, without measuring it. Cigua cites them and claims no
novelty.

## Open decisions

1. The file's name and format, and the command that writes it.
2. Whether annotations belong in the fingerprint. They can change without
   changing what the tool does, which would hold calls for nothing.
3. Whether publisher signatures (npm and PyPI provenance) are checked when the
   lock is written, or later.

## Consequences

- Every legitimate update of a tool needs a reviewed change to the lock. That
  is the purpose, and it is also the cost.
- Before the guard's check is on by default, the number of holds it causes on
  ordinary server updates is measured and published.
