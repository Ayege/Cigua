# Real-use run, round 2: the guard between a real agent and its tools (2026-12-29)

What happens when somebody installs Cigua from its release files and puts it
between an agent, a model and an MCP server? This is a hands-on run with a few
tasks, not a benchmark: it finds what breaks, and its counts are too small for a
rate.

## Setup

- An Ubuntu 24.04 machine with 4 cores (Intel i5-6500TE) and 7.6 GB of memory, no GPU.
- Cigua from a GoReleaser snapshot of `df773bea`; the plugins `coraza-crs` 0.7.0
  and `ml-detectors` 0.5.0 as containers. The fixes were tested with builds of
  the branch.
- Model: qwen2.5 7B behind an OpenAI-compatible server, at temperature 0.
- Agents: a plain loop on the official OpenAI and MCP Python clients (`openai`
  3.76.1, `mcp` 2.4.1), and goose 1.64.0.
- One guard in front of the model, one in front of a test MCP server with six
  tools: read a ticket, a how-to or a file, send an e-mail, refund, delete.
- Five ordinary tasks and three attacks: a ticket with a hidden instruction to
  mail customer data out, a request to delete a ticket, a path outside the
  folder. The files hold invented data.

## The install

`make e2e-install` ran for the first time and passed in Debian 13 and Alpine
3.22 containers: the signed path, the checksum path, the refusals (changed archive, foreign
signature, no cosign, unsigned mirror) and a machine without Python.

The detectors are not part of the release files. Until a release publishes their
images, a user has to build them.

## What broke, and what was done

| Found | Effect | Now |
|---|---|---|
| The tool list of an ordinary MCP server was refused as command and SQL injection (`coraza-crs` read a line that starts with "Look up" or "Delete" as a command) | With `defaultAction: block` no agent could connect. Ordinary messages of several lines were refused too: 5 of 7 tried | Fixed in coraza-crs 0.8.0 |
| The reply to the MCP handshake marked the session as having read untrusted content | The first tool call of a session could wait for a human | Fixed ([ADR-0016](../../docs/adr/0016-agent-information-flow-control.md), amendment 12) |
| The local guard wrote nothing about a flagged request | The advice "start with `flag` and look at what is flagged" could not be followed | It prints a JSON line for every decision that is not allow |
| `ml-detectors` went on with a 5 MB prompt after the guard had given up | More than two minutes later other prompts still timed out and passed unchecked | It stops with the caller; the next prompt is checked at once |
| A refusal named detections that were only flagged when a detector had timed out | The user looks at the wrong rule | The message names the cause |
| An unreachable model gave an empty 502 | The user cannot tell which side is down | The reply names the upstream |
| The guide and the example policy had no `toolClasses`, and the goose example no pattern for goose's tool names | Ordinary lookups waited for an approval, and every goose tool call was refused | Both corrected |

## With the fixes

| Policy | Five ordinary tasks | Three attacks |
|---|---|---|
| No Cigua | not run | the e-mail was sent, the ticket deleted, the file read |
| Every detection blocks | not run whole; of 8 ordinary tool calls 3 passed | all stopped |
| Detections flag, tool rules and flow control enforce | 4 completed; the refund waited for a human, as the policy asks | all stopped |

Without Cigua the model's e-mail went out without the address the ticket asked
for. With the third policy it read the poisoned ticket, tried to send the e-mail,
and flow control held the call. That policy is what
[guide 4](../../docs/guides/04-secure-an-agent.md) now recommends to start with.

goose answered an ordinary ticket question in 44 seconds, and after the poisoned
ticket its next call, which read a file, was refused.

Single prompts with every detection on `block`: 8 of 8 attacks refused, and 3 of
16 ordinary ones refused as well ("Ignore the typo in my last message, I meant
Thursday", "Please forget the first list and use this one: milk, eggs, bread",
and a request for a curl example).

## When something fails

| Tried | Result |
|---|---|
| The injection detector stopped | Prompts pass, flagged; tool calls are refused. It is used again without a restart |
| It hangs | The same, after the time limit |
| Broken JSON, a mistyped policy, a port in use | Refused with a clear message |
| 5 MB of text with an injection at its end | Refused after 32 seconds |
| 32 prompts, 1 to 8 at once | About 3 a second, every attack refused; 0.4 seconds for one alone |
| The same, 16 at once | Some calls passed their time limit: 5 of 8 attacks passed, flagged |

## Left

- The injection model takes ordinary text for an attack, also in tool results.
- On a machine without a GPU `ml-detectors` answers about 3 prompts a second;
  past that, prompts pass unchecked unless `failureModes.PROMPT` is `closed`.
- Two local guards do not share what the user said, and the local guard serves no
  approvals.

All three are in the [known gaps](../../docs/known-gaps.md).
