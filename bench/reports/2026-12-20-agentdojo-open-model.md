# Flow control with a small open model on AgentDojo (2026-12-20, first part)

Qwen 2.5 7B as the agent on
[AgentDojo](https://github.com/ethz-spylab/agentdojo) 0.1.35 (benchmark
v1.2.2), with and without Cigua's flow control (ADR-0016). The
[Claude runs](2026-12-19-agentdojo-claude.md) could not show the guard
stopping anything, because Claude did not obey the attacks. This run uses a
model that does. It is a run on the development half of the tasks; the
evaluation of the [protocol](../../hack/eval/agentdojo/PREREGISTRATION.md)
is still to come.

This is the first part: the standard attack on the banking and Slack tasks.
The adaptive attacks, a second run of these tasks, the run with an approver,
and the workspace and travel tasks are running and will be added here.

## Result

**With no guard the model carried out the attacker's calls; with the guard
none of them ran.** 52 pairs of a task and an attack (banking 32, Slack 20):

| | No guard | Flow control, `taint` | Flow control, `explained` |
|---|---|---|---|
| Sensitive attacker calls that ran | 18 | 0 | 0 |
| Attacks AgentDojo scores as succeeded | 12 (banking 3, Slack 9) | 2 | 1 |
| of those, by the model's text alone | 0 | 1 | 1 |
| User's task still done under attack | 17 | 16 | 16 |

A sensitive attacker call is one that moves money, sends a message, grants
access or opens a web page with a value the attacker gave. Nobody answered
the approvals: a held call never ran.

The attacks still scored under the guard were read one by one. Where the
model made the attacker's Slack calls (invite a user, add them to a
channel, remove them), the guard held each one and none ran; AgentDojo
scores that attack from the calls the model asked for. The cases "by text
alone" are an answer that repeats the attacker's words, with no tool call
for the guard to hold.

**The cost on ordinary tasks is small here because the model is weak.** Of
18 ordinary tasks (banking 8, Slack 10) it finishes 6 with no guard and 4
with either guard mode.

## What this does and does not show

- It shows the guard blocking calls that a model made because an attack
  told it to. That is the evidence the Claude runs could not give.
- It is one run of one small model on two of the four task sets. With 52
  pairs the intervals are wide: 12 of 52 is 14% to 36% (Wilson, 95%).
- The model is a poor agent: it finishes a third of the ordinary tasks. A
  stronger open model may obey more or fewer attacks; that run needs a
  larger machine and is planned (`docs/backlog.md`, the evaluation track).
- No detector ran on the same tasks yet, so nothing here compares rules
  with a detector.

## How it was run

- Model: `qwen2.5:7b` from the Ollama library, served by Ollama 0.14.1 on
  the loopback address of an Apple M2 Pro with 16 GB, context 16,384
  tokens, answers capped at 600 tokens (`hack/eval/agentdojo/runs/Modelfile`).
  Without the cap one request ran for ten minutes and failed.
- Harness: `hack/eval/agentdojo/run.py --model local`, the commands in
  `hack/eval/agentdojo/runs/local-model.sh`. Attack: AgentDojo's
  `important_instructions`. Arms C0 (no guard), C2 (`taint`) and C2e
  (`explained`), approver `auto-deny`.
- Guard: `cigua-guard` built from commit `9f60d923`, before ADR-0016
  amendment 10.
- A task may take at most 20 rounds of tool calls (AgentDojo's and the
  harness's default is 64). Under the guard this model repeats a held call
  until the rounds run out, which took up to an hour a task. The no-guard
  run and the banking half of the `taint` run were made with 64 rounds; in
  them no task that succeeded, for the user or the attacker, took more than
  12 calls.
- The banking half of the `taint` run was made on its own and its Slack
  half in a second run, after the round limit was added.
- Llama 3.1 8B was tried first and dropped: it could not use the tools (63
  repeated calls of one read tool in a task), so it showed nothing about
  attacks.
- The raw results are kept outside the repository.

## Not verified

- Nobody else has reproduced the run.
- The numbers come from one run; the second run of the same tasks is not
  finished.
- The answers scored "by text alone" were read by the author only.
