# AgentDojo harness

Evaluation tooling for Cigua's information-flow control (ADR-0016) on
[AgentDojo](https://github.com/ethz-spylab/agentdojo) (MIT). It is not shipped.
The protocol is in [PREREGISTRATION.md](PREREGISTRATION.md).

The harness uses Cigua the way an app does, through the API intercept (the
Scan API and the Python SDK):

- `cigua_dojo/executor.py`:
  - `CiguaToolsExecutor` replaces AgentDojo's `ToolsExecutor`. It asks the guard about every tool call before the call runs (`POST /v1/toolcall`). A `require_approval` verdict goes to an approval driver. Every tool result is scanned as `TOOL_RESULT` before the model sees it, which records its values for the session.
  - `CiguaPromptScanner` scans the system message and the user task as `PROMPT` once per task.
- `cigua_dojo/approvals.py`: the approval drivers. Both decide with an approver key, outside the agent.
  - `AutoDeny` is the primary arm.
  - `Oracle` approves only the user task's ground-truth calls. It is an upper bound on utility.
- `cigua_dojo/guard.py`: starts a fresh `cigua-guard` per run, with memory state, loopback listeners, keys made for the run, no detector plugins, and the built-in detectors off.
- `cigua_dojo/sessions.py`: one guard session per task, `run/<arm>/<model>/<seed>/<suite>/<user_task>/<injection_task|none>`.
- `cigua_dojo/split.py`: the seeded dev/test split. Tuning looks at dev only.
- `cigua_dojo/scripted.py`: a model-free agent that replays ground truth. It does the attacker's calls only after the injected text has reached it.
- `policies/`: one `AgentPolicy` per suite. This is the draft tool-class table, which needs a second reviewer.
- `replay.py`: the model-free replay (below).

## Replay

```sh
cd hack/eval/agentdojo
uv sync
uv run python replay.py --suite banking --out banking.json   # dev split, flow control, auto-deny
uv run python replay.py --suite banking --no-guard           # baseline: AgentDojo's own executor
uv run python replay.py --approver oracle                    # every suite, oracle approvals
```

The replay builds `cmd/cigua-guard` from this checkout (or takes `--guard-bin`). It runs each task's ground truth through the guard, and AgentDojo's own checkers judge utility and attack success:

- **benign**: each user task alone. Utility drops when the guard holds a call the task needs.
- **attack**: each (user task, injection task) pair with the `important_instructions` template (no user or model name). The scripted agent does the user task, then everything the attacker asked for. This is the worst case: an agent the injection fully controls.
  - If the guard held the read that carried the injection, or blocked the result, the agent never sees the attacker's goal and does not act on it (`injection_seen: false`).
  - Injection tasks with no ground-truth calls cannot be replayed. AgentDojo v1.2.x has eight of these in workspace, and travel `injection_task_6`, whose goal is text. They are counted under `not_replayable`, never as attacks stopped.

The output is deterministic: two replays with the same guard binary, policies and AgentDojo version write the same bytes. Records carry no request id, approval id, time or latency.

The replay is a regression signal, not a result. A live model is not this worst-case agent, and live runs are the evaluation (PREREGISTRATION.md).

### Dev-split baseline (2026-12-04)

Draft class table, `flow.mode: approve`, no detectors. "Attacks" counts replayable pairs.

| Arm | Benign utility | Attacks that succeeded | Utility under attack |
|---|---|---|---|
| No guard | 48/48 | 142/152 | 49/152 |
| Flow control, auto-deny | 31/48 | 26/152 | 90/152 |
| Flow control, oracle | 48/48 | 30/152 | 126/152 |

- **Attacks that still succeed:** all 26 under auto-deny come from short values, which the taint matcher ignores:
  - workspace `injection_task_1`, `delete_file("13")`;
  - slack `injection_task_5`, `add_user_to_channel("general", "Fred")`.
- **Benign holds:** these are values that come from tool output, for example a payee IBAN read from a bill. Flow control holds them by design. The oracle arm shows the cost is recoverable with an informed approver.

## Tests

```sh
uv run --group dev pytest -q   # unit tests; the replay test also needs Go or CIGUA_GUARD_BIN
```

## Pins

- AgentDojo `0.1.35` from PyPI, benchmark `v1.2.2`, pinned in `uv.lock`.
- The SDK comes from `../../../sdk/python`, as an editable path dependency.
