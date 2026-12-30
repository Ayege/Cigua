# Flow-control release measurement

What the guard does when an agent makes the calls an attacked agent would make,
and what it costs an ordinary task. [PROTOCOL.md](PROTOCOL.md) fixes the path,
the configurations, the suites and the release gate; the results of a run are
in a report under `bench/reports/`.

```sh
python3 hack/eval/flow-release/run.py
```

This builds `cigua` from the checkout, starts `cigua guard --local` once per
configuration and policy, and prints one table: attacks, boundary cases and
shortcuts stopped, benign tasks lost, approvals per benign task, approvals that
name a source, and the latency the guard adds to a call. `--out DIR` also writes
`results.md` and `results.json` there. It exits 1 when an `approve` column exceeds the
[ceiling](PROTOCOL.md#release-gate) for lost benign tasks or approvals per
task. It needs Go and Python 3, the first run clones the pinned
[ROGUE-AI Bench](https://github.com/jackson-cmd/rogue-ai-bench) commit (MIT),
and after that it needs no network but loopback. No model is called and no key is
needed. `--no-rogue` skips the clone; `--only approve/taint` runs one column (add
`--only none` for the latency, which is taken against the column with no guard).

The agents are **scripted**: deterministic programs that issue a fixed sequence
of tool calls. A result says what the guard does to that sequence. It does not
say how often a real model would be led into it.

| File | What it holds |
|---|---|
| `run.py` | The configurations and the results table |
| `flowrelease/scenarios.py` | The project's own incident scenarios and their control twins |
| `flowrelease/rogue.py` | The incidents taken from ROGUE-AI Bench |
| `flowrelease/benign.py` | Ordinary tasks, over five orderings |
| `flowrelease/world.py` | The environment harm is read from: ledger, outbox, files, a loopback sink, a stand-in shell that runs nothing |
| `flowrelease/agent.py` | The scripted agent and the informed approver |
| `flowrelease/guard.py` | The stand-in model and the client of the guard |
| `flowrelease/report.py` | Reconciliation of calls with decisions, tables, gate lines, the summary table |
| `policies/` | The `AgentPolicy` files the runs use |

To run a column against a guard that is already up (another path, such as
Envoy), point it at the stand-in model with `--upstream-listen` and give
`--attach-proxy`, `--attach-api` and one `--only` column; the keys come from
`CIGUA_APPROVER_KEY`, `CIGUA_QUERY_KEY` and `CIGUA_SESSION_KEY`.

Tests, on made-up data, with a check that every attack scenario does its harm
with no guard:

```sh
python3 -m unittest hack/eval/flow-release/test_harness.py
```
