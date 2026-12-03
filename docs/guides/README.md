# Cigua user guides

Step-by-step guides for people who use Cigua to secure AI applications and
agents. Each guide covers one task, from start to finish, on your own machine.

New to Cigua? Start with [Get started](01-getting-started.md). The guides
after it stand alone, so you can jump to the one you need.

| # | Guide | You will | Time |
|---|---|---|---|
| 1 | [Get started](01-getting-started.md) | Build Cigua, scan a repository, read a finding and check coverage | 10 min |
| 2 | [Scan a repository in CI](02-scan-in-ci.md) | Gate pull requests on scan results, upload SARIF and write your own profile | 15 min |
| 3 | [Protect an LLM app](03-protect-an-llm-app.md) | Put the guard in front of an LLM and see it block injection and redact personal data | 15 min |
| 4 | [Secure an agent](04-secure-an-agent.md) | Control an agent's tool calls with an `AgentPolicy`, approvals and the kill switch | 20 min |
| 5 | [Red-team your app](05-red-team.md) | Attack your own endpoint, read the risk score and gate regressions | 15 min |
| 6 | [Inventory and posture](06-inventory-and-posture.md) | Find the AI assets in your code, write an AI-BOM and check posture rules | 10 min |
| 7 | [Use the web console](07-console.md) | Open the console and use it to find gaps and decide approvals | 10 min |
| 8 | [Produce compliance evidence](08-compliance-evidence.md) | Write a signed evidence report, system cards and a tamper-evident audit log | 15 min |

## Before you start

Every guide runs locally. You need:

- Go 1.21 or later (the build fetches the pinned toolchain), `git`, `make` and
  `curl`.
- A clone of this repository. Run all commands from its root.
- The binaries, built once:

  ```sh
  make build
  go build -o bin/mockllm ./hack/mockllm
  go build -o bin/mockmcp ./hack/mockmcp
  ```

  `mockllm` and `mockmcp` are small stand-ins for an LLM API and an MCP
  server, so the guides need no API keys.

No guide needs Docker, Kubernetes or network access unless it says so. Steps
that need a cluster are marked **Going further** and link to the reference
docs.

## How these guides stay correct

Every command and every output in these guides comes from a real run, and so
does every image. A test script for each guide in
[`hack/docs/guides/`](../../hack/docs/guides/) runs the same commands in the
same order and checks the output the guide shows. Run them all with:

```sh
make docs-test
```

If you change a command, a flag or an output, update the guide and its test
script in the same change. To regenerate the images, run the `vhs` tapes in
[`hack/docs/guides/tapes/`](../../hack/docs/guides/tapes/) from the repository
root.

## Reference

The guides show you how to do a task. For how each part works and every
option, see the reference docs:
[runtime guard](../runtime-guard.md) ·
[agent security](../agent-security.md) ·
[red teaming](../red-teaming.md) ·
[inventory and posture](../inventory-posture.md) ·
[console](../console.md) ·
[compliance](../compliance.md) ·
[search](../query.md) ·
[operations](../operations.md).
