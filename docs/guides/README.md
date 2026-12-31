# Cigua guides

Step-by-step guides for people who use Cigua to secure AI applications and
agents, and how-tos for people who change it. Each guide covers one task, from start to finish, on your own machine.

New to Cigua? Start with [Get started](01-getting-started.md). The guides
after it stand alone, so you can jump to the one you need:

- **You ship an LLM app:** guides 3, 5 and 13.
- **You build agents or MCP tools:** guides 4, 9, 13 and 21.
- **You own CI or the supply chain:** guides 2, 6, 9 and 11.
- **You run a platform or security team:** guides 6, 7, 8 and 12.
- **You want to contribute:** guide 10, then the other [how-tos](#how-tos-for-contributors-and-maintainers), guides 14 to 20.

### Guides for users

Tasks for people who run Cigua. **v0.1** is the scanner and the CI gate:
guides 1 and 2. Every other guide covers a **preview**, built from source and
not part of v0.1.

| # | Guide | You will | Time | Status |
|---|---|---|---|---|
| 1 | [Get started](01-getting-started.md) | Build Cigua, read a finding, check coverage, then scan and fix your own project | 20 min | v0.1 |
| 2 | [Scan a repository in CI](02-scan-in-ci.md) | Gate pull requests on scan results, upload SARIF and write your own profile | 20 min | v0.1 |
| 3 | [Protect an LLM app](03-protect-an-llm-app.md) | Put the guard in front of an LLM and see it block injection and redact personal data | 15 min | Preview |
| 4 | [Secure an agent](04-secure-an-agent.md) | Control an agent's tool calls with an `AgentPolicy`, approvals and the kill switch | 20 min | Preview |
| 5 | [Red-team your app](05-red-team.md) | Attack your own endpoint, read the risk score and gate regressions | 15 min | Preview |
| 6 | [Inventory and posture](06-inventory-and-posture.md) | Find the AI assets in your code, write an AI-BOM and check posture rules | 10 min | Preview |
| 7 | [Use the web console](07-console.md) | Open the console: act on what needs attention, decide approvals, review tool calls, routes and the supply chain | 20 min | Preview |
| 8 | [Produce compliance evidence](08-compliance-evidence.md) | Write a signed evidence report, system cards and a tamper-evident audit log | 15 min | Preview |
| 9 | [Keep threat intel current](09-keep-threat-intel-current.md) | Refresh advisories, see the guard stop malicious, typosquatted and hallucinated installs, run offline and on a schedule | 15 min | Preview |
| 11 | [Sign and verify a model](11-sign-and-verify-a-model.md) | Sign a model directory, verify it, and see a changed, added or removed file, an untrusted key and a forged signature fail as CG-SC-003 | 10 min | Preview |
| 12 | [Search findings and decisions](12-search-findings-and-decisions.md) | Store a guard's findings and decisions, then search, explain, count and export them with `cigua findings` and `cigua decisions` | 15 min | Preview |
| 13 | [Inspect images, documents and audio](13-inspect-images-documents-and-audio.md) | Attach PDFs and images to prompts and MCP replies, see hidden instructions and personal data in files blocked, and handle parts no extractor can read | 15 min | Preview |
| 21 | [Try flow control](21-try-flow-control.md) | Watch the local guard pass a clean call, hold one that a web page chose, and release one after an approval | 5 min | Preview |
| 22 | [Follow an incident from an asset](22-follow-an-incident.md) | Group a held call with the content it took an argument from, read why the incident has its priority, and walk from an asset to its findings and incidents and back | 10 min | Preview |

### How-tos for contributors and maintainers

Tasks for people who change Cigua: a plugin, the catalog, a rule, a provider, a release.
Guides 10, 14, 16, 17 and 20 extend a preview.

| # | Guide | You will | Time |
|---|---|---|---|
| 10 | [Write a detector plugin](10-write-a-detector-plugin.md) | Add your own detection in Python, verify it, run it behind the guard and measure it with Bench | 30 min |
| 14 | [Write a detector plugin in Go](14-write-a-go-detector-plugin.md) | Build an IBAN detector in its own Go module, pass `cigua plugin verify`, redact with it behind the guard and unit-test it | 30 min |
| 15 | [Add a detection id](15-add-a-detection-id.md) | Add a catalog entry, satisfy the catalog's mapping tests, add conformance samples and see it in `cigua catalog` and coverage | 20 min |
| 16 | [Write a posture rule](16-write-a-posture-rule.md) | Write a Rego posture rule over the inventory, test both sides of it and see it fire with `cigua posture` | 20 min |
| 17 | [Add an LLM provider](17-add-an-llm-provider.md) | Find the files, functions and tests to change for a new provider route, wire format or red-team target | 30 min |
| 18 | [Cut a release](18-cut-a-release.md) | Bump the versions, rehearse the chart, tag, and verify the signed binaries, images, chart and SDK as users do | 1 hour |
| 19 | [Write an ADR](19-write-an-adr.md) | Decide whether a change needs an ADR, then number, write, index, check and amend one | 15 min |
| 20 | [Add an alert channel](20-add-an-alert-channel.md) | Add a Discord channel test first, then watch a running store deliver an alert to a stand-in for Discord | 30 min |

## Before you start

Every guide runs locally. You need:

- Go 1.21 or later (the build fetches the pinned toolchain), `git`, `make` and
  `curl`.
- A clone of this repository. Run all commands from its root.
- The binaries, built once:

  ```sh
  make build
  go build -o bin/cigua-guard ./cmd/cigua-guard
  go build -o bin/mockllm ./hack/mockllm
  go build -o bin/mockmcp ./hack/mockmcp
  (cd plugins/coraza-detector && go build -o ../../bin/coraza-detector .)
  ```

  `make build` is enough for guides 1, 2, 6, 8, 11 and 15 to 21; it also builds `toy-detector` and `toy-extractor`, which guides 12 and 13 run. The others also use:
  - `cigua-guard`, the in-cluster guard, run locally (guides 3, 4, 7, 12 and 13);
  - `mockllm` and `mockmcp`, small stand-ins for an LLM API and an MCP
    server, so you need no API keys (guides 3, 4, 5, 9, 10 and 14);
  - `coraza-detector`, the OWASP Coraza + Core Rule Set detector plugin
    (guide 3).
- `jq` for guides 3, 4, 9, 11, 12, 13, 14 and 20, and [`uv`](https://docs.astral.sh/uv/) for guide 10.
- For guide 18 (a release): maintainer rights, `helm` and `cosign`. Its
  test runs only the local steps: the chart rehearsal and the facts it cites.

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

Ids, times, paths and hashes differ from run to run, and `...` or `…` marks
something left out or shortened, so your output will not match a block
character for character: the tests check the parts that stay the same.

## Update or add a guide

The Markdown files in this folder are the only source. The same files show
on GitHub and on the documentation site, so you never edit anything twice.

To change a guide:

1. Edit `docs/guides/NN-name.md`. On the site, the pencil icon at the top of
   each page opens this file on GitHub.
2. If you changed a command or its output, change the same step in
   `hack/docs/guides/NN-name.sh`, and run it:
   `bash hack/docs/guides/NN-name.sh`.
3. If an image shows output that changed, render it again from the
   repository root: `vhs hack/docs/guides/tapes/NN-name.tape`. Open the PNG
   and check it before you commit it. Every tape loads the look from
   `hack/demo/theme.tape` (the Palm canopy palette,
   [brand guide](../brand.md#recordings-and-charts)); a tape sets only its
   size and typing speed.
4. Preview the site with `make docs-serve` and open
   <http://127.0.0.1:8000>. Pages reload as you save.

To add a guide, also:

- copy the shape of an existing guide: the Time, You need and You'll learn
  box, numbered steps, a "You should see" block after each command, then
  Troubleshooting, What you learned and Next steps;
- add a test script `hack/docs/guides/NN-name.sh` that starts with
  `source "$(dirname "$0")/lib.sh"` and ends with `pass`;
- add the guide to its table above and to `nav` in
  [`mkdocs.yml`](../../mkdocs.yml).

## Publish

The site is built from `docs/` with MkDocs
([ADR-0034](../adr/0034-documentation-site.md)). You don't publish by hand.
On every pull request, the `docs` workflow builds the site with strict link
checks and runs `make docs-test`. When the change merges to `main`, the
workflow publishes the site to GitHub Pages, but only if both checks pass.

To build the site locally, as CI does, run `make docs-site`. The output goes
to `site/`, which git ignores.

## Reference

The guides show you how to do a task. For how each part works and every
option, see the reference docs:
[runtime guard](../runtime-guard.md) ·
[agent security](../agent-security.md) ·
[red teaming](../red-teaming.md) ·
[inventory and posture](../inventory-posture.md) ·
[how Cigua stays current](../threat-intel.md) ·
[console](../console.md) ·
[compliance](../compliance.md) ·
[search](../query.md) ·
[operations](../operations.md).
