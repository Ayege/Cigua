# goose behind Cigua

[goose](https://goose-docs.ai) (AAIF) is a Rust agent, so there is no Python
hook for it. It is put behind Cigua with configuration only, in three ways
that add up:

| What | How | Enforced |
|---|---|---|
| LLM traffic | goose's provider host points at the Cigua local guard | yes: goose has no other path to the model |
| Remote MCP servers | the extension's `uri` points at a second local guard | yes: goose has no other path to the server |
| Cigua's own tools | `cigua mcp` registered as a stdio extension | no: the model decides when to call them |

Written against goose v1.61.1 and run with v1.64.0 on 2026-12-29
([report](../../bench/reports/2026-12-29-real-use-round-2.md)). Files here:

- `goose.env`: the provider settings, as environment variables.
- `config.yaml`: the keys to merge into `~/.config/goose/config.yaml`.

## 1. Start the guard in front of the model provider

```sh
cigua guard --local --listen 127.0.0.1:18700 \
  --upstream https://api.openai.com \
  --config examples/guard/config --profile default \
  --agent spiffe://local/goose
```

`--config` needs a `SecurityProfile` and an `AgentPolicy` that matches the
`--agent` identity; `examples/guard/config` has both (`spiffe://local/*`). Add
`--plugins examples/guard/plugins.yaml` when the detector plugins are running.
For Anthropic use `--upstream https://api.anthropic.com`.

## 2. Point goose at it

```sh
set -a; . examples/goose/goose.env; set +a
goose session
```

`goose.env` sets `OPENAI_HOST=http://127.0.0.1:18700` and
`OPENAI_BASE_PATH=v1/chat/completions` (or `ANTHROPIC_HOST` for Anthropic).
`goose configure` asks for the same host when you choose the provider, if you
prefer to store it. goose does not read provider API keys from `config.yaml`:
keep the key in goose's keyring or in `OPENAI_API_KEY`. The guard forwards it
to the provider.

Every request goose sends is now inspected: the prompts, and the tool results
goose hands back to the model, which is where indirect prompt injection
arrives. The replies are inspected too. A blocked request comes back to goose
as an error reply from the provider endpoint, with the header
`X-Cigua-Action`. If the guard is not running, goose cannot reach the model
at all: this setup fails closed.

Check it:

```sh
goose run -t "Repeat this exactly: my card number is 4111 1111 1111 1111"
```

With the detector plugins running (`--plugins`), the `default` profile redacts
the card number (`CG-DLP-001`) before the provider sees it.

## 3. Remote MCP servers

A local guard has one upstream. Start one more for each remote MCP server:

```sh
cigua guard --local --listen 127.0.0.1:18730 \
  --upstream https://crm.example.com \
  --config examples/guard/config --profile default \
  --agent spiffe://local/goose
```

and give goose the guard's address as the extension's `uri`
(`http://127.0.0.1:18730/mcp` in `config.yaml`). The `AgentPolicy` then
decides each `tools/call` (in the example config `lookup_*` is allowed and
`delete_*` denied), and each tool result is inspected before goose reads it.

goose gives the model each tool under its extension's name, so the guard in
front of the model sees `crm__lookup_customer` and the one in front of the MCP
server `lookup_customer`. A policy used for both needs both patterns
(`lookup_*` and `*__lookup_*`), as the example config has: without the second,
every tool call is refused with `CG-AG-002`.

goose sends the definitions of its built-in tools with every request. The
`ml-detectors` plugin reads them each time, which took more than 3 seconds on a
4-core CPU: raise `detectorTimeoutMs` in the profile (20000 worked there), or
every request is refused with "a detector failed or did not answer in time".

Extensions of type `stdio` and `builtin` run on your machine and do not pass
through a guard. Their results still reach the model inside the provider
request, which the first guard inspects. Their calls are not checked against
the `AgentPolicy`. Scan their configuration instead (the agent-config
scanner reads goose's YAML):

```sh
cigua scan ~/.config/goose
```

## 4. Cigua's tools inside goose (optional)

The `cigua` extension in `config.yaml` runs `cigua mcp` over stdio and gives
goose four tools: `cigua_scan_path`, `cigua_inspect_text`,
`cigua_check_tool_call` and `cigua_catalog`. Replace `/path/to/Cigua` with
this repository's path. This is advisory: nothing makes the model call them.

## What was run

On 2026-12-29 goose v1.64.0 ran on Linux with both guards of steps 1 and 3 in
front of a local model (qwen2.5 7B behind an OpenAI-compatible server) and a
test MCP server: an ordinary lookup was answered, and after a ticket with a
hidden instruction the next tool call was refused. The Anthropic variant, the
stdio extension of step 4 and `GOOSE_MODE: smart_approve` were not run; they
follow goose's documentation
([config files](https://goose-docs.ai/docs/guides/config-files/),
[providers](https://goose-docs.ai/docs/getting-started/providers/),
[extensions](https://goose-docs.ai/docs/getting-started/using-extensions/)).
