# ADR-0049: Encrypted reasoning items are bound to the agent, session and model

- Status: Accepted
- Date: 2026-12-07

## Context

Providers keep a reasoning model's hidden reasoning out of the reply. They
return it as an opaque, encrypted value that the client sends back in its
next request:

- **OpenAI Responses.** When `store` is false, or the organization uses Zero
  Data Retention, reasoning items in `output` "will include an
  `encrypted_content` property" that the client passes back in `input`, in
  their original order (developers.openai.com/api/docs/guides/reasoning,
  read 2026-12-07; the page shows no date).
- **Anthropic Messages.** Each `thinking` block carries a `signature`, "an
  encrypted copy of the full reasoning", and a safety-redacted part arrives
  as a `redacted_thinking` block whose `data` field is encrypted. Both must
  be passed back unchanged. In a stream, the signature arrives as one
  `signature_delta` just before `content_block_stop`, and "`signature`
  values are compatible across platforms"
  (platform.claude.com/docs/en/build-with-claude/thinking, read
  2026-12-07; the page shows no date).

Panfilov et al., "Stealing Reasoning Traces from Proprietary LLM APIs"
(arXiv:2608.09867, 2026-08-10), show that these values can be swapped
between sessions, users and models of one provider. A weaker model can be
made to decrypt and print a stronger model's reasoning. The authors also
use replayed blocks to hide prompt injections in agent transcripts. Among
their mitigations (§5.5) they propose binding a user or conversation
identifier into the envelope, and gateways that reject an envelope made by
another model version. Both are provider-side proposals. A deployment
cannot change the provider's envelope, but its gateway sees every value the
provider issues and every value a client sends back.

The hardening review asked whether Cigua should do this (question Q5,
research A38, [session record](../sessions/2026-12-04-hardening-review.md),
2026-12-04). On 2026-12-07 the maintainer decided to bind the items and
flag a mismatch (B208).

## Decision

1. **What is an item.** The guard reads three kinds of encrypted reasoning
   item, wherever the JSON object appears in a request or reply body:
   - `{"type": "reasoning", "encrypted_content": "..."}` (OpenAI
     Responses);
   - `{"type": "thinking", "signature": "..."}` (Anthropic);
   - `{"type": "redacted_thinking", "data": "..."}` (Anthropic).

   Only objects with a non-empty value count. An item's JSON quoted inside
   a string is text, not an item. Replies are read whole and streamed:
   Responses stream events carry each item whole, and Anthropic
   `signature_delta` fragments are joined per content block. Other
   platforms that serve the same Anthropic blocks in a JSON body are read
   the same way. The tests cover the OpenAI and Anthropic API shapes only.
2. **Issued means seen in a reply.** Each item of a reply the guard reads
   is recorded as issued to the request's agent identity, session
   (`X-Cigua-Session`) and model. The model is the one the request named.
   The reply's own `model` field is used only when the request named none.
   The model string a reply names need not be the one the request named
   (an alias and a dated snapshot are two strings; the wiring test's
   upstream answers a `gpt-5` request as `gpt-5-2026-08-07`), and the
   client names its own string again in the next request. The guard
   records a reply's items whatever its verdict, because a windowed stream
   may already have reached the client before the final pass.
3. **Only keyed hashes are kept.** The guard stores an HMAC-SHA256 of each
   item's kind and value, under a key drawn when the guard starts. It never
   stores, logs or reports the value. (The shared store keys them with the
   deployment's key instead, amendment 2.) A finding's reason names how many
   items there were and their kind.
4. **A request with an item the guard did not issue there is flagged.**
   Each item a request carries is looked up under its agent, session and
   model. An unknown item is reported as `CG-AG-009` ("Encrypted reasoning
   item not issued to this agent, session and model"). The catalog maps it
   to `LLM01:2025`, `LLM01:2026`, `ASI06` and ATLAS `AML.T0080.001`
   (Thread: content introduced into a chat thread to change behavior; ATLAS
   2026.11, 2026-11-27). The default action is `flag`. A known item is
   renewed: it lives for the TTL after its last use.
5. **Blocking is opt-in.** A SecurityProfile rule for `CG-AG-009` sets the
   action:
   - with no rule, the request is flagged;
   - `enabled: false` turns the check off;
   - `action: flag` or `allow` applies as given;
   - any stricter action (`redact`, `require_approval`, `block`) blocks the
     request.

   When the check cannot be made (a store error), the profile's action
   applies without a finding. A blocking profile therefore fails closed,
   and a flagging profile flags.
6. **State behind a port, per replica until ADR-0041.** The items sit
   behind `ports.ReasoningItemStore`. The memory adapter
   (`flowstore.ReasoningItems`) passes the `flowstoretest` contract and
   follows the rules of [ADR-0040](0040-flow-state-behind-ports.md):
   - it holds at most 200,000 item hashes per replica
     (`-reasoning-max-items`) and 4,096 per (agent, session, model);
   - an item lives 24 hours after its last use (`-reasoning-ttl`);
   - a full store records no new item and never evicts a live one. The
     reply goes through with a reason that says so, and a request that
     carries the unrecorded items gets `CG-AG-009`;
   - store errors count in
     `cigua_flow_store_errors_total{op="reasoning_record"|"reasoning_known"}`.

   A shared store ([ADR-0041](0041-shared-flow-state.md), proposed) will
   need a key shared by the deployment's replicas instead of one per
   process. (Built on 2026-12-11 with the deployment's key, amendment 2.)
7. **On by default.** `cigua-guard -reasoning-bind=false` turns it off.
   The Scan API's `POST /v1/scan/message` takes the request's `model` for a
   response scanned on its own, so SDK users bind items to the same model
   as the proxy does.

## Consequences

- An item replayed from another session, another agent identity or another
  model of the same provider is flagged, and blocked where the profile says
  so. This covers the swaps the paper describes, as long as the replayed
  value passes through the same guard deployment.
- **Per replica.** A restart, or a request that reaches another replica,
  does not know the items issued before. That is why the default is `flag`.
  Behind more than one replica, use the session-affine routing that flow
  state needs (`guard.flowRouting: session-affine`). Until ADR-0041, a
  blocking profile breaks a live conversation after a restart.
- **Legitimate moves are flagged too.** A client that starts a new session
  with an old history, or switches model mid-conversation, carries items
  issued elsewhere. The provider may accept the switch, but the guard
  cannot tell it from a replay. Teams that do this on purpose keep the
  default `flag`.
- **Sessionless traffic.** Without `X-Cigua-Session`, every task of an agent
  shares one key per model, so a replay between those tasks is not seen.
  ADR-0044 (proposed) gives sessions the agent cannot pick.
- **A windowed stream the guard ends early** records none of its items. The
  client may hold items from the events already released, and its next
  request that carries them is flagged.
- **Not covered:**
  - Gemini thought signatures and Bedrock Converse reasoning blocks were
    not read at first (B243); the amendment below adds them;
  - items the guard never saw (a client that talks to the provider
    directly);
  - replay within one (agent, session, model).

## Alternatives considered

- **Block by default.** Rejected while state is per replica. A restart or
  a missed reply would break every live conversation that uses reasoning.
- **Bind to the agent identity only.** Simpler, but it does not see a swap
  between two sessions of one agent, which is the paper's leaked-transcript
  case.
- **Hash the conversation into the key,** as the paper suggests for
  providers. The guard would have to choose which history counts. Clients
  trim and compact history, so the binding would break often. The provider
  is the right place for that.
- **Strip unknown items from the request.** Anthropic says the thinking
  blocks of the latest assistant message cannot be rearranged, edited or
  partly dropped (same Anthropic source), so stripping one would break the
  turn in a way the user cannot see. Flagging or blocking says what
  happened.

## Amendment (2026-12-10): Gemini and Bedrock Converse items (B243)

Decision 1 reads three more kinds of item, with the same binding, hashing
and actions:

- **Gemini generateContent:** a content part's `thoughtSignature`, "an
  opaque signature for the thought so it can be reused in subsequent
  requests" (Part, aistudio.google.com/api-reference, read 2026-12-10).
  Kind `gemini.part.thought_signature`. A streamed chunk carries its parts
  whole. A request is also read under the proto field name
  `thought_signature`, because a proto3 JSON parser accepts both names
  (protobuf.dev JSON mapping), so a replay cannot pass under the other
  spelling.
- **Bedrock Converse:** a `reasoningContent` content block, a union of
  `reasoningText` (`text` and `signature`, "a token that verifies that the
  reasoning text was generated by the model") and `redactedContent` ("the
  content in the reasoning that was encrypted by the model provider")
  (ReasoningContentBlock, docs.aws.amazon.com/bedrock/latest/APIReference,
  read 2026-12-10). Kinds `bedrock.converse.reasoning_text.signature` and
  `bedrock.converse.redacted_content`. ConverseStream sends a
  `ReasoningContentBlockDelta` (a union of `text`, `signature` and
  `redactedContent`) per `contentBlockIndex`; the guard joins the
  `signature` and the `redactedContent` fragments of each block, as it
  joins Anthropic `signature_delta` fragments, and does not read a delta
  on its own as an item.

The Converse kinds differ from the Anthropic ones even when a Claude model
on Bedrock issues them, so an item issued through Converse and sent back
through InvokeModel's Anthropic body is flagged. A client rarely switches
API in one conversation, and the default action is `flag`.

Not covered: Gemini's Interactions API (`thought` steps with a
`signature`), which is not a known route format; Gemini's OpenAI-compatible
endpoint, whose shape the Gemini page does not document (read 2026-12-10).

Tests: `TestReasoningItemsParsed` (Gemini history, reply and stream;
Converse history, reply and event stream with split fragments) and
`TestReasoningItemsGeminiAndConverse` (issued, known, flagged from another
session or model).

## Amendment 2 (2026-12-11): items in the shared store (B227)

Decisions 3 and 6 kept the items per replica under a key drawn at start,
so a restart or another replica read every live item as unknown, and a
blocking profile needed session affinity. With `-flow-store=jetstream`
([ADR-0041](0041-shared-flow-state.md)) the items now live in a fifth
bucket, `<bucket>-reasoning`, that every replica reads:

1. **The deployment's key.** The store keys every hash, its key names and
   a MAC per record with the deployment's HMAC key (`current`, and
   `previous` while rotating), as it does for flow state. The core then
   hashes with no key of its own, so two replicas and a restarted guard
   compute the same hash for an item. During a rotation an item under the
   previous key is still known, and its next use records it under the
   current key. With the memory store the key is still drawn at start.
2. **One record per (agent, session, model).** Key
   `i.<mac(k, reasoning, agent, session, model)>` holds the keyed item
   hashes, sorted, each with its own expiry, a write counter and a MAC.
   Every write is compare-and-swap, so items recorded through two replicas
   at once union. The per-key bound (4,096) is checked in that record; a
   record must fit the server's message size, which caps the per-key bound
   too (about 43,000 at NATS's default 1 MiB).
3. **A counted index for the store-wide bound.** A2A bindings and plans
   bound their totals with a lease per entry in index keys of up to 512.
   A lease per item hash would cost one index write per item and 391 index
   keys for the default 200,000. Instead, index key `c.<shard>` holds one
   entry per (agent, session, model): how many live hashes it holds and
   until when. A record reserves its new hashes there before it writes the
   item record, so the index never counts fewer than the record holds.
   Each shard holds its share of `-reasoning-max-items`, and there are as
   many shards as leave each share at least the per-key bound (48 for the
   defaults), so one conversation can reach its own bound in any shard. A
   live entry never shrinks: a key keeps its largest count until its last
   item expires. That over-counts a conversation whose client dropped
   items from its history, and it never under-counts, even when two
   replicas race on one record. A full shard records no new item, as a
   full memory store does.
4. **Loss and forgery.** A record that NATS lost while it should be live,
   or one that does not verify, makes `Known` fail (`ErrStateLost`,
   `ErrTampered`), so the check cannot be made and decision 5 applies: a
   blocking profile fails closed, a flagging one flags. Recording goes on
   over a lost record, as for flow state.
5. **Same bounds on every replica.** The bucket's TTL is `-reasoning-ttl`
   plus two slacks, and the index is sized by `-reasoning-max-items`, so
   every replica must run with the same values (the guard refuses zero or
   negative ones). With `-reasoning-bind=false` the bucket is not created.

The Consequences above that follow from per-replica state (a restart or
another replica flags live conversations; blocking needs affinity) now hold
for the memory store only. Cost: a request that carries items reads their
record, then renews them with a read and a write of the record and of its
index entry; a reply with new items does the same.

Tests: `TestReasoningItemsContract` (jetstream, the `flowstoretest`
contract), `TestReasoningItemsShared` (two replicas record at once, a
restarted replica knows every item), `TestReasoningBoundAcrossReplicas`,
`TestReasoningKeyReachesItsBound`, `TestReasoningKeyRotation`,
`TestMissingRecordFailsClosed/lost_reasoning_items`,
`TestStoredDataIsKeyed`, `TestBucketConfig`, and
`TestReasoningItemsSharedAcrossGuards` (two guards on one shared store:
an item one issued passes on the other; with per-process keys it was
flagged).

## Amendment 3 (2026-12-17): a bound per agent identity (B534)

Decisions 6 and 3 of amendment 2 bound the items store-wide and per
(agent, session, model), so one agent identity with many sessions or models
could fill the store, and under a blocking profile the other agents' new
conversations were flagged until the items expired (T262). Both stores now
also bound the live items of one agent identity over all its sessions and
models:

1. **A third bound, `-reasoning-max-per-agent`.** Default 20,000 (a tenth
   of the default store, so ten identities fill it, not one). The port's
   `ReasoningItemLimits` gains `PerAgent`; a hash past it is refused with
   `ports.ErrLimit`, as the per-key bound is, and the use case reports it
   as `ErrReasoningKeyFull` (its message names both). Order of the checks:
   per key, per agent, store-wide. A zero or negative value is refused, and
   with `-flow-store=jetstream` every replica must use the same value.
   A renewal of a live hash is never refused, and nothing live is evicted.
2. **A per-agent counted index.** The memory store keeps a count per agent
   next to its total. The JetStream store keeps key
   `g.<mac(k, reasoning-agent, agent)>`, the counted index of decision 3 in
   one key per agent: an entry per (agent, session, model) with its count
   of live hashes and until when, summed over the agent. It is updated by
   compare-and-swap before the store-wide index, so two replicas racing
   cannot both pass the bound (`TestReasoningAgentBoundRaces`). Like the
   store-wide index it over-counts and never under-counts: an entry never
   shrinks while live, and one the store-wide bound then cut stays at the
   larger count until it expires.
3. **Renewal slack.** One key takes every conversation of an agent, so its
   entries are written ttl/40 past what is needed and rewritten once per
   slack, not on every record. An agent's items count for up to that slack
   (36 minutes at 24h) past their expiry.
4. **The record fits the message.** The index holds an entry per
   conversation (20 bytes); a bound past what fits the server's message
   size (about 52,000 at 1 MiB) is held to it.
5. **Rotation.** The key's name depends on the HMAC key, so during a key
   rotation grace window an agent's count restarts under the new key and
   may reach the bound again, up to twice it until the old entries expire.

Upgrade: an agent that keeps more than 20,000 live items (24h after the last
use) now has its new items refused and its requests flagged `CG-AG-009`;
raise `-reasoning-max-per-agent` for it. The chart does not pass the
reasoning flags, so its deployments use the default.

## Amendment (2026-12-17): Gemini's OpenAI-compatible endpoint (B477)

On the Chat Completions endpoint the signature travels "on each `tool_calls`
entry at `extra_content.google.thought_signature`", in a reply and in the
assistant message a request sends back (Chat Completions examples,
docs.cloud.google.com/gemini-enterprise-agent-platform/models/thinking/
thought-signatures, read 2026-12-17; ai.google.dev/gemini-api/docs/openai
says only that Gemini 3 supports thought signatures there). It is kind
`gemini.part.thought_signature`, the same item as the native shape, bound,
hashed and flagged the same way (CG-AG-009), in a reply, a stream delta and a
request. The walk reads `thought_signature` at any depth, so no new path
was needed and the change added no code: tests pin the three shapes and
that the reply's signature is known in its session and flagged in another
session or for another model. Only a string binds: a tool schema that names
a property `thought_signature` is not an item.

The path was read from that one page, through a fetch summary, and has not
been checked against a live call. The page says nothing of streaming on this
endpoint: a signature is taken whole from each delta, as on the native
stream, and one split across deltas would be flagged, not let through.

Audit (2026-12-18): "any depth" also read tool data, which a third party
can write. A fetched page returned in a Gemini `functionResponse`, an MCP
server's tool schema in `tools`, or arguments an injection had the model
write, holding a string at `thoughtSignature`, `encrypted_content` under
`"type": "reasoning"` or `reasoningContent`, was read as an item: on a
request it got `CG-AG-009` on every later request of the conversation,
blocked under a blocking profile; on a reply it bound the value. The walk
no longer enters tool arguments (`functionCall`, `toolUse`, a `tool_use`
input), tool results (`functionResponse`, `toolResult`, the content or
output of a result block or a `tool` message), tool definitions (`tools`,
`functions`, `toolConfig`) or retrieved `documents`, for every provider
shape. Items beside that data, such as a part's `thoughtSignature` next to
its `functionCall`, are read as before.
