#!/usr/bin/env bash
# Tests docs/guides/17-add-an-llm-provider.md. The guide is a map of the
# code, so this runs its step 1: the tests it tells a contributor to
# extend. Each test the guide names must still exist and pass; a renamed
# test makes `go test -run` match nothing and fails here, so the guide is
# updated with the code.
source "$(dirname "$0")/lib.sh"

MD=docs/guides/17-add-an-llm-provider.md

step "1. run the tests you will extend"
RUN="$(sed -n "s/^go test -v -run '\([^']*\)'.*/\1/p" "$MD")"
[ -n "$RUN" ] || fail "no go test -run line in the guide"
run_expect 0 go test -v -run "$RUN" ./adapters/inbound/guard/ ./adapters/outbound/targets/ ./catalog/ ./cmd/cigua/
for t in $(tr -d '^$()' <<<"$RUN" | tr '|' ' '); do
  contains "--- PASS: $t "
done
contains "ok  	github.com/ayege/cigua/cmd/cigua"

step "the code paths the guide cites"
G=adapters/inbound/guard
cites catalog/providers.go "func ParseProviders("
cites catalog/providers.go "ProviderFormats = map"
cites catalog/providers.go "providerRedteam = map"
cites $G/providers.go "func routeFormat("
cites $G/providers.go "func normPath("
cites $G/providers.go "func modelFromPath("
cites $G/protocol.go "func parseDoc("
cites $G/protocol.go "var resultKeys = map"
cites $G/protocol.go "var resultTypes = map"
cites $G/protocol.go "var callTypes = map"
cites $G/protocol.go "var structuralKeys = map"
cites $G/protocol.go "func usageOf("
cites $G/protocol.go "func mediaContext("
cites $G/protocol.go "func parseStream("
cites $G/guard.go "func blockReply("
cites $G/conversation.go "func conversationOf("
cites $G/stream.go "func (e *Engine) NewStream("
cites $G/stream.go "func streamFramer("
cites $G/credentials.go "var agentCredentialHeaders = "
cites $G/fuzz_test.go "var fuzzSeeds = "
cites core/ports/ports.go "type TargetAdapter interface"
cites adapters/outbound/targets/targets.go "func (o Options) post("
cites adapters/outbound/targets/targets.go "func (o Options) refusal("
cites adapters/outbound/targets/targets.go "func policyBlock("
cites adapters/outbound/targets/targets.go "func (t OpenAIChat) sendTo("
cites cmd/cigua/wire_redteam.go "func (t *targetFlags) build("
cites cmd/cigua/wire_redteam.go "var targetBuilders = "
cites cmd/cigua/redteam_targets_test.go "func TestCampaignAPIsAreTheCLIAPIs("
cites api/v1alpha1/types.go 'API string `json:"api,omitempty"`'
cites hack/bench/guard_corpus.py "bench/datasets/guard/"

pass
