package domain

import (
	"errors"
	"fmt"
	"time"
)

// AssetKind classifies AI assets for inventory and posture (AI-SPM).
type AssetKind string

const (
	AssetModel     AssetKind = "model"
	AssetEndpoint  AssetKind = "endpoint" // model-serving or LLM gateway endpoint
	AssetDataset   AssetKind = "dataset"
	AssetAgent     AssetKind = "agent"
	AssetMCPServer AssetKind = "mcp_server"
	AssetSkill     AssetKind = "skill"     // Agent Skills (AAIF) SKILL.md bundle
	AssetAgentsMD  AssetKind = "agents_md" // AGENTS.md (AAIF) instruction file
	AssetPrompt    AssetKind = "prompt"
	AssetPackage   AssetKind = "package" // AI framework or MCP package dependency (ecosystem, package, version)
)

// Asset is one discovered AI asset.
type Asset struct {
	ID         string
	Kind       AssetKind
	Name       string
	Location   string // path, URL, or k8s namespace/kind/name
	Digest     string
	Source     string // inventory source that found it
	Properties map[string]string
	Discovered time.Time
}

// UnreadInput counts the files of one kind that an inventory source found
// and did not read, although such a file can name an AI asset. An inventory
// with unread inputs is not complete.
type UnreadInput struct {
	Kind  string // plural, as a person reads it: "source code files"
	Files int
}

// TrustState is the lifecycle state of a skill (or other artifact) trust decision.
type TrustState string

const (
	TrustUnknown    TrustState = "unknown"
	TrustTrusted    TrustState = "trusted"
	TrustRevoked    TrustState = "revoked"
	TrustReevaluate TrustState = "reevaluate"
)

// TrustDecision records the trust lifecycle of one artifact digest.
type TrustDecision struct {
	Digest  string
	Name    string
	State   TrustState
	Reason  string
	Actor   string
	Time    time.Time
	History []TrustTransition
}

// TrustTransition is one audited state change.
type TrustTransition struct {
	From, To TrustState
	Reason   string
	Actor    string
	Time     time.Time
}

// ErrInvalidTransition is returned for transitions the lifecycle forbids.
var ErrInvalidTransition = errors.New("invalid trust transition")

// allowedTransitions encodes trust -> revoke -> re-evaluate -> trust.
var allowedTransitions = map[TrustState][]TrustState{
	TrustUnknown:    {TrustTrusted, TrustRevoked},
	TrustTrusted:    {TrustRevoked, TrustReevaluate},
	TrustRevoked:    {TrustReevaluate},
	TrustReevaluate: {TrustTrusted, TrustRevoked},
}

// Transition moves the decision to state `to`, recording history.
func (d *TrustDecision) Transition(to TrustState, reason, actor string, at time.Time) error {
	from := d.State
	if from == "" {
		from = TrustUnknown
	}
	ok := false
	for _, s := range allowedTransitions[from] {
		if s == to {
			ok = true
			break
		}
	}
	if !ok {
		return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, from, to)
	}
	d.History = append(d.History, TrustTransition{From: from, To: to, Reason: reason, Actor: actor, Time: at})
	d.State, d.Reason, d.Actor, d.Time = to, reason, actor, at
	return nil
}
