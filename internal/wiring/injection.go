package wiring

import (
	"log/slog"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// injectionNotes logs what a prompt-injection finding does under sn where the
// configuration does not say it (ADR-0088): that the user's prompt is trusted
// by default, and that a finding in untrusted content blocks because no loaded
// AgentPolicy can hold a call. A profile whose default action does not go
// beyond a flag has nothing to say.
func (g *Guard) injectionNotes(sn *snapshot) {
	trusts, restricts := false, false
	for _, p := range sn.profiles() {
		if p.DefaultAction > domain.ActionFlag {
			trusts = trusts || p.Injection.UserPrompts == ""
			restricts = restricts || p.Injection.Restricts()
		}
	}
	if trusts {
		slog.Warn("prompt-injection findings in the user's own prompt are only flagged: set spec.injection.userPrompts in the SecurityProfile, untrusted for an application that strangers use, trusted otherwise (ADR-0088)")
	}
	if !restricts {
		return
	}
	if g.opts.NoResponseInspection {
		blocksInjections("replies are not inspected (-no-response-inspection), so tool calls in them are not held")
		return
	}
	var gaps []string
	for _, p := range sn.policies {
		gap := app.HoldGap(p)
		if gap == "" {
			return
		}
		gaps = append(gaps, "AgentPolicy "+p.Name+" "+gap)
	}
	if len(gaps) == 0 {
		gaps = []string{"no AgentPolicy is loaded"}
	}
	blocksInjections(strings.Join(gaps, "; "))
}

func blocksInjections(why string) {
	slog.Warn("prompt-injection findings in untrusted content take the profile's default action: no tool call could be held instead (ADR-0088)", "why", why)
}

// profiles are the profiles sn applies: the default one, and one per route.
func (sn *snapshot) profiles() []domain.Profile {
	out := []domain.Profile{sn.def}
	for _, p := range sn.routeProfile {
		if !slices.ContainsFunc(out, func(o domain.Profile) bool { return o.Name == p.Name }) {
			out = append(out, p)
		}
	}
	return out
}
