# ADR-0095: Apache-2.0 again, with a NOTICE file for attribution

- Status: Accepted
- Date: 2026-12-30
- Supersedes: decisions 1 to 4 of
  [ADR-0082](0082-license-agpl-and-commercial-plan.md), and the
  commercial-license line of its decision 7

## Context

[ADR-0082](0082-license-agpl-and-commercial-plan.md) moved Cigua from
Apache-2.0 to AGPL-3.0 with a commercial license, so that nobody could put
it in a closed product without paying. Seven days later the owner asks for
something else: Cigua is to be open source without that condition again, and
whoever uses it must give credit.

- AGPL-3.0 is an open-source license, but many companies forbid it, which
  ADR-0082 listed as its cost. A scanner that is meant to be adopted in other
  people's CI pays that cost in full.
- No open-source license can require payment. What one can require is that
  the copyright notices and a notice file travel with every copy.
- The repository is still private and no version was published, so no copy
  under AGPL-3.0 exists outside it.
- One person holds the copyright, apart from automated dependency updates,
  and contributions were always licensed to the project under Apache-2.0.

## Decision

1. **License.** Cigua is published under the Apache License, version 2.0
   ([`LICENSE`](../../LICENSE)): the core, the binaries, the plugins, the
   chart, the console and the SDKs. `sdk/LICENSE` stays, because the SDKs are
   packaged apart from the rest.
2. **Attribution.** A [`NOTICE`](../../NOTICE) file at the root names Cigua
   and its author. Section 4 of the license obliges whoever distributes Cigua
   or a work derived from it to:
   - give recipients a copy of the license;
   - keep the copyright, patent, trademark and attribution notices of the
     source;
   - include a readable copy of the `NOTICE` file with the work;
   - mark the files they changed.

   Release archives carry `NOTICE` beside `LICENSE`.
3. **No commercial license.** Nothing is left for one to remove, so none is
   sold.
4. **Contributions.** Unchanged: Apache-2.0 and a sign-off (DCO).
5. **Unchanged from ADR-0082.** Cigua is not offered to a foundation, the
   maturity gate stays as [ADR-0001](0001-maturity-gate.md) states it, and
   the other four offerings of the
   [commercial plan](../strategy.md#commercial-plan) stand.

## Consequences

- Anyone may put Cigua in a closed product or host it for money, without
  paying and without publishing their changes. That is the outcome ADR-0082
  was written to prevent, and it is accepted here.
- Credit is owed where Cigua is distributed. A service that only runs Cigua
  for its users distributes nothing, so the license does not oblige it to
  name Cigua. No open-source license closes that gap for attribution alone.
- The license grants no right to the name Cigua or its logo (section 6), so
  a registered trademark is still what stops another product using the name.
- The license no longer stands in the way of a foundation. Applying to one
  is a separate decision, and decision 5 of ADR-0082 holds until it is taken.
- Statements in older ADRs that the core "stays Apache-2.0" are true again.
- A lawyer has not reviewed this decision.

## Alternatives considered

- **Stay on AGPL-3.0 with a commercial license.** It keeps closed products
  out, and keeps out the companies that forbid AGPL software. Rejected by the
  owner's request.
- **MIT or BSD-3-Clause.** They also require the copyright notice to be
  kept. They have no notice file, no rule to mark changed files and no patent
  grant, and Cigua's dependencies and SDKs are already Apache-2.0.
- **BSD-4-Clause (the advertising clause).** It requires credit in all
  advertising. It is not approved by the Open Source Initiative and cannot be
  combined with GPL code.
- **A Creative Commons attribution license (CC BY).** Creative Commons
  advises against its licenses for software.
- **An added "must show credit in the user interface" term.** Such a term on
  top of Apache-2.0 makes a license that is no longer open source.
