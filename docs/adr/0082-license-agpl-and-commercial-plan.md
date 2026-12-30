# ADR-0082: AGPL-3.0 with a commercial license, no foundation, and the commercial plan

- Status: Superseded in part by [ADR-0095](0095-apache-license-with-attribution.md): decisions 1 to 4 (the license, the commercial license, the SDK exception, the terms of contributions) and the commercial-license line of decision 7 no longer hold. Decisions 5 and 6 and the rest of 7 stand.
- Date: 2026-12-23

## Context

Cigua was Apache-2.0 and aimed for the CNCF Sandbox
([ADR-0001](0001-maturity-gate.md), roadmap Phase 8). Its owner wants to earn
money from it, wants it to stay open source and free to self-host, and does
not want others to put it in a paid product without paying.

- Apache-2.0 lets anyone put Cigua in a closed product or host it for money.
- No open-source license can forbid selling. A copyleft license can require
  that whoever ships or hosts the software publishes their own source.
- The CNCF requires Apache-2.0 for a project's code and takes its trademark,
  so the owner could not sell commercial licenses afterwards.
- The repository is private and no version was ever published, so no copy
  under Apache-2.0 exists outside it.
- Every commit is by one author, apart from automated dependency updates, so
  one person holds the copyright and can change the license alone.

## Decision

1. **License.** Cigua is published under the GNU Affero General Public
   License, version 3 only (`AGPL-3.0-only`, [`LICENSE`](../../LICENSE)).
   - Running it, changed or unchanged, for yourself is free.
   - Whoever distributes Cigua or a work that contains it, or lets others
     use a changed version over a network, must offer the complete source of
     that work under AGPL-3.0.
2. **Commercial license.** The copyright holder sells a license without that
   condition to those who want Cigua in a product or service whose source
   they will not publish.
3. **SDKs.** `sdk/` stays Apache-2.0 (`sdk/LICENSE`), and so does the plugin
   that `cigua plugin new` generates. Client code and plugins need not be
   published. A program that calls Cigua over its API or command line is a
   separate work.
4. **Contributions.** Contributors license their work to the project under
   Apache-2.0 and sign off (DCO). That lets the owner publish it under
   AGPL-3.0 and sell it under commercial terms.
5. **No foundation.** The CNCF Sandbox application is dropped, with the goal
   of three maintainers from two organizations that served it. The owner
   decides the license, the trademark and commercial terms.
6. **Unchanged.** The dependency maturity gate stays as ADR-0001 states it:
   the core uses CNCF Graduated projects for their maturity, not for
   affiliation. Dependencies stay Apache-2.0, MIT or BSD, which AGPL-3.0 can
   include.
7. **Revenue.** The plan is in
   [strategy.md](../strategy.md#commercial-plan): a hosted service, team and
   compliance features, a detection feed, support and commercial licenses.
   Paid code lives in a private repository. Nothing in this repository today
   moves to a paid offering.

## Consequences

- A vendor cannot put Cigua in a closed product without a commercial
  license.
- Resale is not forbidden. A competitor that publishes all its changes may
  host Cigua and charge for it. Only a trademark stops it using the name, so
  the name Cigua needs a registered trademark.
- Some companies forbid AGPL software, so adoption will be lower than under
  Apache-2.0.
- Statements in older ADRs that Cigua or its core "stay Apache-2.0"
  (for example [ADR-0014](0014-multimodal-extraction.md)) are superseded by
  this one.
- A dependency under a license AGPL-3.0 cannot include (GPL-2.0-only, for
  example) cannot be added.
- Paid data and models must come from sources whose licenses allow
  commercial use. SkillTrustBench (CC BY-NC-SA) does not, and training on
  the outputs of a hosted model needs its provider's permission.
- A lawyer has not reviewed this decision.

## Alternatives considered

- **Stay Apache-2.0 and sell around it.** Widest adoption, and anyone may
  bundle Cigua in a closed product. Rejected for that reason.
- **Functional Source License (FSL-1.1-ALv2).** Forbids competing commercial
  use for two years per version. It is not open source, and being open
  source is a requirement.
- **Business Source License 1.1, Elastic License 2.0.** Not open source
  either.
- **GPL-3.0.** Does not cover use over a network, so a hosted service could
  keep its changes private.
- **Apache-2.0 with the Commons Clause.** Not open source, and the combined
  text is ambiguous about what "selling" covers.
