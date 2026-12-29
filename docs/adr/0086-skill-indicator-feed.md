# ADR-0086: a signed feed of indicators for known malicious skills

- Status: Proposed (not built)
- Date: 2026-12-29
- Related: ADR-0011 (the threat-intel feed), ADR-0045 (signed policy
  bundles), ADR-0083 (approved tool locks), ADR-0085 (instructions read as
  orders), threat T133

## Context

The skill check goes by rules. Rules written from one campaign's samples did
not carry over to skills from the wild that were kept back: 61 of 110 are
caught ([report](../../bench/reports/2026-12-29-malskillbench-round-3.md)).

Three things were found when the public reports were read on 2026-12-29:

- **Wild malicious skills are mostly copies.** MalSkillBench's label file
  lists 703 wild skills, and its release holds 193 different ones. The
  campaign on skills.sh of December 2026 has about ten thousand skills made
  from templates (JFrog's two lists have 3,778 and 6,247 rows).
- **Addresses outlive campaigns.** The same address is named in write-ups
  of February and of June 2026.
- **No kept-up public list of malicious skills was found.** The registries
  answer for one skill at a time and publish no list.

Cigua's threat-intel feed (ADR-0011) carries package advisories from OSV and
registry name lists. It has nothing for a skill: no content digest, no
address, no publisher. It is fetched over HTTPS and is not signed.

## Decision (proposed)

1. **A second kind of threat data: indicators.** `domain.Indicator` with a
   kind (`skill-digest`, `file-digest`, `text-near`, `host`, `address`,
   `url`), a value, the campaign, the date first seen and the report it
   comes from. Ports `IndicatorSource` and `IndicatorStore` beside the
   advisory ports.
2. **Matched in the core, offline.** `app.MatchIndicators` reads a skill
   through the existing `ports.SkillSource` and the cached feed. The rules
   plugin stays without access to the cache.
3. **Signed.** `cigua intel sync --indicators` fetches one file and a DSSE
   envelope and verifies it with the code that verifies policy bundles
   (ADR-0045). An unsigned feed, or one that shrank sharply, is refused and
   the last good one is kept. Every scan prints the feed's date.
4. **Near copies without a new dependency.** A similarity hash over word
   shingles of the normalised text, written in `core/domain`. The Go
   libraries found (ssdeep, TLSH, simhash, MinHash, sdhash) have no
   foundation behind them, and most are not kept up; ssdeep needs 4 KiB of
   input, which most `SKILL.md` files do not have.
5. **Severity.** An exact digest, or an address a campaign has to itself, is
   critical. A near copy is high only when the matching part is a script or
   an install block, and medium otherwise, until its false alarms are
   measured: campaigns copy genuine skills and add a payload, so a near copy
   of a whole `SKILL.md` also matches the genuine one. A hash that matches a
   skill of the benign sets is taken out before the feed is signed.
6. **No publisher names** in the first version: an account named in a public
   feed can be wrong, or reused.

## What it does not do

It catches copies, and reuse of an address or a payload. It does not catch a
new campaign with new addresses; the rules do that, or nothing does. The two
are measured apart ([wild skill test](../../hack/eval/wildskills/PROTOCOL.md)).

## Prior art

Lists of known-bad packages are what OSV and OpenSSF's malicious-packages
publish, and Cigua already reads them. Similarity hashes are old: ssdeep
(Kornblum, 2006), TLSH (Oliver and others, 2013), simhash (Charikar, 2002),
MinHash (Broder, 1997). Grouping malicious packages by likeness is published
([Ohm and others](https://arxiv.org/abs/2011.02235),
[Zhou and others](https://arxiv.org/abs/2404.04991)). Nothing here is new;
what is not known to exist is a signed, offline list for agent skills.

## Consequences

- The project takes on a duty: someone gathers indicators, signs the feed
  and publishes it, on a schedule. Who signs, with what identity, and where
  it is hosted are open.
- **What may be passed on is a legal question.** Vendor write-ups carry no
  licence; MalSkillBench is for academic research use only; abuse.ch limits
  commercial use, which matters under the dual licence of ADR-0082.
  Datadog's dataset (Apache-2.0) and the lists under CC0 and MIT are the
  clear ones.
- A feature-map row, a detection id after `CG-SC-015`, and changes to
  `docs/threat-intel.md` and the threat model come with the build.
- No new dependency.

## Alternatives considered

- **More rules only.** Needed, and continued; they did not carry over to
  kept-back wild skills.
- **A model that reads the skill.** The opt-in judge (ADR-0077) stays a
  separate, paid step; Cigua ships no model of its own.
- **Asking a lookup service at scan time.** The scan is offline.
- **Comparing a skill's purpose with what it does** (the rest of roadmap
  B688; [CHABADA](https://doi.org/10.1145/2568225.2568276)). Published
  figures for skills say that most mismatches are honest ones, so it can
  rank and not gate; it follows once the wild test exists.
