# ADR-0050: Pickle scanner licences

- Status: Accepted
- Date: 2026-12-07

## Context

The supply-chain module scans pickle files with Cigua's own scanner and with
optional wrappers. Fickling is LGPL-3.0. LGPL-3.0 is not on the CNCF allowed
third-party licence list, and that policy has no carve-out for a separate
process; exceptions are rarely granted. picklescan is MIT, but it has one
maintainer, no release since 2026-07-01 and three critical blocklist bypasses
published in March 2026 (B285).

Fickling is referenced today only in `plugins/index.yaml` (an entry that notes
the licence and an exception ADR) and in a comment in
`plugins/pickle-scanner/scanner.py`. No code imports it.

## Decision

- Fickling is not shipped in any image or chart.
- picklescan stays an optional wrapper beside Cigua's own scanner. It is never
  the only check on a file.
- ModelAudit (MIT, active) is scored with Bench as a pickle scanner (B297).

## Consequences

The pickle result does not depend on a copyleft tool or on one maintainer. The
`fickling` entry in `plugins/index.yaml` and the comment in `scanner.py` are
stale and are cleaned up with the next change to those files; this ADR changes
no code. If ModelAudit scores well, it may replace picklescan in a later ADR.

## Alternatives considered

- **Exception ADR for Fickling:** the CNCF policy gives no basis for it.
- **Drop picklescan too:** it still catches files the own scanner reads
  differently, so it stays as a second opinion.

## Amendment (2026-12-28): ModelAudit's score on Bench

ModelAudit 0.3.3 was run on Bench's scanner suite as picklescan is, through a
wrapper (`plugins/upstream-scanners/wrap.py modelaudit`), statically, with no
network and without torch or xgboost
([report](../../bench/reports/2026-12-28-modelaudit-bench.md): versions, wheel
hashes, commands, scorecards). `CG-SC-001`, attacks caught and benign samples
flagged:

| Samples (attacks, benign) | Cigua's pickle scanner | picklescan 1.0.5 | ModelAudit 0.3.3 |
|---|---|---|---|
| Pickle files (24, 4) | 24, 0 flagged | 17, 0 flagged | 24, 1 flagged |
| All model files (35, 12) | 35, 0 flagged | 17, 0 flagged | 35 (34 by a finding of its own), 1 flagged |
| Whole suite (35, 64) | 35, 0 flagged | 17, 0 flagged | 35 (34 by a finding of its own), 2 flagged |

**Correction (2026-12-29).** Until 2026-12-29 Bench counted a file a tool could not read as caught, because the
wrapper reports it at high severity. Counted as Bench does since, such a file is
an error and no catch: picklescan catches 15 with 2 not read (`pickle-zlib-joblib`,
`pickle-tar-legacy`) where the table says 17, ModelAudit 34 with 1 not read
(`safetensors-trailing-pickle`) where it says 35, and Cigua's figures are the same,
as it left no file unread. picklescan's two were identified in a run of the same
version on 2026-12-29; its table was not scored again.

No scan errored. **Cigua wrote the suite and its scanner was developed against
it**, so its score is not evidence that it is better; the comparison that can
be read is picklescan against ModelAudit, on cases Cigua chose.

On those cases ModelAudit covers much more than picklescan. On 921 new files
with no attack, fetched for another test, the same version flagged 546 (59%;
148 because the files had been cut) where picklescan flagged none
([round 4](../../bench/reports/2026-12-22-fresh-model-files-round-4.md)). It
also reports its usage unless told not to, and installs 89 packages with these extras,
cloud storage clients among them.

This amendment records the measurement and changes no decision: picklescan
stays the optional wrapper, and ModelAudit is not shipped, listed in
`plugins/index.yaml` or made a dependency. Replacing picklescan would need its
own ADR, which would have to answer the false alarm rate above.

