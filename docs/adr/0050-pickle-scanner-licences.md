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
