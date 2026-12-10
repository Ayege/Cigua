# ADR-0028: Findings and decisions store, and one query language

- Status: Accepted
- Date: 2026-12-02

## Context

Cigua sent findings to the bus or a SIEM and kept nothing it could query
itself. Individual decisions were not recorded at all, only counted in
Prometheus. Operators could not search, filter, count or export what Cigua
saw. The completion plan (M1) asks for this locally and in the cluster,
without a new dependency (maturity gate) and without holding sensitive
content (T150).

## Decision

1. **One query model in core.**
   - `domain.Query`, `domain.Filter` and `domain.View`.
   - The parser and evaluator in `core/app` (`FieldSet.Parse`, `Match`).
   - One field registry per record type (`app.FindingFields`,
     `app.DecisionFields`). It is the single source for parsing, store
     indexes, facets, API docs, CLI help and the default columns.
2. **One grammar** (see [query.md](../query.md)). Every surface accepts it:
   the CLI, the Scan API, saved views, and later the console and alert
   rules. Unknown fields are errors.
3. **One port:** `ports.RecordStore[T]` (`FindingStore`, `DecisionStore`),
   with `Put`, `Query` (page and cursor), `Facets`, `Get` and `Delete`.
4. **Default adapter: `adapters/outbound/findingstore`, stdlib only.**
   - **Layout:** append-only JSON-lines segments, one per hour of record
     time.
   - **Index:** in-memory postings per segment for the indexed fields.
     Indexed filters and facets are answered without reading records; other
     filters and free text read only the candidates.
   - **Crash safety:** a torn last line is truncated on open; a corrupt
     middle line is skipped and counted; a delete rewrites the segment and
     renames it over the old one.
   - **Readers:** `cigua findings --store` and `cigua decisions --store`
     open the store read-only (amended 2026-12-10, B398). The writer stays
     the only process that changes the files: a reader skips a torn last
     line instead of truncating it, since it may be a record the guard is
     writing, leaves retention to the writer, and cannot write or delete.
   - **Retention:** whole segments are dropped (default 30 days).
5. **Where it runs.**
   - **Local:** the guard writes directly (`-store-dir`).
   - **Cluster:** guards publish findings (OCSF) and decisions
     (`dev.cigua.decision.v1`) to the bus, and the `cigua-store` StatefulSet
     (the worker binary with `-store-dir`, one replica) stores and serves
     them.
   - **Large fleets:** the SIEM stays the scale path.
6. **Access.**
   - New read-only query keys (`CIGUA_QUERY_KEYS`) and approver keys can
     search.
   - Application keys cannot (T151).
   - Queries are bounded in terms, length and records read (T153).
   - Search is locked without keys beyond loopback.
7. **Saved views** live in `catalog/views.yaml` and are validated against
   the registries in a test.

## Consequences

- Operators can answer "what happened" without a SIEM, and exports feed
  SIEMs that are not on the bus.
- **Single writer:** one store replica. HA means a restart-tolerant volume
  plus the SIEM; a replicated store would be a new adapter behind the same
  port, subject to the maturity gate.
- **Memory and recovery:** postings are rebuilt on start (4.6 s for 1M
  findings on a laptop), and memory grows with the indexed values (about
  100 bytes per finding).
- **Stored layout:** the store keeps domain JSON. A rename of a domain field
  needs a migration, or waits out the retention.

## Alternatives considered

- **SQLite or Postgres:** good query engines, but not CNCF Graduated and not
  stdlib. Rejected for the core path; possible as an optional adapter.
- **OpenSearch or Loki:** not on the allowlist, and an extra service to run.
  The SIEM covers this need.
- **Prometheus only:** aggregates, not records.
