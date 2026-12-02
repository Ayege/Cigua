# ADR-0026: Rename the project to Cigua

- Status: Accepted
- Date: 2026-12-02

## Context

The project was developed as *Thureon*, from the Greek *thureos*, a
door-shaped shield. The maintainer chose a new name and identity:
- **Cigua**, after the *cigua palmera* (palmchat), the national bird of the
  Dominican Republic;
- a tropical, Caribbean color system that still reads as a serious security
  tool.

Palmchats build one shared nest in the royal palm, which mirrors Cigua's
mission: many AI security tools, one trusted home, one standard format. A
search found no existing software security project with the name. Nothing has
been published yet (pre-1.0, never pushed), so a full rename costs no users
anything.

## Decision

Rename everything at once, before the first public release:

| Area | Before | After |
|---|---|---|
| Product name | Thureon | Cigua |
| Go module | `github.com/thureon/thureon` | `github.com/ayege/cigua`. The repository is `github.com/Ayege/Cigua`, renamed from `Ayege/Thureon`; `github.com/cigua` belongs to an unrelated user |
| Binaries | `thureon`, `thureon-guard`, `thureon-operator`, `thureon-worker`, `thureon-broker` | `cigua`, `cigua-guard`, `cigua-operator`, `cigua-worker`, `cigua-broker` |
| Kubernetes API group | `thureon.dev` | `cigua.dev` (kind `ThureonPlugin` becomes `CiguaPlugin`) |
| Plugin contract | `thureon.plugin.v1` | `cigua.plugin.v1` |
| Detection ids | `TH-*` (e.g. `TH-PI-001`) | `CG-*` (e.g. `CG-PI-001`) |
| Environment variables, HTTP headers, metrics | `THUREON_*`, `x-thureon-*`, `thureon_*` | `CIGUA_*`, `x-cigua-*`, `cigua_*` |
| Rego packages, Helm chart, images | `thureon.*`, `deploy/helm/thureon`, `ghcr.io/thureon/*` | `cigua.*`, `deploy/helm/cigua`, `ghcr.io/ayege/*` |
| Python SDK | `thureon_sdk` | `cigua_sdk` |
| Logo and palette | Purple and cyan door-shield | Palmchat in a palm-and-turquoise shield; tropical palette ([brand guide](../brand.md)) |

Kept unchanged on purpose:
- **Dated history:** `docs/sessions/*` and `bench/reports/*` record what
  happened under the old name.
- **The design skill file `thureon.skill`:** it is an input to the project,
  and CLAUDE.md notes the rename.

The local folder name and the GitHub repository name are the maintainer's to
change.

## Consequences

- Breaking for anyone who used a pre-release build: CRDs, ids, environment
  variables, headers, metrics and the plugin contract all change. No
  conversion is offered, because nothing was published.
  `buf breaking` against `main` fails for this one change by design; the
  baseline moves to the renamed contract.
- Every generated artifact is regenerated under the new names: protobuf
  stubs, CRDs and deepcopy code.
- Recordings in `docs/assets` (`*.gif`, terminal PNGs) show the old CLI name
  until they are re-recorded.
