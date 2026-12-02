# Vendored OSCAL schema

`oscal_assessment-results_schema.json` is the NIST OSCAL **1.1.3**
assessment-results JSON Schema, downloaded once from the official release
(<https://github.com/usnistgov/OSCAL/releases/tag/v1.1.3>). It is vendored so
validation never fetches anything (ADR-0021). The version is pinned in
`contracts/VERSIONS`.

| File | SHA-256 |
|---|---|
| `oscal_assessment-results_schema.json` | `d9e34757f0c12aff61f52b821f0b8f83ba0ba75b3a149a202b08ba82f82bc4c3` |

`hack/compliance/validate_oscal.py` checks this digest before validating, and
the Go test `adapters/present/oscal` checks it too. To upgrade: download the
new release asset, update the digest in all three places and `OSCAL=` in
`contracts/VERSIONS`, and record the change in `CHANGELOG.md`.
