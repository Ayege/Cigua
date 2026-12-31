# Incident graph: made-up records

Four files of made-up records for `cigua correlate`, for its tests
(`cmd/cigua/correlate_test.go`) and for the guide
[Follow an incident from an asset](../../docs/guides/22-follow-an-incident.md).
Nothing here was measured on real traffic.

| File | What it is | Written as |
|---|---|---|
| `inventory.json` | Three assets: two agents and a skill | `cigua inventory --format json` |
| `findings.ocsf.jsonl` | Four findings: a posture finding that names an asset's id, a skill finding by location, two runtime findings | OCSF lines, as `cigua findings --format ocsf` |
| `decisions.jsonl` | Six decisions of two agents: inspections of tool results and the tool calls after them | JSON lines, as `cigua decisions --format json` |
| `approvals.json` | One pending approval with its hold detail | the reply of `GET /v1/approvals` |

The story:

- **support-agent**, in a session the gateway set (`s-4f2`), reads a ticket
  through `read_ticket`. The result is untrusted and raises `CG-PI-003`. The
  agent then calls `refund` on `billing` with an account the ticket supplied.
  Flow control holds the call, and the approval records where the `account`
  argument was first seen. These four records are one incident.
- **notes-agent**, in a session whose id the client chose (`abc`), has a
  `send_mail` call blocked after untrusted content. A blocked call records no
  sources, so the incident holds the call alone, and the session's other
  records, a critical finding among them, are listed as related and count for
  nothing.
- The approval holds a made-up account number as the argument value.
  `cigua correlate` never copies it, and the tests check that it is in no
  output.

```
cigua correlate --findings findings.ocsf.jsonl --decisions decisions.jsonl --approvals approvals.json --inventory inventory.json
```

Design: [ADR-0081](../../docs/adr/0081-correlation.md), amendment 1.
