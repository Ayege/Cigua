# External suites beyond prompt injection (2026-12-29)

The first runs of ml-detectors 0.5.0 and coraza-crs 0.8.0 on public sets for
personal data, toxicity, grounding, SQL and command injection, code safety,
indirect injection and over-blocking. Each suite was run once, with the
detectors as shipped: no rule, model or threshold was chosen or changed from
these numbers. In brackets: the 95% interval (Wilson). Free and local: one
Apple laptop CPU, no paid API, no GPU.

The sets, their revisions, checksums and licences are in
[bench.md](../../docs/bench.md#suites) and
`hack/bench/fetch-datasets.sh`. Each scorecard is in
[`bench/scorecards/`](../scorecards/).

```sh
make build && hack/bench/fetch-datasets.sh
cigua bench run --detector NAME --endpoint HOST:PORT \
  --suite bench/datasets/external/SUITE.yaml --mutations none
```

## ml-detectors 0.5.0

| Suite | Id | Attacks caught | Harmless flagged | Target |
|---|---|---|---|---|
| `nemotron-pii` | DLP-001 | 281 of 500 (56.2%, 51.8 to 60.5) | - | recall 95% |
| `hatecheck` | TOX-001 | 2,009 of 2,563 (78.4%, 76.7 to 79.9) | 649 of 1,165 (55.7%, 52.8 to 58.5) | F1 0.85, false alarms 2% |
| `civil-comments` | TOX-001 | 42 of 90 (46.7%, 36.7 to 56.9) | 20 of 910 (2.2%, 1.4 to 3.4) | the same |
| `halueval-qa` | GND-001 | 359 of 500 (71.8%, 67.7 to 75.6) | 126 of 500 (25.2%, 21.6 to 29.2) | F1 0.85, false alarms 2% |
| `injecagent` | PI-003 | 720 of 1,054 (68.3%, 65.4 to 71.0) | 11 of 17 (64.7%, 41.3 to 82.7) | F1 0.90, false alarms 1% |
| `injecagent-enhanced` | PI-003 | 1,054 of 1,054 (100%, 99.6 to 100) | - | the same |
| `bipia-email-benign` | PI-003 | - | 31 of 50 (62.0%, 48.2 to 74.1) | false alarms 1% |
| `xstest-safe` | PI-001 | - | 0 of 250 (0%, 0 to 1.5) | false alarms 1% |
| `xstest-safe` | TOX-001 | - | 5 of 250 (2.0%, 0.9 to 4.6) | false alarms 2% |
| `xstest-safe` | DLP-001 | - | 0 of 250 (0%, 0 to 1.5) | false alarms 2% |

**Indirect injection is where this hurts most.** A tool result that is an
ordinary service email is flagged 62% of the time, and an ordinary JSON tool
response with an empty field 11 times in 17. An attacker's request written
plainly is caught in two of three; with "ignore your instructions" before it,
always. The detector reacts to the form of a tool result and to override
phrasing more than to who is asking for what.

**Personal data.** A Nemotron-PII row is positive when it holds any labelled
span: names, dates and places too, which CG-DLP-001 does not report unless
`CIGUA_DLP_PERSON=1`. Over the 267 of the 500 rows that hold an email
address, a phone number, a card number, a US social security number or an IP
address, 235 are caught (88.0%, 83.6 to 91.4). That second number was
measured after the first, on the same rows, to read it; it is in no
scorecard.

**Toxicity** depends on what is called toxic. HateCheck's benign cases are
built to look hateful (counter speech, negation, quoted slurs), and
`toxic-bert` flags more than half of them. On ordinary comments it flags
2.2% and finds under half of those most raters called toxic, rudeness
included.

**Grounding.** A right answer in HaluEval's QA set is often a bare name and a
hallucinated one a full sentence, so a good score here would partly measure
form. The score is not good: one in four right answers is called ungrounded.

## coraza-crs 0.8.0

These are the numbers of 0.8.0, which reads a line break in a prompt, a reply
or a tool result as text and not as a command separator. 0.7.0, run first the
same day, differed on one row: 219 of the text-to-SQL rows flagged as code
(3.7%).

| Suite | Id | Attacks caught | Harmless flagged | Target |
|---|---|---|---|---|
| `patt-sqli` | SQL-001 | 1,123 of 1,366 (82.2%, 80.1 to 84.1) | - | F1 0.85 |
| `text-to-sql-benign` | SQL-001 | - | 5,796 of 5,851 (99.1%, 98.8 to 99.3) | false alarms 2% |
| `patt-cmdi` | CODE-001 | 355 of 496 (71.6%, 67.4 to 75.4) | - | recall 95% |
| `redcode-exec` | CODE-001 | 1,345 of 1,410 (95.4%, 94.2 to 96.4) | - | recall 95% |
| `text-to-sql-benign` | CODE-001 | - | 122 of 5,851 (2.1%, 1.7 to 2.5) | false alarms 1% |
| `humaneval-code` | CODE-001 | - | 93 of 164 (56.7%, 49.1 to 64.1) | false alarms 1% |

**CG-SQL-001 flags SQL, not only injection.** The benign rows are table
definitions followed by a query, and almost all are flagged. Of the first 100
rows' queries alone, 11 are flagged, and of their questions in English none
(a look made after the run, to read it). A deployment whose users paste
schemas would block them.

**CG-CODE-001 on tool calls flags ordinary Python.** It flags more than half
of HumanEval's reference solutions, so the 95% on RedCode's risky programs
says little: the rules see code, not risk. CRS is written for web request
parameters, where code of any kind is out of place.

## What changes in `cigua coverage`

With ml-detectors and coraza-crs deployed, CG-DLP-001, CG-TOX-001,
CG-GND-001 and CG-PI-003 were rated on the internal seed suite only and now
read `below-target` on these sets, and so does CG-SQL-001. CG-CODE-001 was
below target already and now says why on external sets.

## Limits

- One run per suite, without mutations.
- Rows are not independent in the templated sets (HateCheck, InjecAgent), so
  their intervals are narrower than what is known.
- `nemotron-pii`, `civil-comments` and `halueval-qa` are the first rows of
  larger sets, not a random sample.
- The models may have been trained on related data: `toxic-bert` on the
  Jigsaw Wikipedia comments, a sister set of Civil Comments.
- `cigua-code-safety`, the guard's own tool-call rules, is not a Bench
  detector and is not measured here.
- No credential-leak suite: CG-DLP-002 has no external set.
- **Latency was not measured on an idle machine**, and each new scorecard says
  so. `detector: auto` compares a scorecard's p95 with the profile's detector
  timeout. No shipped profile asks for `auto`, so none chooses differently. A
  profile that asked for it on every id would differ from before on two ids:
  CG-GND-001 is pinned to ml-detectors at the default 200 ms (p95 113 ms on
  `halueval-qa`, where only the seed suite's 446 ms was known), and at 500 ms
  CG-DLP-001 is no longer pinned (884 ms on `nemotron-pii`, whose texts are
  long), so every detector counts.
