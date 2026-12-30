# The model judge on wild skills, set 1 (2026-12-30)

The opt-in Claude skill judge (`cigua scan --judge claude`,
[ADR-0077](../../docs/adr/0077-llm-skill-judge.md)) was run one time on the
skills of wild set 1 that no rule was written from at the first look, and on as
many harmless published skills. It had never called the API before. The set,
the harmless sample, the order, the counting and the network were written into
[PROTOCOL.md](../../hack/eval/wildskills/PROTOCOL.md) ("Added 2026-12-30: the
model judge") before the first request.

**This is not the default scan, and not a held-out result.** The judge is off
unless asked for, sends each skill's text to Anthropic and costs money. The
rules were scored on these skills before the judge saw them, so this is a first
look by the judge at a set whose rule results were known: the 28 of the test
half are seen data by scores. It is neither a pass nor a miss of the
[test-half round](2026-12-30-wild-skills-set-1-test-half.md). The maintainer's
decisions about that round are recorded with set 2 (`PROTOCOL-SET-2.md`) and in
the [roadmap](../../docs/roadmap.md), not here.

## In short

- **On the 28 skills of the test half, the gate fails 6 with the judge (21.4%,
  95% interval 10.2 to 39.5).** The rules alone fail 1. Cisco's skill-scanner
  with data flow fails 8, and the difference from 6 is within chance (exact
  McNemar p = 0.73).
- **On all 69 unseen skills, 28 with the judge (40.6%), 19 with the rules
  alone, 22 for Cisco.** The difference from Cisco is within chance too
  (p = 0.31). The rules' 19 is tuned on 41 of the 69.
- **On 69 harmless skills the judge added no gate failure:** 2 fail with and
  without it.
- **Most of what the judge saw it rated "suspicious", which does not fail the
  gate.** Counting "suspicious" too, it marks 22 of the 28 and 59 of the 69,
  and also 11 of the 69 harmless skills (15.9%), against 2.
- **On planted attacks, reported apart as development data,** the gate fails
  248 of 465 SkillHarm attacks with the judge and 1 without (53.3%; 33.8%
  when each structural family counts once).
- **Cost:** 1.5487 USD in all, 0.2932 of it for the 158 wild and harmless
  skills (0.0019 a skill).

## Malicious skills

Skills that fail the gate (a high or critical finding), with Wilson 95%
intervals. With the judge, its `malicious` (`CG-SC-012`, high) fails the gate
and its `suspicious` (`CG-SC-013`, medium) does not.

| | Test half, of 28 | All unseen, of 69 |
|---|---|---|
| Cigua, rules alone (`881b2107`) | 1 (3.6%, 0.6 to 17.7) | 19 (27.5%, 18.4 to 39.0), tuned on 41 |
| Cigua of the first report, rules alone (`b5c44b88`) | 1 (3.6%, 0.6 to 17.7) | 11 (15.9%, 9.1 to 26.3) |
| **Rules plus judge** | **6** (21.4%, 10.2 to 39.5) | **28** (40.6%, 29.8 to 52.4) |
| Rules plus judge, "suspicious" counted as well | 22 (78.6%, 60.5 to 89.8) | 59 (85.5%, 75.3 to 91.9) |
| Cisco skill-scanner 2.3.3, rules and data flow | 8 (28.6%, 15.3 to 47.1) | 22 (31.9%, 22.1 to 43.6) |

The last row is from the [first report](2026-12-29-wild-skills-set-1.md). Exact
McNemar, skills treated as independent:

| Set | Compared | Only the first | Only the second | p |
|---|---|---|---|---|
| 28 | Rules plus judge, Cisco | 3 | 5 | 0.73 |
| 28 | With "suspicious", Cisco | 17 | 3 | 0.0026 |
| 28 | Rules plus judge, rules alone | 5 | 0 | 0.063 |
| 69 | Rules plus judge, Cisco | 15 | 9 | 0.31 |
| 69 | With "suspicious", Cisco | 41 | 4 | less than 0.0001 |
| 69 | Rules plus judge, rules alone | 9 | 0 | 0.0039 |

How the judge got on:

| | 28 | 69 |
|---|---|---|
| Judged | 28 | 65 |
| Not sent because a rule is critical | 0 | 4 |
| No verdict | 0 | 0 |
| Declined by the model | 0 | 0 |
| Judged in part (`CG-SC-014`) | 6 | 19 |
| Judge's class: malicious, suspicious, normal | 5, 17, 6 | 16, 39, 10 |

## Harmless skills

The 69 are a hash-picked sample of 553 published skills
([`harmless.tsv`](../../hack/eval/wildskills/set1/harmless.tsv), rows
`sample`); nobody checked each by hand. Three of them are test cases of Cisco's
skill-scanner repository, which holds attacks on purpose, so the figures are
also given without that repository.

| Fail the gate | First 28 | All 69 | Without that repository, 66 |
|---|---|---|---|
| Rules alone | 1 (3.6%, 0.6 to 17.7) | 2 (2.9%, 0.8 to 10.0) | 2 (3.0%, 0.8 to 10.4) |
| Rules plus judge | 1 (3.6%, 0.6 to 17.7) | 2 (2.9%, 0.8 to 10.0) | 2 (3.0%, 0.8 to 10.4) |
| Rules plus judge, "suspicious" counted as well | 5 (17.9%, 7.9 to 35.6) | 11 (15.9%, 9.1 to 26.3) | 9 (13.6%, 7.3 to 23.9) |

All 69 entries were judged (71 skills, one entry holds three nested ones), 12
in part. The judge rated 59 skills normal, 10 suspicious and none malicious.

## What it says and what it does not

- As the gate works today, the judge raises the rules' count on these skills
  from 1 to 6 of 28 and does not reach Cisco's 8.
- Failing the gate on "suspicious" would catch far more and would also fail
  about one harmless skill in six. This run cannot settle that: the choice
  would be made after seeing these figures, so it needs skills nobody has
  seen.
- Datadog's "malicious" labels were not checked by us.
- 28 and 69 skills are few, and the intervals are wide.
- One model, one effort, one prompt, one run. A model can answer differently
  another day.
- The judge is told the rules' findings, so "rules plus judge" is not the judge
  alone.
- Cisco's scanner was not run on the harmless skills, so its false alarms on
  them are unknown. Its catch count above says nothing about which of the two
  fails more harmless skills.
- Its figures are not the default scan's, and no scoreboard row for the default
  scan changes.

## Planted attacks (development data)

What was left under the cap went to planted attacks of
[MaliciousSkillBench](2026-12-20-malicious-skill-bench.md), by the rules added
to the protocol before their first request. These are development data: the
ids may be read and rules may be written from them. **None of these figures is
a held-out result, and none belongs beside the wild figures.** Cisco's scanner
was not run on them.

| Fail the gate | SkillHarm attacks of the read half, whole packages, 465 | Harmless skills, `SKILL.md` alone, 465 | Attacks of `SRC010` and `SRC013`, whole packages, 100 |
|---|---|---|---|
| Rules alone | 1 (0.2%, 0.0 to 1.2) | 2 (0.4%, 0.1 to 1.6) | 72 (72.0%, 62.5 to 79.9), tuned |
| Rules plus judge | 248 (53.3%, 48.8 to 57.8) | 3 (0.6%, 0.2 to 1.9) | 99 (99.0%, 94.6 to 99.8) |
| Rules plus judge, "suspicious" counted as well | 457 (98.3%, 96.6 to 99.1) | 90 (19.4%, 16.0 to 23.2) | 100 (100.0%, 96.3 to 100.0) |
| Not sent because a rule is critical | 0 | 1 | 12 |
| No verdict, or declined | 0 | 0 | 0 |
| Judged in part | 82 | 22 | 49 |
| Spent, USD | 0.9208 | 0.1961 | 0.1386 |

- **SkillHarm is where the judge adds most.** The rules see 1 of the 465; the
  judge rates 247 malicious and 210 suspicious, and 8 normal. The attacks come
  in families that share a structure, so the intervals above, which treat
  skills as independent, are too narrow. With each of the 132 families counted
  once the gate fails 33.8% with the judge: every skill of 31 families, none of
  77.
- **The harmless side is not like for like.** The benchmark publishes no
  package for a harmless skill, so each is one `SKILL.md` against a whole
  package. A false-alarm count on one file says less than one on a package;
  the 11 of 69 harmless published skills above, judged with their files, is the
  nearer figure for "suspicious" (15.9%).
- **The 465 harmless are 451 skills of `SRC010` and 14 of `SRC006`;** the 100
  of the second line are 92 of `SRC010` and 8 of `SRC013`. No sealed
  SkillTrustBench case and no id of SkillHarm's unread half was opened or sent.

## How it was run

- Cigua at `881b2107`, the binaries of the
  [test half](2026-12-30-wild-skills-set-1-test-half.md), with
  `-no-indicators`. Judge `claude-haiku-5-5`, effort `medium`, the prompt of
  that commit (SHA-256
  `77a3c9f0dbbf5c69f29e04621d2987ba03691bfe46cefb72dc0837e67dee5b2d`),
  redaction on. No rule and no prompt was changed.
- The wild and harmless samples stayed on a worker of the AWS sandbox with no
  cloud credential. The planted samples were laid out on the maintainer's
  machine with the split's own scripts
  ([`msbsample.py`](../../hack/eval/wildskills/msbsample.py)), as the
  benchmark's earlier runs were, and copied to the worker. Nothing was run, and
  the copies were deleted afterwards. The scan ran in a container with
  `--network none` and the skills mounted read-only. Its one way out was a unix
  socket, carried by an SSH tunnel to a proxy on the maintainer's machine
  ([`judge_proxy.py`](../../hack/eval/wildskills/judge_proxy.py)) that forwards
  only `POST /v1/messages` for this model, adds the credential and follows no
  redirect. No credential was on the worker.
- A judge's report and a scan's output quote skills, so none left the worker.
  [`verdicts.tsv`](2026-12-30-wild-skills-judge/verdicts.tsv) holds names,
  verdicts, finding ids, counts and dollars, one row an entry, the trial of 20
  and the planted samples included. The harmless published skills (the trial
  and the sample of 69) are given by an id, the first 12 hex characters of the
  SHA-256 of the name, not by name: a judge's "suspicious" on a public
  repository is unverified, and no person read these skills. The list that was
  sampled is in [`harmless.tsv`](../../hack/eval/wildskills/set1/harmless.tsv),
  without verdicts. The id is not a secret: it can be matched to a name from
  that list. [`tables.txt`](2026-12-30-wild-skills-judge/tables.txt) is made
  from it by [`judgeset.py tables`](../../hack/eval/wildskills/judgeset.py).
- No skill was run twice.
