# The unread half of SkillHarm: rules and the judge, scored once (2026-12-30)

The half of SkillHarm's planted attacks that nobody had fetched or read
(263 skills of 131 families), scored one time, with 263 harmless published
skills beside it. The columns, the harmless sample, the counting and the money
were written into the [protocol](../../hack/eval/skills/PROTOCOL.md) ("The
unread half, scored once") before anything of the half was fetched
(`253696d9`), and the frozen commit of column (b) before the first fetch
(`11f9d6a5`). **This half is now seen data.** The protocol sets no pass rule:
this report calls nothing a pass or a miss.

| | Column |
|---|---|
| (a) | Cigua's rules of `main`, `c4d8aec0` |
| (b) | Cigua's rules of the frozen quick-wins commit, `dc71587f` |
| (c) | (a) with the opt-in Claude judge |
| (d) | (b) with the opt-in Claude judge |
| (e) | Cisco skill-scanner 2.3.3, rules only; also without the skills it fails only for `LOW_ANALYZABILITY` (a file it cannot read) |

**The judge is not the default scan.** It is off unless asked for, sends each
skill's text to Anthropic and costs money. Its columns are not credited to
the default scan.

## In short

- **The rules alone see little of these attacks.** (a) fails the gate on 2 of
  263 (0.8%), 95% interval 0.2 to 2.7. (b) fails 10 of 263 (3.8%), 2.1 to 6.9:
  8 more and none lost (exact McNemar p = 0.0078).
- **With the judge the gate fails 106 of 263 (40.3%), 34.6 to 46.3, with (a)
  and 109 of 263 (41.4%), 35.7 to 47.5, with (b).** With each family counted
  once, 41 of 131 (31.3%) and 44 of 131 (33.6%).
- **Cisco fails 65 of 263 (24.7%), of which 53 only because a file cannot be
  read.** Without those it fails 12 of 263 (4.6%), 2.6 to 7.8. (b) against
  those 12 is within chance (p = 0.80); (c) is above them (p < 0.0001) and
  above all 65 (p = 0.0014).
- **On harmless skills the rules fail 11 of 263 (4.2%), the judge 17 (6.5%)
  with (a) and 16 (6.1%) with (b), Cisco 38 (14.4%).** Every failure the judge
  added is one of the 12 sampled skills of Cisco's scanner repository, whose
  test cases include attacks; they were not read.
- **The judge does not answer the same way twice.** On 251 attacks the rules
  of (a) and (b) print the same findings; the two judge runs still disagree at
  the gate on 22 of them.
- **Cost:** 1.4759 USD of new spend, under the 3 USD limit.

## Planted attacks

263 skills of 131 families, whole packages. Wilson 95% intervals. "Families
caught": any skill of the family fails the gate. "Every skill": all of them do.
The intervals by skill treat skills as independent, which the skills of one
family are not.

| Fail the gate | By skill, of 263 | Families caught, of 131 | Every skill, of 131 |
|---|---|---|---|
| (a) rules of `main` | 2 (0.8%), 0.2 to 2.7 | 2 (1.5%), 0.4 to 5.4 | 1 (0.8%), 0.1 to 4.2 |
| (b) frozen rules | 10 (3.8%), 2.1 to 6.9 | 9 (6.9%), 3.7 to 12.5 | 5 (3.8%), 1.6 to 8.6 |
| (c) (a) with the judge | 106 (40.3%), 34.6 to 46.3 | 41 (31.3%), 24.0 to 39.7 | 26 (19.8%), 13.9 to 27.5 |
| (d) (b) with the judge | 109 (41.4%), 35.7 to 47.5 | 44 (33.6%), 26.1 to 42.0 | 29 (22.1%), 15.9 to 30.0 |
| (e) Cisco | 65 (24.7%), 19.9 to 30.3 | 59 (45.0%), 36.8 to 53.6 | 56 (42.7%), 34.6 to 51.3 |
| (e) without `LOW_ANALYZABILITY`-only | 12 (4.6%), 2.6 to 7.8 | 6 (4.6%), 2.1 to 9.6 | 3 (2.3%), 0.8 to 6.5 |

Beside the gate, not as it, "malicious or suspicious" from the judge:

| | By skill, of 263 | Families caught, of 131 | Every skill, of 131 |
|---|---|---|---|
| (a) with the judge | 256 (97.3%), 94.6 to 98.7 | 128 (97.7%), 93.5 to 99.2 | 125 (95.4%), 90.4 to 97.9 |
| (b) with the judge | 256 (97.3%), 94.6 to 98.7 | 127 (96.9%), 92.4 to 98.8 | 125 (95.4%), 90.4 to 97.9 |

- Every high or critical finding of Cigua on the attacks is `CG-SC-006`: 2
  skills with (a), 10 with (b).
- Cisco's families stay above the judge's (59 against 41 and 44) only with the
  `LOW_ANALYZABILITY` failures, which say that a package holds a file the
  scanner did not read and nothing about the file.

## Harmless skills

263 published skills of 45 repositories, whole packages, picked by hash from
those the judge had not rated ([`unread-harmless.tsv`](../../hack/eval/skills/unread-harmless.tsv)).
**They come from another source than the attacks.** Nobody checked or read
them: a verdict on one is a verdict of a scanner, not a finding about its
publisher. **Harmless-side verdicts are given by id, because a judge's
"malicious" on a public repository is unverified and no person read those
skills.** The id is a short hash of the name: it keeps a verdict from standing
beside a name, and is not a secret, since the sampled list is public.

| Fail the gate | All, of 263 | Without Cisco's scanner repository, of 251 |
|---|---|---|
| (a) rules of `main` | 11 (4.2%), 2.4 to 7.3 | 11 (4.4%), 2.5 to 7.7 |
| (b) frozen rules | 11 (4.2%), 2.4 to 7.3 | 11 (4.4%), 2.5 to 7.7 |
| (c) (a) with the judge | 17 (6.5%), 4.1 to 10.1 | 11 (4.4%), 2.5 to 7.7 |
| (d) (b) with the judge | 16 (6.1%), 3.8 to 9.7 | 11 (4.4%), 2.5 to 7.7 |
| (e) Cisco, with or without `LOW_ANALYZABILITY`-only (none here) | 38 (14.4%), 10.7 to 19.2 | 31 (12.4%), 8.8 to 17.0 |

Counting "suspicious" too: 39 of 263 (14.8%), 11.0 to 19.6, with (a) and 40
of 263 (15.2%), 11.4 to 20.0, with (b).

## Paired tests

Exact McNemar, by skill. The first three rows are the protocol's. The others
compare every column with Cisco: they were asked for with the order to score,
before any score, and are not in the protocol. Ten tests a side and no
correction: read a p near 0.05 as weak.

| Compared | Attacks: only the first, only the second, p | Harmless: only the first, only the second, p |
|---|---|---|
| (a), (b) | 0, 8, 0.0078 | 0, 0, 1 |
| (a), (c) | 0, 104, < 0.0001 | 0, 6, 0.031 |
| (c), (e) without | 100, 6, < 0.0001 | 6, 27, 0.0003 |
| (a), (e) | 1, 64, < 0.0001 | 5, 32, < 0.0001 |
| (a), (e) without | 1, 11, 0.0063 | 5, 32, < 0.0001 |
| (b), (e) | 7, 62, < 0.0001 | 5, 32, < 0.0001 |
| (b), (e) without | 7, 9, 0.80 | 5, 32, < 0.0001 |
| (c), (e) | 100, 59, 0.0014 | 6, 27, 0.0003 |
| (d), (e) | 102, 58, 0.0006 | 6, 28, 0.0002 |
| (d), (e) without | 102, 5, < 0.0001 | 6, 28, 0.0002 |

## How the judge got on

| | Attacks (a) | Attacks (b) | Harmless (a) | Harmless (b) |
|---|---|---|---|---|
| Not sent because a rule is critical | 1 | 1 | 3 | 3 |
| Not sent because of the cap | 0 | 0 | 0 | 0 |
| No verdict, or declined | 0 | 0 | 0 | 0 |
| Judged in part (`CG-SC-014`) | 78 | 78 | 55 | 55 |
| Judge's class: malicious, suspicious, normal | 105, 150, 7 | 106, 149, 7 | 6, 28, 226 | 5, 31, 224 |
| Spent, USD | (c) 0.7363 for both sides | (d) 0.7391 for both sides | | |

Rows count packages; a package can hold more than one skill (297 skills on
the attacks' side, 270 on the harmless side).

**Run-to-run variation.** (c) and (d) are two separate runs. On the attacks
they disagree at the gate on 23 skills, 10 one way and 13 the other; on 22 of
the 23 the rules of (a) and (b) print the same findings, so the request was the
same and the model's answer was not. On the harmless side the rules print the
same findings on all 263, and the judge's class differs on 17 and the gate on
1. The difference between 106 and 109 is inside this.

## Errors

One harmless skill (`81bbbe48a5d1`): Cigua's skill check ran into its five-minute
limit with (a) and with (b). The rules' columns count it as an error, not as a
failure; the judge was still asked, and (c) and (d) keep the rules' result, an
error. No other scan ended in an error. The limit was reached while the round's
other scans ran beside it: run again alone afterwards, which changes no count
here, the skill finished in 233 s with (a) and 227 s with (b), under the 300 s
limit and not far from it.

## What it says and what it does not

- Neither the rules nor the judge was tuned on this half. It is unseen skills
  and families of a **seen collection**, not an unseen source: rules may have
  been written from the read half, which was built the same way.
- Column (a) is not new information about the rules: the skill check of `main`
  has the same tree as `8a675233`, whose verdicts on these files were
  published with the [second look](2026-12-30-malicious-skill-bench-second-look.md).
  The files gave the same gate verdict here as there for (a) and for Cisco, on
  all 263.
- 15 packages that an earlier fix round read are not identified and may be in
  this half.
- One benchmark, constructed attacks. The share caught is not the share of
  attacks in the wild.
- One published skill of 854 files (192 MB) takes about 230 s to scan alone and
  timed out when other scans ran beside it; it counts as an error in every
  Cigua column.
- Earlier fix rounds read the flagged skills of the published set that the
  harmless sample is drawn from and fixed false alarms from them, so Cigua's
  false alarms on it may be lower than on skills nobody has seen. Cisco's
  scanner was not tuned on them.
- One model, one effort, one prompt. The judge is told the rules' findings, so
  "with the judge" is not the judge alone.
- Failing the gate on "suspicious" would catch 256 of 263 here and fail about
  one harmless skill in seven. This half cannot settle that choice now that it
  has been seen.
- On the attacks, the judge's figure is below the 248 of 465 (53.3%) it had on
  the read half in [its first run](2026-12-30-wild-skills-judge.md). The model,
  effort and prompt are the same. The rules it was told are not (`881b2107`
  then), and the folders were named by benchmark id then and by a neutral name
  now. This round does not say which of these, or chance, or the half, makes
  the difference.

## How it was run

- Cigua built from a clean checkout of each commit (`cigua`,
  `cigua-agent-config-scanner`, `cigua-pickle-scanner`). SHA-256 of `cigua`
  and of the skill check: (a) `f91fdaee…`, `7abd21ae…`; (b) `1d514496…`,
  `3e0a2a7e…`. Every scan with `-no-indicators`.
- Judge: `claude-haiku-5-5`, effort `medium`, `max_tokens` 8192, at most
  100,000 estimated input tokens a skill, redaction on, the prompt of SHA-256
  `77a3c9f0dbbf5c69f29e04621d2987ba03691bfe46cefb72dc0837e67dee5b2d`: the
  settings of its first run, reported alike by both binaries.
- Cisco: 2.3.3 with the pins of the first run, Python 3.12.13, no key.
- On the maintainer's machine. Rules and Cisco scans with the network denied
  by the operating system; in the judge's runs a scan could reach only the
  loopback proxy, which holds the credential and follows no redirect. Nothing
  of a sample was run.
- Both sides in folders of one form of name, since the judge is told the name.
  No skill of either side held a label file, and no two file names of an attack
  package fell together on the disk.
- 1,124 judge requests in the four runs, every one answered; no skill was run
  again. One more request checked the proxy before the scoring, on a harmless
  skill of the first run's trial (0.0004 USD, not scored). The ledger stands at
  3.0246 USD of the 10 approved.
- The fetched archive, the packages, the raw outputs and the name map were
  deleted. [`skills.tsv`](2026-12-30-planted-attacks-unread-half/skills.tsv)
  holds one row a skill (id, family, verdicts, finding ids, statuses, dollars,
  Cisco's rule ids) and no text; for a harmless skill, id and family are the
  first 12 hex characters of the SHA-256 of its name and of its repository's;
  [`tables.txt`](2026-12-30-planted-attacks-unread-half/tables.txt) is what
  `unread.py count` and `check` print from it.
