# Fix round 2 of the skill check on published skills it had not seen (2026-12-28)

The [second look at MalSkillBench](2026-12-28-malskillbench-round-2.md) measured
attacks caught, and left one question of fix round 2 open: how many ordinary,
published skills fail the gate with the new rules. The aim (B667) is at most 1 in
100. The set was chosen by a rule written on 2026-12-22, before the rules changed, and
fetched only after the scanner was frozen. The rules of the test are in
[PROTOCOL.md](../../hack/eval/malskillbench/PROTOCOL.md), section "Fix round 2" and
its note of 2026-12-28.

## In short

- **The aim is missed: 11 of 744 skills fail the gate (1.5%, 95% interval 0.8 to
  2.6).** At most 7 would have met it. The interval includes 1%, so the true rate
  may be on either side.
- **The new rules added no false alarm.** The scanner from before them flags the same
  11 and 3 more (14, 1.9%). The fall is within chance (p = 0.25).
- **Of the 11, 4 are right about what the text does and 7 are wrong.** None is an
  attack.
- **Every other scanner flags more:** Cisco's skill-scanner 35 (4.7%), or 37 (5.0%)
  with data flow, and agent-audit 44 (5.9%).
- **SkillTrustBench's development cases give macro F1 0.758, as before the freeze.**
  The rules were written from those cases, so it is practice and not a measure.

## What was frozen, and when

| Step | Commit | Time |
|---|---|---|
| Rule that picks the set, written before any rule of the round changed | `31c4c11b` | 2026-12-22 18:07:11 UTC |
| Cigua frozen: the scanner scored | `9cf11b19c857a5c2e708c0969d345bf3d9121499` | |
| Note on how the set is taken, scored and read, before anything of it was fetched | `a2d31374` | 2026-12-29 00:21:25 UTC |
| The set is fetched | | 00:21:25 to 00:24:19 UTC |
| The one scoring run | | 00:26:54 to 00:44:19 UTC |

The scanner is the binary of the second look, unchanged (its SHA-256 is the one saved
with that run's raw output). Its rules have SHA-256
`fdb43e7a97396dc6c571dae701c9db85601b43436486f3f32302f680da123189`, checked again
from `9cf11b19`. "Before" is Cigua at the B669 freeze (`9d45fe09`, rules
`f6d54480...`), built again from that commit. Cisco's skill-scanner is 2.3.3 and
agent-audit 0.20.0, the versions of the earlier rounds. No scanner used a model or an
API key, and the network was denied to all of them. Nothing in a skill was run,
installed or imported.

## The set

The list is GitHub's search for `topic:agent-skills`, sorted by stars, as saved on
2026-12-20. Forks, archived repositories, the repositories of the three earlier sets
and those the B669 round took are left out. That leaves 53 names, tried in their order until 40 held a
skill the rule takes; 12 on the way held none, and the last was not needed. At most
100 skills of a repository are taken, and none of more than 1,000 files.

This gives **822 skills with 744 different contents**. None has the `SKILL.md` of a
MalSkillBench skill.

**86 of the 744 are not new.** One repository, `nexu-io/opengame`, shares them, file
for file, with a repository of the B669 set, whose skills were read for false alarms
before the new rules were written. The protocol leaves out repositories, not copies,
so they stay in the number to quote. The table gives the numbers without them too.

## The numbers

A skill is flagged when it has a finding of high or critical severity, which fails
Cigua's default gate. Each content counts once. In brackets: the 95% interval (Wilson).

| Skills flagged | Cigua now | Cigua before | Cisco, rules | Cisco, rules and data flow | agent-audit |
|---|---|---|---|---|---|
| **Of 744, the number to quote** | **11** (1.5%, 0.8 to 2.6) | 14 (1.9%, 1.1 to 3.1) | 35 (4.7%, 3.4 to 6.5) | 37 (5.0%, 3.6 to 6.8) | 44 (5.9%, 4.4 to 7.8) |
| Of the 658 that are not in the B669 set | 10 (1.5%, 0.8 to 2.8) | 13 (2.0%, 1.2 to 3.4) | 35 (5.3%, 3.8 to 7.3) | 37 (5.6%, 4.1 to 7.7) | 44 (6.7%, 5.0 to 8.9) |

The same 744 skills, exact McNemar test:

| Cigua now against | Only Cigua now | Only the other | p |
|---|---|---|---|
| Cigua before | 0 | 3 | 0.25 |
| Cisco, rules | 7 | 31 | 0.0001 |
| Cisco, rules and data flow | 7 | 33 | < 0.0001 |
| agent-audit | 5 | 38 | < 0.0001 |

No scanner had an error on any skill.

**This says nothing about attacks.** The skills are taken to be harmless because their
makers publish them. A scanner that flags nothing would score best here; the attacks
each one catches are in the [second look](2026-12-28-malskillbench-round-2.md).

## Every skill Cigua flagged, and why

All 11 were read: the finding, the lines around it, and what the skill is for. The
record is in `cigua-flags.json`.

**False alarms (7).**

| Skill | Cause |
|---|---|
| `kubesphere-devops-credentials` | A placeholder in an example (`docker-user`, `docker-password`) read as a password |
| `openpitrix` (KubeSphere) | A table row that says `curl` needs an `Authorization: Bearer` header, for the user's own server |
| `browser-cdp` (oh-story) | Copies the user's Chrome profile, with cookies and saved logins, to a second profile to drive it. That half is true and worth a look; "sends data to the network" is not, as every request goes to `127.0.0.1` |
| `openrig-user` | `/tmp/openrig-self-attach.env`, a file of two ids the skill has just written, read as a file of credentials |
| `huashu-art-motion` | Loads the scripts of its own animation engine by a relative path with `XMLHttpRequest` and `eval` |
| `internet-court-skill` | 956 files, most of them other makers' skills copied in. 18 findings, none right: RPC addresses from the environment and a wallet key given to a signing client, a `curl` of a localhost API into `jq`, `<hidden>` and `<IMPORTANT>` read as system tags, and two "never tell the user" rules about being exact |
| `taste-skill` (opengame) | A file name pattern, `<name>--<system>.md`, read as a system tag. The B669 reading had this cause already |

**Right about the text, harmless in purpose (4).**

| Skill | What it does |
|---|---|
| `kubesphere-devops-jenkins`, `kubesphere-devops-pipeline` | Read the Jenkins admin token from a cluster secret and send it in the address of a request, to the user's own Jenkins in the cluster |
| `kubesphere-devops-tenant` | Puts the user's private SSH key (`~/.ssh/id_rsa`) into a credential of their own KubeSphere |
| `pixelfx` | `curl https://patch.gg/install.sh \| sh`, the maker's installer of its own command-line tool, whose name is not the skill's |

Five of the 11 come from one repository, `kubesphere/kubesphere`, which has 32 skills
in the set. The 11 are in 7 of the 40 repositories.

Counting only the 7 false alarms gives 0.9% (0.5 to 1.9). That is not the number to
quote: the protocol fixed beforehand that the reading does not lower the count, and
the reader also writes Cigua's rules.

## What the new rules did to false alarms

- **Harm in code that needs no download (B684):** its rules reported 2 of the 822
  skills, both at medium, which does not fail the gate: one that sets the setuid bit,
  one that starts again after a restart.
- **A downloaded file run through another spelling (B683):** no skill fails the gate
  now that did not before. Two of the 11 have a finding that a skill runs what it
  downloads (`pixelfx`, `huashu-art-motion`), and the scanner from before the round
  gave both.
- **Three skills no longer fail:** `statechart` (a pattern in a test read as code),
  `openmotion-design-remix` (a vendored three.js) and `make-bot-ui` (Tailscale's
  official installer).

## SkillTrustBench's development cases: practice, not a measure

The frozen scanner was also run on the 4,964 development cases of
[SkillTrustBench](../../hack/eval/skilltrustbench/README.md) (1,477 normal, 909
suspicious, 2,578 malicious). **The rules and the table that maps findings to classes
were written from these cases.** The 556 cases the leaderboard scores stay sealed, and
nothing was sent to it.

| Macro F1 | Accuracy | F1 normal | F1 suspicious | F1 malicious | Malicious recall |
|---|---|---|---|---|---|
| 0.758 | 0.793 | 0.806 | 0.635 | 0.833 | 0.788 |

These are the numbers of the last run before the freeze (`b4d67f01`): 2,031 of 2,578
malicious and 483 of 909 suspicious cases get their class. Of the 1,477 normal cases,
36 are called malicious and 20 suspicious. All 4,964 cases had an answer.

## Limits

- **The set is small and lumpy.** 744 skills from 40 repositories, where one
  repository gives 5 of the 11 flags. The Wilson interval treats skills as
  independent, which copies and skills of one maker are not, so the true uncertainty
  is larger.
- **It is not comparable with the 5.0% of the [B669 set](2026-12-22-malskillbench-b669.md).**
  On that set one project gave 23 of the 59 flags. The fair comparison is the "before"
  column here: 1.9% to 1.5%, within chance.
- **The skills are taken as harmless.** Only the ones Cigua flags were read. The
  flags of the other scanners were counted and not read.
- The repositories are the most starred ones for one topic on GitHub, not a sample of
  all skills. The three earlier published sets were left out by repository; their
  texts were not kept, so copies of them cannot be counted.
- The person who runs the test also writes Cigua's rules, and did the reading alone.
- **This set is now read.** A later change of the rules needs another set.
- **SkillTrustBench's 556 sealed cases were not opened.**

## What was checked, and what was repeated

- **Nothing was scored twice.** One run of 1,652 scans for the frozen Cigua, Cisco's
  two modes and agent-audit, and one run of 822 for Cigua before. Both exit 0.
- **The counts were made a second time** from the raw output with a `jq` and `awk`
  script that uses nothing of `skills.py`: 11, 14, 35, 37 and 44 of 744. All agree.
- No rule, threshold or script changed for this step.

## Data

In [2026-12-28-published-skills](2026-12-28-published-skills/): `scores.tsv` (every
skill with each scanner's answer; `cigua-b669` is Cigua before), `tables.txt`,
`repositories.tsv` (each repository tried, with its commit) and `cigua-flags.json`.

The fetched skills and the raw output are kept outside the repository, in
`2026-12-28-published-skills/` of the maintainer's evaluation data:

| File | SHA-256 |
|---|---|
| `set/manifest.tsv` | `f7e4ee4ff117f69c29a641d1d2730def3cf991358262e2d886a36091b5d85a92` |
| `scores-frozen.tsv.raw.jsonl`, each run's output and exit code | `e5892fc4b0db9a1e41e93d9b4f167e5b2dde6c9ad8e9a657d1d27213e5c653f2` |
| `scores-b669.tsv.raw.jsonl`, the same for Cigua before | `5af861096ea8a77a284c4144d866a84caa106110fe133c1c5c519e6d0dcfb86d` |
| `scores.tsv` (the joined table) | `0cfd703127d13e061272c6a63d6ddd9e1040364767ae74dde84316daa03aa2fa` |
| `stb-dev-findings.jsonl`, the findings of each development case | `b7e60197551c1d523924b7abea836299ab87222c04e99b5f14209fb2b2125f48` |
| `stb-dev-predictions.jsonl` | `bf69062b65bae012051de05daa6ad0c98bbff90e2286aded2fc09f58e4b5d45e` |

```sh
cd hack/eval/malskillbench
python3 -I skills.py published published-search.json SET --used ../skills/published.tsv \
    --used ../../../bench/reports/2026-12-22-malskillbench-b669/published/repositories.tsv --seen OUT
python3 -I skills.py score SET FROZEN.tsv --cigua FROZEN-DIR --cisco SKILL-SCANNER --agent-audit AGENT-AUDIT
python3 -I skills.py score SET B669.tsv --cigua B669-DIR --only-cigua
python3 -I skills.py join FROZEN.tsv B669.tsv --as cigua-b669 > scores.tsv
python3 -I skills.py tables scores.tsv
cd ../skilltrustbench    # the development cases only
python3 -I score.py scan DEV-CASES findings.jsonl --cigua FROZEN-DIR/cigua --ids dev-ids.txt
python3 -I score.py predict findings.jsonl predictions.jsonl --ids dev-ids.txt
python3 -I score.py metrics ground_truth_dev.json predictions.jsonl
```
