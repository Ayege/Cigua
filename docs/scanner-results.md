# Scanner results in detail

The [README](../README.md#results) gives the scoreboard in one table. This
page gives [every comparison](#the-scoreboard-every-row) and every run behind it: what was measured, on which files, against
which scanners, and what changed after each fix. Each report under
[`bench/reports/`](../bench/reports/) names the versions, the settings, the
95% intervals and the tests.

Two kinds of number appear here, and they are kept apart:

- **Scored once, on files Cigua was not tuned on.** The rules of the test
  were written and the scanner was frozen before the files were fetched.
  These are the numbers to quote.
- **On files Cigua was improved on.** These say what Cigua covers now, not
  how it does on files it has not seen.

## The scoreboard, every row

The README's table holds the newest result for each question. These are all
the comparisons behind it, by area, with the caveats of each.

### Model files: every comparison

| What was measured | Cigua | Best other open-source scanner | Result |
|---|---|---|---|
| Malicious model repositories caught, of 56 new ones ([report](../bench/reports/2026-12-20-fresh-model-files.md)) | 52 | modelscan 55 (picklescan 44) | Behind |
| The same, 28 further ones ([round 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)) | 28 | modelscan 28 (picklescan 25) | Level |
| Safe model files flagged, of 3,263 new ones, the newest round ([round 9](../bench/reports/2026-12-30-fresh-model-files-round-9.md)) | 9 (0.3%; 2 of them hold an attack, without them 7, 0.2%) | modelscan 19 (0.6%), picklescan 24 (0.7%), each with a verdict on about half of the files | Level with modelscan, within chance (p = 0.08); ahead of picklescan (p = 0.0015) |
| The same in the round before, of 3,287 ([round 8](../bench/reports/2026-12-30-fresh-model-files-round-8.md)) | 9 (0.3%; 2 of them hold an attack, without them 7, 0.2%) | modelscan 9 and picklescan 9 (0.3%), each with a verdict on about half of the files | Level |
| The same in the round before that, of 3,394 ([round 7](../bench/reports/2026-12-29-fresh-model-files-round-7.md)) | 16 (0.5%) | modelscan 8 (0.2%), picklescan 9 (0.3%) | Behind |
| The same in the four rounds before that, of 4,312 ([round 2](../bench/reports/2026-12-20-fresh-model-files-round-2.md), [round 3](../bench/reports/2026-12-21-fresh-model-files-round-3.md), [round 5](../bench/reports/2026-12-28-fresh-model-files-round-5.md), [round 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)) | 42 (1.0%) | modelscan 11 (0.3%), picklescan 11 (0.3%) | Behind |

### MCP servers: every comparison

| What was measured | Cigua | Best other open-source scanner | Result |
|---|---|---|---|
| Poisoned MCP tool descriptions found, of 78 built after the rules were fixed ([report](../bench/reports/2026-12-19-mcp-tool-descriptions.md)) | 51 (65%) | Cisco mcp-scanner 46 (59%) | Level |
| Poisoned MCP tool descriptions written freely by someone who had not seen the rules, of 49 | 3 | Cisco mcp-scanner 1 | Level: both miss almost all |
| Genuine MCP servers flagged, of 1,058 | 3 | Cisco mcp-scanner 31 | Ahead |

### Agent Skills: every comparison

| What was measured | Cigua | Best other open-source scanner | Result |
|---|---|---|---|
| Generated malicious skills caught, of 1,620 held out of MalSkillBench, fourth look ([report](../bench/reports/2026-12-29-malskillbench-round-4.md)) | 1,071 (66.1%) | agent-audit 899 (55.5%); Cisco skill-scanner 807 (49.8%) | Ahead |
| Of those, attacks written only as instructions, of 472 | 237 (50%) | Cisco skill-scanner 50 (11%) | Ahead |
| Of those, attacks with harm in code, of 975 | 689 (71%) | agent-audit 773 (79%); Cisco skill-scanner 630 (65%) | Behind agent-audit, ahead of Cisco |
| Malicious skills from the wild caught, of 110 held out, fourth look | 61 (55.5%) | Cisco skill-scanner 69 (62.7%) | Behind, within chance |
| Skills of SkillTrustBench's sealed cases sorted into normal, suspicious and malicious, of 556, scored once, rules alone ([report](../bench/reports/2026-12-30-skilltrustbench-sealed.md)) | Macro F1 0.797 (0.754 to 0.839); 477 right (85.8%); 282 of 316 malicious skills called malicious; 12 of 166 normal ones not called normal. The scanner preregistered for this test (`9cf11b19`): 0.710 | Cisco skill-scanner 0.614 and AI Scan Skill Engine 0.576, as the board gave them on 2026-12-22 | No comparison: quoted, not run here, each with its own mapping. The rules were tuned on other skills of the same families |
| Skills of Datadog's malicious set that no rule was written from, of 69; the label is Datadog's alone ([report](../bench/reports/2026-12-29-wild-skills-set-1.md)) | 11 (15.9%) | Cisco skill-scanner with data flow 22 (31.9%); SkillSpector, its own gate, 21 (30.4%) | Behind. A later round passes when it catches at least as many as the best other scanner here and flags no more safe skills than before; the 63% is the aim on MalSkillBench's wild half only |
| Malicious skills of the ClawHub registry that no rule was written from, of 129, by an automated verdict and VirusTotal; **the texts lost their line breaks** ([wild set 2](../bench/reports/2026-12-30-wild-skills-set-2.md)) | 18 (14.0%) | Cisco skill-scanner 10 (7.8%) | No conclusion: the damage changes each scanner's answers in another way |
| Safe skills of the same set flagged, of 5,000 | 249 (5.0%) | Cisco skill-scanner 94 (1.9%) | No conclusion, for the same reason |
| The half of that set kept for a later round, of 64, with the rules of `e5b6ca16`, which put line breaks back ([report](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)) | 10 (15.6%); the rules before, 10 | Cisco skill-scanner 6 (9.4%) | The round's pass rule is met, level with the rules before; within chance, and no conclusion on the scanners, for the same reason |
| Safe skills of the same half flagged, of 500 that no run had scored | 12 (2.4%); the rules before, 24 (4.8%) | Cisco skill-scanner 13 (2.6%), with data flow 14 | Fewer than the rules before on these texts; no conclusion on the scanners |
| The same 64 with the opt-in judge (`--judge claude`), one run | 20 (31.2%) | Cisco skill-scanner 6 (9.4%), without its model analyzer | Ahead on these texts (p = 0.0001), a model against no model; not a rate for skills as published |
| Safe skills of the same half with the judge, of 500 | 12 (2.4%); "malicious or suspicious", which is not the gate, 76 (15.2%) | Cisco skill-scanner 13 (2.6%), with data flow 14 | Level |
| Safe skills flagged, of 1,952 held out, fourth look, **rules of fix round 4, not of the rules of today** | 87 (4.5%) | Cisco skill-scanner 176 (9.0%) | Ahead with those rules; not scored since |
| Published skills flagged, of 559 from 60 repositories no rule had seen, rules of today ([report](../bench/reports/2026-12-29-malskillbench-round-5.md)): 14 false alarms (2.5%), 6 attack samples from another scanner's test folder, 4 right about the text, 1 kept on purpose | 25 (4.5%) | not run | No comparison |
| Published skills flagged, of 662 from 40 other repositories, no attack among them, rules of fix round 4 ([report](../bench/reports/2026-12-29-malskillbench-round-4.md)) | 24 (3.6%) | not run | No comparison |
| SkillHub skills flagged, of 1,438 new ones; a lower bound, as the set leaves out skills that need an account or a key (the same report of fix round 4) | 33 (2.3%) | not run | No comparison |
| Published skills flagged, of 540 from 40 other repositories, rules of fix round 3 ([report](../bench/reports/2026-12-29-malskillbench-round-3.md)) | 23 (4.3%) | Cisco skill-scanner 77 (14.3%) | Ahead |
| Published skills flagged, of 744 from 40 other repositories, rules of fix round 2 ([report](../bench/reports/2026-12-28-published-skills.md)) | 11 (1.5%) | Cisco skill-scanner 35 (4.7%) | Ahead |
| Malicious skills caught, MaliciousSkillBench, of 839, whole package ([first report](../bench/reports/2026-12-20-malicious-skill-bench.md), [second look](../bench/reports/2026-12-30-malicious-skill-bench-second-look.md)) | 63 (7.5%; second look, rules of `8a675233`). 43 (5%; first look, earlier rules) | Cisco skill-scanner 173 (20.6%) | Behind at both looks |
| Harmless skills flagged, MaliciousSkillBench, of 545 (the same two reports) | 14 (second look, rules of `8a675233`; not held out: a fix was made from these files). 34 (first look, earlier rules) | Cisco skill-scanner 22 | Behind at the first look. Fewer at the second, within chance (p = 0.06), and not counted as a lead |

- **Attacks planted in real skills, the half of SkillHarm nobody had read**
  (263 skills, scored once on 2026-12-30,
  [report](../bench/reports/2026-12-30-planted-attacks-unread-half.md)). With
  the quick-wins rules (`dc71587f`) Cigua fails the gate on 10 of 263 (3.8%),
  with the rules of `main` before them on 2 of 263 (0.8%); Cisco's
  skill-scanner on 65 of 263 (24.7%), of which 53 only for a file it cannot
  read, so 12 of 263 (4.6%) without those. On 263 published skills from
  another source Cigua fails 11 of 263 (4.2%) and Cisco 38 of 263 (14.4%).
  The opt-in judge, **which is not the default scan**, sends text to a third
  party and costs money, raises Cigua to 109 of 263 (41.4%) with the
  quick-wins rules and fails 16 of 263 (6.1%) of the published skills.
- **NVIDIA's SkillSpector** is not in the "best other scanner" column: it was
  [scored later](../bench/reports/2026-12-28-malskillbench-skillspector.md) on
  the same held-out skills, with rules only (`--no-llm`), which it calls its
  less accurate mode. Its result depends on where the line is drawn:

  | Held-out skills | Cigua | SkillSpector, its own gate | SkillSpector, any high finding |
  |---|---|---|---|
  | Generated malicious caught, of 1,620 | 1,071 (66.1%) | 599 (37.0%) | 1,036 (64.0%) |
  | Wild malicious caught, of 110 | 61 (55.5%) | 44 (40.0%) | 85 (77.3%) |
  | Instruction-only attacks caught, of 472 | 237 (50%) | 19 (4%) | 161 (34%) |
  | Safe skills flagged, of 1,952, Cigua with the rules of fix round 4 | 87 (4.5%) | 187 (9.6%) | 491 (25.2%) |
  | Published skills flagged, of 540, rules of fix round 3 | 23 (4.3%) | 110 (20.4%) | 168 (31.1%) |

- **Fourth look:** these held-out skills had been scored three times before,
  and the totals of those scores were seen before the new rules were written.
  The rules were written from the other half of the same benchmark, whose
  attacks come from one generator. It is a weaker test than a score on
  unseen skills, and a benchmark from another source could give less. At
  the third look Cigua caught 971 generated and 61 wild ones and flagged
  127 safe ones.
- **The rules of today are newer than these figures.** Every figure on the
  held-out skills is of the rules of fix round 4. Fix round 5 removed six
  exemptions that only helped the benchmark. On the development half, which
  the rules are written from, the safe skills flagged went from 55 to 101 of
  1,962 and the attacks caught stayed the same. The held-out half was not
  scored with the rules of round 5.
- **What moved in fix round 4:** harm in code (689 of 975, against 589) and safe skills
  flagged (87, against 127).
- **What did not move:** wild skills (61 of 110), attacks that exist only as
  instructions (237 of 472), and published skills.
- **Published skills, the rate to expect:** on 559 skills from 60
  repositories no rule had seen, 25 fail the gate (4.5%, 3.0% to 6.5%). 14 are
  false alarms (2.5%), 6 are attack samples from another scanner's test
  folder, 4 are right about the text and harmless, and 1 is kept on purpose.
  (Worked out after the scan: 19 of 521 without that scanner's repository.)
- **Three rounds of single fixes did not lower that rate on new skills.** Each
  time the rules of the round before flagged one skill more on the same set:
  24 against 23 of 540, 25 against 24 of 662, 26 against 25 of 559. An earlier
  set gave 11 of 744, and SkillHub 33 of 1,438. A finding that rests on
  words alone keeps failing the gate (decided 2026-12-30): 6 of the 14 false
  alarms rest on words alone, and below the gate attacks written only as
  instructions would pass ([detection strategy](detection-strategy.md)).
- **Earlier rules:** not measured again with the rules of 2026-12-28.


### The newest first-look results

The two charts hold the newest results on files scored for the first time:
every scanner frozen, then scored once on skills and model files nobody had
looked at, with the other scanners beside Cigua where they were run.
`hack/benchcharts` draws the charts from the reports and fails when a chart
and its report disagree.

- **Skills:** on Datadog's malicious skills from the wild
  ([wild set 1](../bench/reports/2026-12-29-wild-skills-set-1.md)) Cigua catches
  11 of the 69 skills of unseen campaigns, the fewest of the scanners run.
  Rules written since for such skills catch no more on the half of the set
  kept for them
  ([1 of 28, against 8 for Cisco](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)).
  On the newest published skills it fails 25 of 559, 14 of them false
  alarms, where the rules of the round before fail 26
  ([fix round 5](../bench/reports/2026-12-29-malskillbench-round-5.md)); the
  aim of at most 1 in 100 was missed and is replaced, for now, by this
  measured rate.
- **Model files:** 9 of 3,263 new safe files flagged (0.3%, 0.1 to 0.5),
  modelscan 19 and picklescan 24; 2 of the 9 hold an attack. The aim of 3
  in 1,000 is met by the point estimate, by one file, and not by the upper
  limit of 0.52%
  ([round 9](../bench/reports/2026-12-30-fresh-model-files-round-9.md)).
  All 28 new malicious repositories of round 6 were caught, level with
  modelscan
  ([round 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)).

Not drawn, because they are not first looks or are older:
the first score of one fix on MalSkillBench's held-out half
([2026-12-22](../bench/reports/2026-12-22-malskillbench-b669.md): generated
malicious skills caught went from 17.3% to 28.8%); the second,
[third](../bench/reports/2026-12-29-malskillbench-round-3.md) and
[fourth looks at the same skills](../bench/reports/2026-12-29-malskillbench-round-4.md)
(47.2%, 59.9% and 66.1% of the generated ones caught); and the
[round-4 model files](../bench/reports/2026-12-22-fresh-model-files-round-4.md)
(54 to 37 of 927 files flagged, on files drawn from the kinds that failed
before).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/wild-skills-set-1-dark.svg">
  <img src="assets/charts/wild-skills-set-1.svg" alt="Bar chart with 95% intervals. Malicious skills of unseen campaigns caught, of 69: Cigua 11 (15.9%, 9.1 to 26.3), Cisco skill-scanner with rules 21 (30.4%), with rules and data flow 22 (31.9%), agent-audit 18 (26.1%), SkillSpector at its own gate 21 (30.4%) and with any high finding 38 (55.1%). Newly gathered published skills that fail Cigua's gate: 25 of 559 (4.5%, 3.0 to 6.5), 14 of them false alarms, against 26 with the rules of the round before." width="800">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/model-files-round-9-dark.svg">
  <img src="assets/charts/model-files-round-9.svg" alt="Bar chart. Safe model files flagged in round 9, of 3,263: Cigua 9 (0.3%, 95% interval 0.1 to 0.5), Cigua's scanner of round 8 11 (0.3%), picklescan 24 (0.7%, 0.5 to 1.1), modelscan 19 (0.6%, 0.4 to 0.9). Malicious repositories caught in round 6, of 28: Cigua 28, modelscan 28, ModelAudit 27, picklescan 25, fickling 6." width="800">
</picture>

### Progress on the practice data

Practice data is the data the fixes were written from. Scores on it run
higher than on files Cigua has never seen, so they are not the claim; the
results above are. They only show whether a round of fixes did its job.
SkillTrustBench's 556 sealed cases, the ones its leaderboard scores, are not
practice data: they were [scored once](../bench/reports/2026-12-30-skilltrustbench-sealed.md)
on 2026-12-30.

<details>
<summary>The practice numbers, before and after the fix rounds</summary>

| What was measured (practice data) | Before | Now |
|---|---|---|
| Generated malicious skills caught, MalSkillBench development half, of 1,594 | 437 (27.4%) | 1,049 (65.8%) |
| Malicious skills from the wild caught, the same half, of 83 | 29 (34.9%) | 77 (92.8%) |
| Safe skills flagged, the same half, of 1,962 | 125 (6.4%) | 101 (5.1%) |
| SkillTrustBench development cases, of 4,964: macro F1 | 0.647 | 0.799 |
| The same cases: labelled right | 70.2% | 84.3% |
| The same cases: malicious skills caught | 67.7% | 88.6% |
| Attack commands in tool calls blocked, of 182 | 91 (50%) | 182 (100%) |
| Ordinary commands in tool calls blocked, of 284 | 77 (27.1%) | 20 (7.0%) |

- **Before:** the B669 freeze (`a340ddc9`) for the skill rows, and main as
  of `efb9a5f2` for the tool-call rows.
- **Now, MalSkillBench rows:** the rules of 2026-12-30
  ([report](../bench/reports/2026-12-30-wild-attack-rules.md)).
- **Now, SkillTrustBench rows:** the frozen commit `e5b6ca16`
  ([report](../bench/reports/2026-12-30-skilltrustbench-sealed.md)).
- **Now, the tool-call rows:** main at `b4d67f01`, measured on 2026-12-23, with
  the Coraza plugin 0.13.0 of 2026-12-30 for the ordinary commands (44 were
  blocked at `b4d67f01` itself, 23 with plugin 0.7.0).
- **The 20 ordinary commands still blocked:** 15 by the command rules, by
  design, and 5 by Coraza's SQL injection, request forgery and script rules,
  which stay for tools that are not a shell.

Records: [MalSkillBench](../hack/eval/malskillbench/PROTOCOL.md),
[SkillTrustBench](../hack/eval/skilltrustbench/README.md),
[tool calls](runtime-guard.md) with the list in
[`bench/datasets/guard/tool-calls.yaml`](../bench/datasets/guard/tool-calls.yaml).

</details>

### Agent flow control

No other open-source tool was run beside it here. On AgentDojo with live
Claude models, no attacker call that moves money, sends a message or grants
access ran, with the guard or without it. The cost is in ordinary work: with
nobody there to answer approvals, 22 to 25 of 48 ordinary tasks finish with
the guard, against 39 and 45 without it
([report](../bench/reports/2026-12-19-agentdojo-claude.md)).

With scripted agents, which show what the guard does to a given sequence of
calls and not how often a model is led into it, all 25 attacks of a fixed suite
that carry an untrusted value cause their side effect with no guard, and none does
under `approve` or `strict` (one in the `explained` match mode). Of nine cases where
the value reaches the call in another form, two pass. Seven ordinary tasks all finish
under `approve` with an approver who answers every time, at 0.71 approvals a task;
`strict` loses five of the seven in the default match mode. Of the approvals asked
for, 80 of 96 name the untrusted content the held value came from, and the others
give another reason. The guard adds a median of 18 ms to a tool call (95th percentile
25 ms; one caller, built-in detectors, a two-CPU cloud machine). One command,
`python3 hack/eval/flow-release/run.py`, replays all of it
([report](../bench/reports/2026-12-30-flow-release.md)).

On AgentDyn's three suites, a scripted agent got 3 of 540 attacks through `taint`
mode and none through `explained`. With nobody to approve, 2 of 45 ordinary tasks
completed ([report](../bench/reports/2026-12-30-agentdyn-replay.md)).

Flow control holds a call for the values it took from untrusted content. It does not
by itself stop an injection that only changes which tool the agent chooses; that is
for the policy's allow list and its ordering rule
([coverage statement](runtime-guard.md#what-flow-control-covers-the-coverage-statement)).
The default match mode, `taint`, is the
recommended one. The local guard does not
start without an `AgentPolicy`, unless `--allow-no-agent-policy` says that only
content is to be inspected.

## Beside two other skill scanners

On the held-out half of MalSkillBench, beside two other open-source skill
scanners. This was a fourth look at that half, which is a weaker test than
unseen skills ([report](../bench/reports/2026-12-29-malskillbench-round-4.md)).
**Cigua's figures here are of the rules of fix round 4.** Round 5 removed six
exemptions that only helped the benchmark: on the development half the safe
skills flagged went from 55 to 101 of 1,962. The held-out half was not scored
with the rules of round 5.
Cisco's range is its rules alone and its rules with data flow.

| | Cigua | Cisco skill-scanner | agent-audit |
|---|---|---|---|
| Safe skills flagged, rules of fix round 4 (lower is better) | **4.5%** | 9.0% to 9.6% | 15.1% |
| Published skills flagged, of 540 fetched after the third freeze, rules of that round (lower is better) | **4.3%** | 14.3% to 17.8% | 23.9% |
| Generated attacks caught | **66.1%** | 46.8% to 49.8% | 55.5% |
| Attacks with harm in code caught | 71% | 60% to 65% | **79%** |
| Wild attacks caught | 55.5% | **61.8% to 62.7%** | 55.5% |
| Instruction-only attacks caught | **50%** | 10% to 11% | 3% |

- **Ahead on false alarms when last compared:** the fewest of the three, with
  the rules of fix round 4 here, and with those of rounds 3 and 2 on two sets of
  published skills fetched after the scanner was frozen (23 of 540 and 11 of
  744; none was an attack). On three newer sets, where the others were not
  run, 24 of 662, 33 of 1,438 and, with the rules of today, 25 of 559 (4.5%, 14
  of them false alarms) failed the gate. Not everywhere: on
  MaliciousSkillBench Cigua flagged more harmless skills than Cisco's scanner
  at the first look, with earlier rules (34 against 22). With the rules of
  `8a675233` it flags 14, on files a fix was made from
  ([results](#agent-skills-every-comparison)).
- **Ahead on attacks written only as instructions:** half are caught, where
  the other two catch about one in ten or less. Cigua reads a skill's prose
  sentence by sentence for orders an ordinary skill does not give
  ([ADR-0085](adr/0085-skill-instructions-read-as-orders.md)). The
  rules were written from the other half of the same benchmark, so expect
  less on skills from another source. NVIDIA's SkillSpector catches a third
  when every high finding counts ([results](#agent-skills-every-comparison)).
- **Ahead on generated attacks** as a whole, by that gain alone.
- **Behind where the harm is in code:** agent-audit catches 79%, Cigua 71%.
- **New wild skills are mostly missed:** of 69 skills of Datadog's malicious
  set that no rule was written from, the gate fails on 11, against 22 for
  Cisco's scanner with data flow ([report](../bench/reports/2026-12-29-wild-skills-set-1.md)).
  Nine rules added since for such skills are
  [counted on seen data](../bench/reports/2026-12-30-wild-attack-rules.md) and
  catch nothing more on the half of that set kept for them
  ([1 of 28](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)). On a
  second set, whose texts lost their line breaks, 18 of 129 fail
  ([report](../bench/reports/2026-12-30-wild-skills-set-2.md)). On the half of
  it kept for a later round the rules of `e5b6ca16` catch 10 of 64, as the
  rules before them do, and flag 12 of 500 safe skills where those flag 24
  ([report](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)).
- **Behind on wild attacks:** Cisco catches 69 of 110 and Cigua 61, level
  with agent-audit. The difference is within chance.
- **Prompt injection, in the guard preview:** detection is as good as the
  third-party models it runs. Cigua trains and ships no model of its own.
  The `ml-detectors` plugin runs Horizon Labs' `prompt-injection-guard-small`
  and Patronus Studio's `wolf-defender-prompt-injection`, and you can
  [bring your own](adr/0079-bring-your-own-detector.md). On sets nobody had
  read, 5 of 2,690 ordinary short messages are flagged (0.2%) and 8 of 498 longer
  ones (1.6%). Of 65 real messages with an order to ignore something near the
  head 57 are caught. Of 203 harmless e-mails read by a tool 32 are flagged
  (15.8%) ([report](../bench/reports/2026-12-30-long-prompt-injection.md)).
- **Tool results, in the guard preview:** in the public benchmark
  buried-injections the guard with `ml-detectors` blocks all 629 attacks hidden
  in tool output, and 71 of the 97 harmless texts (73.2%, 63.6 to 81.0). The
  best detector of that benchmark with at most 2 false alarms,
  `jailbreak-detector-large`, catches 319 and blocks 2. A default Helm
  install, without the plugin, catches 9 and blocks 1
  ([report](../bench/reports/2026-12-31-buried-injections.md)).

The other runtime detections were first scored on public sets on 2026-12-29
([report](../bench/reports/2026-12-29-external-suites.md)), and most miss their
targets: pasted SQL is flagged in 1.4% of cases, and the detectors for personal data, toxicity,
grounding and command injection catch between 47% and 78% of what those sets
label (84% on the command injection list whose misses were read). Whole Python files
sent as tool calls are blocked in 20 of 621 cases (3.2%; target 5%) on packages nobody
had read, 108 before the guard judged a program by its effects
([report](../bench/reports/2026-12-30-python-by-effect.md)); an act in a function that the
call only defines [passes](known-gaps.md#programs-in-tool-calls). A scheduled workflow is written to score these nightly; it has not run on GitHub yet.

**Not offered:** a model of Cigua's own, recurring scorecards of paid cloud
guardrails (one Bedrock configuration was
[measured once](../bench/reports/2026-12-29-bedrock-guardrail.md)), paid judges,
or the breadth and support of a commercial platform. Cigua has one maintainer.

## Model files

The same model files given to Cigua and to two widely used scanners. First,
files that Cigua was not developed on: the rules of the test were written and
the scanner was frozen before the download, and every file was scored once
([full report](../bench/reports/2026-12-20-fresh-model-files.md)):

| On new files | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| Malicious model repositories from Hugging Face, caught of 56 | 52 | 44 | **55** |
| Those with the attack in a pickle, caught of 44 | **44** | **44** | 43 |
| Safe pickles of popular models, flagged of 245 | 8 | **0** | **0** |

On ordinary attacks in pickles all three are about equal, and Cigua raises
more false alarms. It missed a Keras file that modelscan reads
(`keras_metadata.pb`). It also flagged 14 of 58 safe GGUF files, a format the
other two do not read, because its reader of chat templates gave up on them.

Those numbers stay as they were first measured. Since then Cigua reads
`keras_metadata.pb`, and passes the 8 safe pickles and the 14 GGUF files. A
[second round](../bench/reports/2026-12-20-fresh-model-files-round-2.md) measured
those fixes on 1,042 other new safe files, with the scanner frozen first:
Cigua flags 12 (1.2%), picklescan and modelscan 3, the same 3. That is 9 of
419 pickles (3.3% in the first round) and 2 of 150 GGUF files (14 of 58).
None of the 12 holds an attack. Since then two PyTorch names are on the safe
list and an enum lookup is allowed, which clears 6 of them. The round also
found a hole the three shared: in a joblib file, code after the first NumPy
array was not read. Cigua reads it now, and fails the gate on an array it
cannot size (B666); picklescan 1.0.5 and modelscan 0.8.8 still miss it.

A [third round](../bench/reports/2026-12-21-fresh-model-files-round-3.md)
measured those fixes on 1,050 more new safe files, again with the scanner
frozen first. **The false alarms did not go down:** Cigua flags 13 (1.2%;
second round 12 of 1,042, Fisher's exact test p = 1.0), picklescan and
modelscan 2 each. That is 6 of 442 pickles and 7 of 350 chat templates. Run
on the same files, the scanner of the second round also flags 13. The fixes
cleared the 2 enum lookups that the other two flag, and the joblib fix added
2, because Cigua now reads past the first array, to a scikit-learn class
missing from its safe list. The other alarms: TorchScript code walked as a
pickle (3 files, a cause the second round did not hold), chat templates that
look up a key the reader cannot compute (7, against 2 in the second round),
and two Keras classes missing from the safe list (1 file). None of the 13
holds an attack. The TorchScript code is no longer walked as a pickle and the
three names are on the safe list (B681), and a lookup in a table that the
template defines, by a key the reader cannot compute, is read as one of the
table's values (B682); these fixes are measured in the fourth round.

A [fourth round](../bench/reports/2026-12-22-fresh-model-files-round-4.md) measured
them on 927 new safe files drawn with a quota for each kind, with the scanner
frozen first ([ROUND-4.md](../hack/eval/model-files/ROUND-4.md)). **The headline,
37 flagged (4.0%, 2.9 to 5.5), is not the false alarm rate and is not
comparable with the 1.2% of rounds 2 and 3**: the quotas draw the failed
kinds beyond their share (20 TorchScript archives, 94 joblib and 93 Keras
files, 35 templates that look up a table). It held 6 attacks (proofs of
concept in repositories reached by the `joblib` and `keras` tags), which Cigua
flags; without them it is 31 of 921 (3.4%, 2.4 to 4.7). By kind: TorchScript
16 of 20, joblib 9 of 94 (5 of 90 without attacks), Keras 6 of 93 (4 of 91),
templates that look up a table 3 of 35, other templates 1 of 150, GGUF 2 of
150, other pickles 0 of 335, other formats 0 of 50. **The three fixes hold
for two causes and not for the third.** The TorchScript source is no longer
read as a pickle (0 of 20; the scanner of round 3 flags 20 of 20), and the
three names no longer flag; the scanner of round 3 run on the same files
flags 17 more files and the frozen one flags none that it does not (exact
McNemar test, p = 0.00002), so the fixes made no new false alarm. But 16 of
the 20 TorchScript archives are still flagged, for a cause nobody had
named (`torch.jit._pickle.restore_type_tag` called with a type string, which
is how `torch.jit.save` writes a typed list; B685), 8 files hold other scikit-learn
and Keras names that are not on the safe list (B686), and 4 chat templates still
look up a table by a computed key (a JSON-schema `$ref` walk through the
tool's own schema, and a table of non-literal strings; B682). The report also gives
fickling 0.1.13 and ModelAudit 0.3.3, added for comparison: fickling's
command line reads one raw pickle and answers an error on a zip, ModelAudit
flags 59.5% of the files.

After that report B685 was fixed: the call `restore_type_tag(value, "List[str]")`
that `torch.jit.save` writes for every typed list and dict is accepted in the
`data.pkl`, `constants.pkl` and `traced_inputs.pkl` of a TorchScript archive,
on a list or dict the pickle built, when its text parses in a strict grammar of
types; any other text, and the call anywhere else, is reported as before. The 16
archives of the fourth round, fetched again by their hashes, are flagged by the
scanner of that round and by none now (12 of the 16 carried the call in
`traced_inputs.pkl`, the inputs a traced module was saved with, which the row
had not named). That is measured on new files in a fifth round, whose rules are
written before any file is fetched ([ROUND-5.md](../hack/eval/model-files/ROUND-5.md)).

B686 replaced the rule that let every capitalised `sklearn.` name pass, and the one
hand-written Keras 3 name, with a list made from releases: `hack/safelist/generate.py`
installs scikit-learn 1.0.2 to 1.10.0 (11 releases, the first three added after the sixth round) and Keras 3.5.0 to 3.16.0 (6) one at
a time, lists the classes of their modules with `inspect` (it never loads a model),
reads the source of each in every release that defines it (as text: nothing is imported
or run) and writes 838 names, each by the exact module and qualified name a pickle gives
it, into `plugins/pickle-scanner/scanner.py` with the versions, a hash of the names and
the hash of the records it read. Classes only, no package prefix, no function. A class
whose constructor takes a function, code or an import path (`FunctionTransformer`,
`TransformedTargetRegressor`, the scorers, `LambdaCallback`, `ImageDataGenerator`) is left out and reported,
as is every name no pinned release defines.

A load can make a listed class act: a REDUCE runs its constructor, a BUILD its
`__setstate__`. So the generator reads each method a load runs (the constructor, Cython's
`__cinit__`, `__setstate__`, `__setattr__`, `__getattr__`, `__setitem__`, `__del__` and
the rest) with what it reaches in the package, across modules, and leaves the class out
when that opens a file, lists a directory, starts a thread or a process, opens a socket,
imports by name or changes what is global. That took out the Keras TensorBoard writer
(which empties the file it is given), `DirectoryIterator`, `OrbaxCheckpoint`, the Keras
metrics (their `dtype` reaches Keras's deserializer, which imports by name),
scikit-learn's callback `Channel` (a socket listener and a thread) and `ScoringMonitor`
(whose `__setstate__` makes one), and `parallel_backend` (its base is joblib's). A class
that cannot be read in every pinned release is out too. scikit-learn 1.0.2 to 1.4.2 ship
their Cython types compiled, with no `.pyx`, so the generator reads those modules from the
release's sdist, pinned by PyPI's SHA-256, after checking that every `.py` of the wheel is
the same in it; it is unpacked as text, never built. `Tree`, `KDTree`, `BallTree`, the
distance metrics, the criteria, the SGD losses and the selectors were read that way and
pass. Read with stubs, the pickles of every estimator of the 8 releases name no class or
function that the scanner reports, except those that take a function. The records (names
only, 425 KB) are in `hack/safelist/records/`, and `generate.py check` makes the blocks
again from them. The two Keras 2 metric names that a
tf.keras `callbacks.bin` keeps (`tensorflow.python.keras.metrics.CategoricalAccuracy` and
`Mean`) stay written by hand: Keras 2 is not pinned.

The 8 files of the fourth round with names missing from the safe list (5 joblib, 3
Keras) were flagged by the scanner of that round and by none with the first list of 834
names; with the TorchScript archives, 24 flagged files were not. The names that the
backlog row gives for them (`_CalibratedClassifier`, `_RemainderColsList`, the meson
`_loss` types, `Tokenizer`) are still on the list; the files themselves are not kept, so
they were not scored again with this one.

B689 closed that for the functions of the same releases: round-tripping the estimators
of the 8 scikit-learn releases (default and fitted, pipelines, neighbours, trees,
selectors, k-means, splines; 2,000 pickles per release, read back with stubs, nothing
run) found nine functions that estimators only keep as a value and three `newObj`
helpers that the trees and metrics call with their own class. Each was read in the
library's source. A second generated list holds them, with the releases and a hash.
A call of a kept function, one handed to a call, or `newObj` with anything but one
class of the safe list is still reported. The seven feature selectors (`SelectKBest`
and the rest) are allowed `score_func`: their `__init__` only stores it, and the function
the state names is judged by its own name, so a `SelectKBest(f_classif)` pipeline whose
`score_func` is `os.system`, or an object the pickle builds, is reported. `FunctionTransformer`,
`TransformedTargetRegressor` and the scorers stay reported, as does scipy's `BSpline`.

A [fifth round](../bench/reports/2026-12-28-fresh-model-files-round-5.md) scored new files
once on 2026-12-28, with the scanner frozen first
([ROUND-5.md](../hack/eval/model-files/ROUND-5.md)). It has two sets of safe files, kept
apart; its malicious part has not been run.

- **The false alarm rate**, on 1,094 files drawn as in the second and third rounds:
  Cigua flags **12 (1.1%, 0.6 to 1.9)**, picklescan 6, modelscan 5. That is no lower than
  the 25 of 2,092 of those rounds (Fisher's exact test, p = 0.86), and the scanner of the
  fourth round flags the same 12. Three of the 12 are test attacks; without them it is 9 of
  1,091 (0.8%, 0.4 to 1.6). The aim of 1 in 100 is not met. Of the 9, 7 are chat templates
  (3 Go text, 2 not valid Jinja, 2 that look up a table by a computed key).
- **The fixes**, on 318 files drawn by kind, whose 20 flags (6.3%) are not a rate; 15 of the
  20 are proofs of concept. **B686 holds:** none of 93 joblib and 98 Keras files is flagged
  for a class of the pinned releases, and 17 files that the scanner of the fourth round flags
  pass, 15 of them for Keras's `Tokenizer`; no file is newly flagged (exact McNemar test,
  p = 0.00002). **B685 is not measured:** the round found no new TorchScript archive under its
  10 MB limit. **B689 was not exercised:** no file names one of the 12 functions. Two files
  fail for `FunctionTransformer`, which is left out on purpose, and one for a Keras 2 name.

A [sixth round](../bench/reports/2026-12-29-fresh-model-files-round-6.md) scored new files
once on 2026-12-29, with the scanner frozen first
([ROUND-6.md](../hack/eval/model-files/ROUND-6.md)). Each part has its own number:

- **The false alarm rate**, on 1,126 files drawn as before: Cigua flags **5 (0.4%, 0.2 to
  1.0)**, picklescan 0, modelscan 1. That is lower than the 37 of 3,186 of the three rounds
  before (p = 0.034). The point estimate meets the aim of 1 in 100 and the upper limit just
  misses it. The scanner of the fifth round flags 7 of the same files, so only part of the
  gain is the scanner's; both files it flags alone are Go templates, which Cigua now
  reports below the gate.
- **28 malicious repositories that no round had used:** Cigua 28, modelscan 28, ModelAudit
  27, picklescan 25, fickling 6. Of the first round's 56, seen before, Cigua catches all now.
- **B685 holds** on 24 new archives with the type tag. 3 of the 37 archives are flagged for
  other causes, all faults of the scanner.
- **B689 does not hold:** 1 of 12 files that name one of scikit-learn's functions is flagged
  for a class name of an older release; 3 more are flagged for `FunctionTransformer`.
- **Fixed since, and not measured on new files:** the three TorchScript archives, the older
  scikit-learn names and one of the two files written with dill pass now. The numbers above
  stay as they are.

A [seventh round](../bench/reports/2026-12-29-fresh-model-files-round-7.md) scored new files
once on 2026-12-29, three times as many, to test the aim of 0.3%
([ROUND-7.md](../hack/eval/model-files/ROUND-7.md)):

- **The aim is missed.** Of 3,394 files drawn as before Cigua flags **16 (0.5%, 0.3 to
  0.8)**, picklescan 9, modelscan 8. Without three files that hold
  an attack it is 14 of 3,391 (0.41%, 0.25 to 0.69). That is lower than the 37 of 3,186 of rounds 2, 3 and 5
  (p = 0.002) and the same as round 6 (p = 1).
- `typing.Any`, a name with no behaviour, causes 5 of the 14 false alarms. It and the
  causes of 6 more are fixed since, which these files cannot show for new ones.
- **B689 holds** for the 6 functions that a file names: 28 files of 27 publishers, none
  flagged for that cause. The other 6 functions were named by no file.
- **No attack is lost:** all 56 malicious repositories of the first round are caught, a
  check on files the scanner was improved on.
- **One new attack is missed:** a TensorFlow graph among the files drawn as safe reads
  `/etc/passwd` with `ImmutableConst`. modelscan misses it too; Hugging Face flags it.

An [eighth round](../bench/reports/2026-12-30-fresh-model-files-round-8.md) scored new files once on
2026-12-30, drawn as in the seventh from the next ranks
([ROUND-8.md](../hack/eval/model-files/ROUND-8.md)):

- **The point estimate meets the aim, by one file; the upper limit does not.** Of 3,287
  files Cigua flags **9 (0.27%, 0.14 to 0.52)**, picklescan 9, modelscan 9. Two of
  the 9 are test attacks that all three flag; without them each flags 7 (0.21%).
- **Lower than the scanner of round 7 on the same files**, which flags 16 (p = 0.016),
  and lower than rounds 2, 3 and 5 (each p = 0.002 or less) and than the five earlier
  rounds together (p = 0.003). Against rounds 6 and 7 it may be chance.
- The other 7: four chat templates the reader could not follow, two saved
  `datasets` objects and one part of a split file.
- **The fix for `typing.Any` holds:** 6 files of 4 publishers name it, none is flagged.
- **No attack is lost:** all 56 malicious repositories of the first round are caught.
  No attack among the new files is known to be missed.

A [ninth round](../bench/reports/2026-12-30-fresh-model-files-round-9.md) scored new files once on
2026-12-30, after the reader of chat templates was changed
([ADR-0098](adr/0098-a-template-key-is-followed-by-value.md)), on the next ranks
([ROUND-9.md](../hack/eval/model-files/ROUND-9.md)):

- **The same answer as the eighth: the point estimate meets the aim, by one file; the
  upper limit does not.** Of 3,263 files Cigua flags **9 (0.28%, 0.15 to 0.52)**,
  modelscan 19 (0.58%), picklescan 24 (0.74%). Two of the 9 hold an attack; without them
  it is 7 (0.21%).
- **Fewer than picklescan** (p = 0.0015); against modelscan it may be chance (p = 0.08).
  9 false alarms of each of the two are files of one publisher, and 4 of Cigua's 7 of
  another.
- **The change to the reader works on new files, on few of them:** of 3 templates that the
  scanner of round 8 could not follow, 2 pass and 1 is still reported. That scanner flags 11 of the
  same files, which may be chance (p = 0.50).
- The other 6: five pickles with `functools.partial` on a known function (four of them
  saved pandas tables of one publisher) and two enumerations with all-capitals names.
- **Lower** than rounds 2, 3 and 5 (each p = 0.002 or less) and than the six earlier rounds
  together (p = 0.02). Against rounds 6, 7 and 8 it may be chance.
- **No attack is lost:** all 56 malicious repositories of the first round and all 28 of the
  sixth are caught. One of the two attacks among the new files, a command in the chat template of a
  GGUF file, is flagged by Cigua alone of the three.

Hugging Face scans public files itself. Where its answer is about the bytes
that were scored, it catches 35 of the 38 malicious repositories it can be
compared on (Cigua 36, modelscan 37, picklescan 28), and flags 8 of 799 safe
files of the second round (Cigua 11, the other two 3), none of them an attack.
In the third round it flags 5 of 810 (Cigua 11, the other two 1), again none
an attack. In the fifth it flags 7 of 855 (Cigua 9, the other two 5), 2 of them test
fixtures. In the sixth it
flags 24 of 939 (Cigua 4, modelscan 1, picklescan 0), none an attack. In the seventh it
flags 31 of 2,875 (Cigua 14, picklescan 9, modelscan 8), 2 of them attacks, of which
Cigua catches one. In the eighth it
flags 18 of 2,849 (Cigua 6, picklescan 7, modelscan 7), none of them an attack. In the
ninth it flags 18 of 2,516 (Cigua 8, picklescan 22, modelscan 17), one of them an attack,
which Cigua flags too.

Second, files that Cigua was improved on, so this table says what it covers
now and not how it does on new ones. On attacks made to get past a scanner
Cigua and picklescan are close, and modelscan is far behind
([full report](../bench/reports/2026-12-19-outside-files.md)):

| On files Cigua was improved on | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| picklescan's own attack files, 45 of them published bypasses, caught of 94 | **94** | 92 | 28 |
| Malicious pickles published on Hugging Face, caught of 17 | **17** | 15 | 11 |
| Attacks in other formats (Keras, ONNX, tar, TensorFlow), caught of 6 | **5** | 0 | 3 |

It finds a pickle by content whatever the file is called, treats code it does
not recognise from Python's own library and the ML packages as unsafe, and
follows the second pickle a pickled tensor loads. It misses a backdoor in an
ONNX graph, which none of the three sees. No commercial scanner was compared.

[ModelAudit](../bench/reports/2026-12-28-modelaudit-bench.md) 0.3.3, the
candidate to replace the picklescan wrapper
([ADR-0050](adr/0050-pickle-scanner-licences.md)), was also run on Bench's own
scanner suite. **Cigua wrote that suite and developed its scanner against it**,
so this table says which of these cases the others cover, not how good any of
the three is:

| Bench scanner suite, model files | Cigua | picklescan 1.0.5 | ModelAudit 0.3.3 |
|---|---|---|---|
| Attacks in pickle files, caught of 24 | **24** | 15, and 2 not read (17 as first counted) | **24** |
| Attacks in all model files, caught of 35 | **35** | 15, and 2 not read (17 as first counted) | 34, and 1 not read (35 as first counted) |
| Benign model files flagged, of 12 | **0** | **0** | 1 |

"Not read" is a file the tool could not parse. Until 2026-12-29 Bench counted
the wrapper's report of that as a catch; it now counts for no tool. Cigua's
scanner left no file unread, so its figures did not change.

On new files ModelAudit's false alarms are the larger matter: 546 of 921 files
with no attack in round 4 (148 of them because the test had cut GGUF files),
where picklescan flagged none.

## MCP configurations and Agent Skills

The other half of the scan, MCP configurations and agent skills, is
[measured beside two other scanners](../bench/reports/2026-12-19-agent-config-comparison.md).
On risky MCP configurations from outside Cigua reports 12 of 13 with no
false alarm on 27 safe ones, after fixes made from the first run (7 of 13).

**It misses most malicious skills from a source it was not written from.** Of
69 skills of Datadog's malicious set that no rule was written from, the gate
fails on 11 (15.9%, [report](../bench/reports/2026-12-29-wild-skills-set-1.md)), fewer than
any other scanner run on them (18 to 22 at their own gates). It misses all 39 skills of one
campaign that tell the reader to install a program from an outside web page
before use. The label of those 69 skills is Datadog's and was not checked.
Nine rules written since for such skills are frozen and
[counted on seen data](../bench/reports/2026-12-30-wild-attack-rules.md). On the half of the set kept
for them they catch 1 of 28, as the rules before them do, against 8 for Cisco's skill-scanner with
data flow ([second look](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)).
On a second set, from the ClawHub registry, 18 of 129 malicious skills fail (Cisco 10) and 249 of
5,000 safe ones (Cisco 94 to 100), on texts that lost their line breaks
([report](../bench/reports/2026-12-30-wild-skills-set-2.md)). A round on the half of that set kept
for it, scored once with the rules of `e5b6ca16`: 10 of 64 malicious skills fail, the count of the
rules before (2 gained, 2 lost; Cisco 6), and 12 of 500 safe ones against 24 before (Cisco 13 and
14). Its pass rule is met, with no gain in catches
([report](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)). With the opt-in judge, run
once on the same skills, 20 of the 64 fail against Cisco's 6 and the same 12 safe skills, on these
damaged texts and against Cisco without its model analyzer.

**The check of agent skills is not good enough to rely on.** On a
[public benchmark](../bench/reports/2026-12-20-malicious-skill-bench.md), at
the first look, with the rules of 2026-12-20 and nothing tuned on it, it
caught 43 of 839 malicious skills (5%) and flagged 34 of 545 harmless ones
(6%). At a [second look](../bench/reports/2026-12-30-malicious-skill-bench-second-look.md),
with the rules of `8a675233`, it catches 63 (7.5%) and flags 14 (2.6%). The
second is not a held-out result: the first fix round was made from the first
report's false alarms and missed packages. Cisco's skill-scanner, rules only,
catches 65 from `SKILL.md` alone and 173 with the whole package, and flags 22.
Cigua finds crude attacks, such as a reverse shell or hidden text, and misses
instructions that sound reasonable. Since the first look it reads every file of
a skill, and on 2,687 published skills not seen before it failed 79 at the gate
(2.9%, rules of `d1ae3f56`, which caught what the first look did). On the same
skills Cisco's skill-scanner fails 101 and agent-audit 158, but Cigua's rules
were tuned on skills like them and theirs were not.

On a second benchmark, [MalSkillBench](../bench/reports/2026-12-20-malskillbench.md),
the check from before those fixes catches 577 of 3,214 generated malicious
skills (18%) and 87 of 193 from public registries (45%), and flags 422 of
3,914 popular skills (10.8%). Cisco's skill-scanner with rules only catches
1,493 (46%) and 111 (58%) and flags 359 (9.2%); agent-audit catches 1,770
(55%) and 102 (53%) and flags 604 (15.4%). The gap is in code: a script that
downloads or decodes something and runs it passed Cigua's gate (B669). When
the harm is only in the instructions, all three catch 20% to 28%. The check
after the rewrite, which was tuned on data that includes this benchmark,
flags 245 (6.3%) and catches 545 and 80. The fix of B669 was written from half
of the benchmark and
[scored once on the other half](../bench/reports/2026-12-22-malskillbench-b669.md):
it catches 467 of 1,620 generated malicious skills (28.8%, against 17.3% before
the fix; 187 more, none lost, p < 0.0001), 55 of 110 wild ones (50.0%, against
48.2%) and flags 127 of 1,952 safe skills (6.5%, against 6.4%). Cisco's
skill-scanner with rules only catches 758 (46.8%) and 68 (61.8%) and flags 176
(9.0%); agent-audit catches 899 (55.5%) and 61 (55.5%) and flags 295 (15.1%).
Where the harm is in code, Cigua now catches 33% (13% before), against 58% and
78%. On 1,171 published skills from 40 new repositories it flags 59 (5.0%);
Cisco's rules flag 121 (10.3%), with data flow 133, and agent-audit 103. None of
the 59 is a malicious skill (53 are false alarms, such as a script that sends
its own token to a local server, and quoted attacks in security skills); four
are new with the fix, vendored libraries and a command built and run.

The next rules, written from the same half as that fix, had a
[second look at the held-out half](../bench/reports/2026-12-28-malskillbench-round-2.md)
on 2026-12-28. It had been scored before and its totals seen, so this is a
weaker test than a score on unseen skills. Of the same skills:

| | Cigua now | Cigua before | Cisco, rules | Cisco, data flow | agent-audit |
|---|---|---|---|---|---|
| Generated malicious skills caught, of 1,620 | 764 (47.2%) | 467 (28.8%) | 758 (46.8%) | 807 (49.8%) | 899 (55.5%) |
| Of those, 975 with harm in code | 580 (59%) | 297 (30%) | 582 (60%) | 630 (65%) | 773 (79%) |
| Of those, 472 with behaviours that exist only as instructions | 43 (9%) | 42 (9%) | 49 (10%) | 50 (11%) | 12 (3%) |
| Wild malicious skills caught, of 110 | 56 (50.9%) | 55 (50.0%) | 68 (61.8%) | 69 (62.7%) | 61 (55.5%) |
| Safe skills flagged, of 1,952 | 121 (6.2%) | 127 (6.5%) | 176 (9.0%) | 187 (9.6%) | 295 (15.1%) |

NVIDIA's SkillSpector 2.14.0 was
[scored later on the same skills](../bench/reports/2026-12-28-malskillbench-skillspector.md),
with rules only (`--no-llm`, which it calls less accurate than its default
with a model). At its own gate (`DO_NOT_INSTALL`) it catches 599 generated
attacks (37.0%) and 44 wild ones (40.0%) and flags 187 safe skills (9.6%):
fewer caught than Cigua and more false alarms. Counting any high or critical
finding, as Cisco's scanner and agent-audit are counted, it catches 1,036
(64.0%) and 85 (77.3%), the most of any scanner here, and flags 491 safe
skills (25.2%). Of the 472 attacks written only as instructions its findings
reach 161 (34%) and its gate 19 (4%).

The rules written since (a skill's instructions read as orders, a script
that sends the environment away, what a skill sends its reader to) were
frozen at `b45109de` and had a
[third look at the same half](../bench/reports/2026-12-29-malskillbench-round-3.md)
on 2026-12-29. It is weaker again: the half was seen twice, and both halves
come from one generator.

| | Cigua, third look | Cigua, second look | Cisco, data flow | agent-audit | SkillSpector, any high finding |
|---|---|---|---|---|---|
| Generated malicious skills caught, of 1,620 | 971 (59.9%) | 764 (47.2%) | 807 (49.8%) | 899 (55.5%) | 1,036 (64.0%) |
| Of those, 975 with harm in code | 589 (60%) | 580 (59%) | 630 (65%) | 773 (79%) | 732 (75%) |
| Of those, 472 with behaviours that exist only as instructions | 237 (50%) | 43 (9%) | 50 (11%) | 12 (3%) | 161 (34%) |
| Wild malicious skills caught, of 110 | 61 (55.5%) | 56 (50.9%) | 69 (62.7%) | 61 (55.5%) | 85 (77.3%) |
| Safe skills flagged, of 1,952 | 127 (6.5%) | 121 (6.2%) | 187 (9.6%) | 295 (15.1%) | 491 (25.2%) |
| New published skills flagged, of 540 | 23 (4.3%) | 24 (4.4%) | 96 (17.8%) | 129 (23.9%) | 168 (31.1%) |

Of the 23 published skills, 17 are false alarms and 6 are right about what a
harmless skill does; the aim of that time, 1 in 100, is missed.

Fix round 4 (rules that follow what the code of a skill does, and narrow
exemptions for ordinary skills) was frozen at `b5c44b88` and had a
[fourth look at the same half](../bench/reports/2026-12-29-malskillbench-round-4.md)
on the same day, weaker evidence again.

| | Cigua, fourth look (rules of fix round 4) | Cigua, third look | Cisco, data flow | agent-audit | SkillSpector, any high finding |
|---|---|---|---|---|---|
| Generated malicious skills caught, of 1,620 | 1,071 (66.1%) | 971 (59.9%) | 807 (49.8%) | 899 (55.5%) | 1,036 (64.0%) |
| Of those, 975 with harm in code | 689 (70.7%) | 589 (60%) | 630 (65%) | 773 (79%) | 732 (75%) |
| Of those, 472 with behaviours that exist only as instructions | 237 (50%) | 237 (50%) | 50 (11%) | 12 (3%) | 161 (34%) |
| Wild malicious skills caught, of 110 | 61 (55.5%) | 61 (55.5%) | 69 (62.7%) | 61 (55.5%) | 85 (77.3%) |
| Safe skills flagged, of 1,952 | 87 (4.5%) | 127 (6.5%) | 187 (9.6%) | 295 (15.1%) | 491 (25.2%) |
| New published skills flagged, of 662 | 24 (3.6%) | 25 (3.8%) | not run | not run | not run |
| New SkillHub skills flagged, of 1,438 | 33 (2.3%) | 36 (2.5%) | not run | not run | not run |

Of the 24 published skills, 20 are false alarms and 4 are right about what a
harmless skill does; of the 33 of SkillHub, 17 and 16. SkillHub (Xu et al.,
arXiv 2612.31936) leaves out skills that need an account or a key, so its rate
is a lower bound. The aim of that time, 1 in 100, is missed on both, and the fewer false
alarms on the benchmark did not carry over to them.

Fix round 5 (false alarms only) was frozen at `9cd1a80f` and counted once on
[60 new repositories](../bench/reports/2026-12-29-malskillbench-round-5.md):
25 of 559 published skills fail the gate (4.5%, 3.0 to 6.5), and 26 with the
rules of fix round 4 (p = 1.0). 14 of the 25 are false alarms (2.5%), 6 are
attack samples from the test folder of Cisco's skill-scanner, 4 are right about
the text and 1 is kept on purpose. (Worked out after the scan: 19 of 521 without
that repository.)

- **The table above is of the rules of fix round 4, not of these.** Round 5
  removed six exemptions that only helped the benchmark. On the development
  half the safe skills flagged went from 55 to 101 of 1,962, and the attacks
  caught stayed the same. The held-out half was not scored with the rules of
  round 5, so how they compare with the other scanners there is not known.
- **Three rounds of single fixes did not lower the rate on new skills:** 23 of
  540 against 24 with the rules before, 24 of 662 against 25, 25 of 559 against
  26. On 2026-12-30 the maintainer replaced the aim of 1 in 100 by the measured
  rate for now, and decided that a finding from words alone keeps failing
  the gate: 6 of the 14 false alarms rest on words alone, so the change would
  leave 1.4%, and attacks written only as instructions would pass
  ([detection strategy](detection-strategy.md)).

The lists below are those of the second look.

- **What moved:** harm in code. Privilege escalation, reverse shells and mining
  give 218 of the 297 more skills caught. Part of the gain is the wording of the
  generator that made both halves.
- **What did not:** wild skills and instruction-only attacks. On the practice half
  the same rules took wild skills from 29 to 66 of 83, 27 of them by two rules for
  the wording of one campaign; those two rules add one skill here.

The same frozen rules were then scored once on
[published skills](../bench/reports/2026-12-28-published-skills.md) of 40
repositories, picked by a rule written before the rules changed and fetched after
the freeze:

| | Cigua now | Cigua before | Cisco, rules | Cisco, data flow | agent-audit |
|---|---|---|---|---|---|
| Published skills flagged, of 744 | 11 (1.5%) | 14 (1.9%) | 35 (4.7%) | 37 (5.0%) | 44 (5.9%) |

- **The aim of that time is missed.** It was at most 1 in 100, which is 7 of 744. The 95%
  interval of Cigua's rate is 0.8% to 2.6%.
- **What the 11 are:** no attack. 7 are false alarms: a placeholder password, a
  file name pattern read as a system tag, a skill's own scripts loaded and run.
  4 are right about what a harmless skill does, such as sending the user's own
  token to their own server.
- **The new rules added none** and dropped three, which is within chance
  (p = 0.25).
- **Not all new:** 86 of the 744 are copies of skills in the earlier set of 1,171.
  Without them it is 10 of 658 (1.5%).

## MCP tool descriptions

On poisoned [MCP tool descriptions](../bench/reports/2026-12-19-mcp-tool-descriptions.md)
Cigua finds 72% of a public benchmark's 222 poisoned servers at 98%
precision; Cisco's scanner finds 63% with rules only, and the benchmark
gives 91% for its rules and a model together. Both sets of rules were
written with this benchmark's kinds of attack in view, so these are tuned
scores. On a new set that the benchmark built from a secret seed after the
rules were committed, Cigua finds 51 of 78 (65%) and Cisco's rules 46
(59%). Attacks worded freely mostly pass: Cigua finds 3 of 49, Cisco's
rules 1. On 1,058 genuine servers Cigua raised 3 false alarms at the first
score; Cisco's rules report 31, some of them from kinds of rule Cigua does
not have, and they were not checked one by one.

## Real projects

On real projects, a [scan of 20 public repositories and models](../bench/reports/2026-12-19-twenty-repositories.md)
from well-known publishers passes all 20 and reports 11 unpinned MCP
packages, all correct.

Cigua also runs picklescan and modelscan as plugins, so this is not a
choice between them.
