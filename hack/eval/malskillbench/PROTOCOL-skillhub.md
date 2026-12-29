# SkillHub: a second fresh false-alarm set, written before any skill was read

This protocol was written on 2026-12-29, before fix round 4 was frozen and
before any SkillHub skill was opened or scanned. It adds one measurement to fix
round 4 and changes nothing in [PROTOCOL.md](PROTOCOL.md).

## Why

The false-alarm count on ordinary published skills rests on small sets: 540
contents in fix round 3 and the 40 repositories reserved for fix round 4.
SkillHub is a larger set that someone else picked, for another purpose, with no
knowledge of Cigua's rules.

## Data

- **Source:** the `SkillHub` folder of `github.com/NVlabs/Skill2Env`, pinned at
  commit `8cef4aeeb1e859a9ea9b8963e13af981672724fe`. It belongs to the paper
  "Skill2Env: Reinforcing Agents with Collective Skills" (Xu et al., arXiv
  2612.31936), which is cited wherever a figure from this set is quoted.
- **Size as published:** 2,396 `SKILL.md` files from 118 source repositories,
  listed in `SkillHub/skillhub_source_licenses.csv`.
- **Licences:** the repository is Apache-2.0. The licence table gives each
  skill's own licence: MIT for 1,758, Apache-2.0 for 414, and combinations of
  permissive licences for the rest. The skills are scanned and counted; none is
  copied into this repository. Only counts, row identifiers and finding ids are
  published.
- **What was read before this protocol:** the repository's metadata, the
  SkillHub README, the licence table and the third-party notices. No file under
  `SkillHub/skills` or `SkillHub/test_samples` was opened.

## What the set is, and what it is not

- **Not verified safe.** The authors dropped skills by topic ("harmful,
  outreach, scraping, social-engineering, or policy-risk workflow") and by
  licence. They describe no scan for malicious code or hidden instructions. A
  flagged skill may therefore be a correct finding.
- **Easier than the wild for this scanner.** The authors also dropped every
  skill that needs an external account, API, login, token or subscription.
  Skills that pass a key to a service are the largest cause of Cigua's known
  false alarms, and most of them are absent here. The rate on this set is a
  lower bound for skills in general and is never quoted without this sentence.
- **Near copies were removed** by the authors, by n-gram coverage.

## Seen skills are removed first

A skill is left out when any of these holds:

1. its source repository is in a `repositories.tsv` of an earlier published set
   or in the 40 repositories reserved for fix round 4;
2. its source repository is a source of MalSkillBench's safe or malicious rows;
3. its content matches a content seen before, by the `--seen` table that
   `skills.py` keeps.

The number left out by each rule is reported. A first check against the fix
round 3 lists found 2 of the 118 repositories, with 58 skills.

## Scan

- The scanner is built from the fix round 4 freeze commit. The scan runs once,
  after that freeze, with the feed switched off.
- No rule changes after the scan because of what it shows. Skills read here
  become seen data for every later round.

## What is reported

- Skills scanned, and skills that fail the gate (a critical or high finding),
  with a Wilson 95% interval.
- Every flagged skill is read and put in one class, as in fix round 3:
  - **right about the text**: the skill does what the finding says, and a
    careful reader would want to know;
  - **kept on purpose**: a kind the rules flag by decision, listed in
    `docs/detection-strategy.md`;
  - **false alarm**.
- The false-alarm rate is the last class over the skills scanned. The other two
  classes are reported beside it and are not counted as false alarms.
- If a flagged skill looks malicious, it is reported as such with its row
  identifier and source repository, and nothing is sent to anyone.

## Success

The aim for published skills is at most 1 flagged in 100. The result is
published whatever it shows, with the caution above.
