# Wild skill test: malicious skills that no Cigua rule was written from

**Draft of 2026-12-29. Not approved by the maintainer, and nothing has been
gathered.** It is written so that it can be committed before any skill is
fetched. The sources were read as index pages, file listings and small
manifests only; no sample was downloaded.

## Purpose

A catch rate for Cigua's skill check on malicious skills from the wild that
no Cigua rule was written from and, from the second set on, on skills first
reported after the rules were frozen. The
[MalSkillBench test](../malskillbench/PROTOCOL.md) cannot give it any more:
its held-out half has been looked at three times, and its wild skills are a
few campaigns with many copies.

## Sources

Fixed here. A source added later starts a new numbered set.

1. Datadog's
   [malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset),
   folder `samples/ai-skills/` (Apache-2.0; its manifest lists 204 entries,
   added in March 2026 and checked by a person), at the commit recorded when
   this file is approved.
2. Skills named in a public write-up of a security vendor or in a paper,
   where the write-up gives a name and a publisher or a content hash, and
   the files can be had from a public repository or archive at a commit.
   Each write-up is listed in `reports.tsv` (address, date, organisation)
   before its skills are fetched.
3. Sets that authors share on request, recorded as such.

Not sources: MalSkillBench, MaliciousSkillBench and what they take in;
SkillTrustBench; the test files of other scanners; the verdict of a lookup
service alone; content that a registry has blocked and asks not to be
copied.

## Sets

- **Set 1, "unseen":** any report date.
- **Set 2 and later, "after the freeze":** a skill counts only when its
  first public report is dated after the freeze commit of the rules being
  scored. The report date is the earliest one in any listed source.

## What counts as a confirmed malicious skill

All three:

1. a named organisation or paper calls this skill malicious, or Datadog's
   manifest lists it;
2. its files are obtained and their SHA-256 recorded;
3. one check by hand, written as one line for each skill in `labels.tsv`,
   names the harmful behaviour with the file and line, or names the outside
   payload that the skill tells its reader or the agent to run.

A skill that fails the third point is listed as not confirmed and is not
scored. The check is made without running Cigua on the skill.

## Left out, each with a count in the report

- proofs of concept, demonstrations and scanner test files;
- skills that are vulnerable and not malicious;
- a skill whose content digest, or whose `SKILL.md` text ignoring case and
  spacing, is in MalSkillBench, in an earlier set of this protocol or in a
  published set used for tuning;
- skills that cannot be fetched, and skills with no `SKILL.md`.

## One content, one campaign

A content digest (the recipe of `content()` in `../malskillbench/skills.py`)
counts once.

Two skills are of one campaign when they share any of these: a publisher
account; a host, address, paste or wallet that the campaign has to itself
(a shared platform such as a code host or a paste site links two skills
only by the full address or identifier, never by its host name alone); the
hash of a payload; or a `SKILL.md` or script text that differs only a
little, by a measure and a threshold fixed here before the set is gathered.
Campaigns are the connected groups, computed by a script, with each link
written to `campaigns.tsv`.

A campaign with one member in MalSkillBench's development half, or reported
before the freeze for set 2 and later, is seen as a whole and reported
apart. No campaign is split.

## The numbers to quote

Skills that fail the gate (a high or critical finding), with a Wilson 95%
interval:

- of all confirmed skills, each content once;
- by campaign: the share of a campaign's skills caught, averaged over the
  campaigns, so that one campaign of many copies counts once.

The other scanners of the MalSkillBench protocol are run on the same files,
with no model, no key and the network denied. Once an indicator feed exists
([ADR-0086](../../../docs/adr/0086-skill-indicator-feed.md)), the same
numbers are given with a feed frozen before the set's cut-off, and exact,
network and near-copy matches are shown apart from the rules.

## Once

Each set is scored one time, with a scanner frozen at a recorded commit.
After that it is seen data: rules and the feed may be written from it, and
the next round needs a new set.

## Storage

Samples are malware. They are kept outside the repository, encrypted, and
are never run. The repository holds manifests, digests, labels and the
addresses of reports.

## What the maintainer has to decide before this is approved

1. Whether samples of live malware are fetched and kept on this machine or
   on another one.
2. Whether authors are asked for their sets (the 157 skills of
   [Liu et al.](https://arxiv.org/abs/2602.06547), from two marketplaces
   that MalSkillBench does not cover, are the most independent source found).
3. Whether the campaign on skills.sh that JFrog and Snyk reported on
   2026-12-21 and 2026-12-22 can serve as a set: that depends on whether
   anyone read those reports while writing rules.
