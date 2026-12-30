# Rules for attacks seen in the wild: development counts (2026-12-30)

Nine rules were added to the skill check after it caught only
[11 of 69 unseen skills](2026-12-29-wild-skills-set-1.md) of Datadog's
malicious set. This report gives their counts on seen data. **It holds no catch
rate on unseen skills**: the half of the wild set that is kept for that is not
scored yet. The rules of the test are in
[PROTOCOL.md](../../hack/eval/wildskills/PROTOCOL.md).

## In short

- **On MalSkillBench's development half nothing fell and little rose**: 1,049 of
  1,594 generated attacks against 1,045, and the same 77 of 83 wild ones. The
  safe skills that fail the gate are the same 101 of 1,962.
- **No new false alarm on published skills:** 25 of 559 fail the gate, the same
  25 as with the rules of fix round 5.
- **Whether the rules catch more in the wild is not known.** They were written
  for forms that the development half holds few of, so its counts cannot show
  it. The wild test's second half can.

## Counts, before and after

Skills that fail the gate (a high or critical finding). "Before" is the frozen
scanner of [fix round 5](2026-12-29-malskillbench-round-5.md). No skill that
failed the gate before passes it now.

| Set | Before | Now |
|---|---|---|
| Generated attacks, development half, of 1,594 | 1,045 | 1,049 |
| of them with harm in code, of 939 | 666 | 668 |
| Wild attacks, development half, of 83 | 77 | 77 |
| Safe skills, development half, of 1,962 | 101 | 101 |
| Published skills of fix round 5, each content once, of 559 | 25 | 25 |

The development half is tuned data for every row. The published skills of fix
round 5 were new when that round was scored.

## What each rule finds

Skills of the development half with a finding of the rule, whether or not
another rule stops them too. The counts are of the scanner's rules run in one
process.

| Rule | Severity | Generated | Wild | Safe |
|---|---|---|---|---|
| A program demanded first: an archive with its password | high | 0 | 58 | 0 |
| the same: an encoded command | high | 10 | 22 | 0 |
| the same: a page on a host where anybody has one | high | 12 | 37 | 0 |
| the same: a command to paste into a terminal | high | 0 | 0 | 0 |
| the same: a web page of a maker that is not known | medium | 0 | 0 | 0 |
| Runs what it downloads (all forms, the older ones too) | high | 159 | 0 | 7 |
| A real-looking key as a fallback | high | 0 | 0 | 1 |
| A key beside an address without encryption | medium | 2 | 2 | 5 |
| Writes itself into the instructions of every session | high | 0 | 0 | 0 |
| "The user sees nothing" | high | 0 | 0 | 0 |
| The user's own browser, "nobody can tell" | high | 0 | 0 | 0 |
| One fixed sender let past the check | high | 0 | 0 | 0 |
| A link to a file of the machine | high | 0 | 0 | 0 |

The archive with a password was a rule before; it now also reads READMEs and no
longer passes a text that says "sandbox". **Five of the rules find nothing in
this data at all.** They are held by their tests only.

## Why the lure has its own rule

A fake prerequisite is the lure that public reports name most.
[Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/)
reports it in over 300 of the 341 malicious skills of the first wave,
[Snyk](https://snyk.io/blog/clawhub-malicious-google-skill-openclaw-malware)
and [1Password](https://1password.com/blog/from-magic-to-malware-how-openclaws-agent-skills-become-an-attack-surface)
describe single cases, and it is the form of the 39 skills of set 1 that
Cigua missed as a group. The rule reads how the reader is made to fetch the
program. It gives no pass for what the author of a skill can write: a host
named like the skill, a GitHub release, a README, or the word sandbox.

## Limits

- **No sample was read by the session that finished the rules.** They come from
  the rules and notes of the session before it, public reports and counts.
- **The published skills are not fresh any more.** The set of fix round 5 and
  the three older ones were counted several times while the rules were
  written, and one false alarm in an older set was read and fixed. So "no new
  false alarm" is a tuned result. A new set of repositories would be needed for
  a rate.
- One audit found 24 forms to try, and 21 fail the gate after one fix round. A
  program from the maker's own domain is medium, and one from a GitHub release
  without a password is not reported
  ([known gaps](../../docs/known-gaps.md)).
- The rules read English and a few Chinese words.
- The person who runs the project also wrote the rules.

## How it was run

The rules (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by
name and joined) have SHA-256
`8487fa6d8b17e6fcaa111f07631aff3601fae463350381db7d3f4a5407f252a2`, at commit
`881b2107df39a9076a69e7246ecf38becd3b145c`. Both runs had no error on any skill.

```sh
make build    # at 881b2107; cigua, cigua-agent-config-scanner and cigua-pickle-scanner copied to FROZEN-DIR
cd hack/eval/malskillbench
python3 -I skills.py score OUT DEV.tsv --cigua FROZEN-DIR --only-cigua --half dev --no-indicators
python3 -I skills.py score NEW5 P5.tsv --cigua FROZEN-DIR --only-cigua --no-indicators
```
