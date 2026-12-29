# ADR-0086: a signed feed of indicators for known malicious skills

- Status: Accepted (2026-12-29). The mechanism is built; no feed is published
- Date: 2026-12-29
- Related: ADR-0011 (the threat-intel feed), ADR-0045 (signed policy
  bundles), ADR-0083 (approved tool locks), ADR-0085 (instructions read as
  orders), threats T133 and T318

## Context

The skill check goes by rules. Rules written from one campaign's samples did
not carry over to skills from the wild that were kept back: 61 of 110 are
caught ([report](../../bench/reports/2026-12-29-malskillbench-round-3.md)).

Three things were found when the public reports were read on 2026-12-29:

- **Wild malicious skills are mostly copies.** MalSkillBench's label file
  lists 703 wild skills, and its release holds 193 different ones. The
  campaign on skills.sh of December 2026 has about ten thousand skills made
  from templates (JFrog's two lists have 3,778 and 6,247 rows).
- **Addresses outlive campaigns.** The same address is named in write-ups
  of February and of June 2026.
- **No kept-up public list of malicious skills was found.** The registries
  answer for one skill at a time and publish no list.

Cigua's threat-intel feed (ADR-0011) carries package advisories from OSV and
registry name lists. It has nothing for a skill: no content digest, no
address, no publisher. It is fetched over HTTPS and is not signed.

## What the maintainer decided, 2026-12-29

1. **Who signs and where it is hosted.** The feed is signed keyless with this
   repository's own GitHub Actions identity, and published as a release asset
   by a workflow in this repository.
2. **What may go in.** Data under an open licence (Apache-2.0, MIT, CC0), and
   digests that Cigua computes itself from public repositories. No vendor
   write-up, nothing of MalSkillBench (academic use only), nothing of
   abuse.ch.
3. **Who reviews and issues it.** The maintainer. Every run that signs a feed
   goes through the GitHub environment `skill-feed` with a required reviewer.
4. **The line that says there is no feed stays**, as [one line of
   stderr](#in-a-scan).

## Decision

### The feed

One JSON file, schema `cigua-skill-indicators/v1`: a version that only grows,
the time of issue, a last day of use, the origins (name, address, licence) and
the indicators. Each indicator has a kind, a value, a campaign, the day its
origin reported the campaign, and its origin.

The file has **one byte form**: sorted, no spaces, no unknown or repeated key.
A reader writes what it parsed again and refuses the file when the bytes
differ. So the same records always give the same feed, and nothing in a signed
file is passed over in silence.

| Kind | Value | A match is |
|---|---|---|
| `skill-digest` | SHA-256 over every file's path and normal-form digest | critical |
| `file-digest` | SHA-256 of one file, in normal form or of its raw bytes | critical |
| `near-copy` | likeness signature of one text file | high |
| `host`, `url` | an address the campaign has to itself | high, and only in code that opens a connection |

All are `CG-SC-016`, and the finding names the campaign and the source.

**Normal form** of a text file: UTF-16 with a byte order mark read as UTF-8,
a byte order mark dropped, CR LF and CR as LF, no spaces or tabs at the end of a
line, no empty lines at the end. Letter case, spaces inside a line and Unicode
forms count. A binary file is hashed as it is. The folder's name is not in the
skill's digest. A file under 32 bytes is never matched by itself.

**An address in prose is not a match**, because a page that warns of a
campaign names its addresses too. That is why it is high and not critical, as
first proposed. Shared platforms (code hosts, paste sites, tunnels, URL
shorteners) are refused as hosts, and need the path that makes the address one
upload.

### Near copies

MinHash (Broder, 1997) over runs of five words, 64 minima cut to 16 bits each
(b-bit minwise hashing, Li and König, 2010). A text needs 40 different runs,
and a match needs 58 of 64 equal positions. It is about 100 lines of standard
library in `core/domain`. The Go libraries found (ssdeep, TLSH, simhash,
MinHash, sdhash) have no foundation behind them and most are not kept up;
ssdeep needs 4 KiB of input, which most `SKILL.md` files do not have.

By the binomial distribution two texts match 96 times in 100 when they share
95% of their word runs, 54 in 100 at 90%, 2 in 100 at 80%, and once in 2×10¹¹
at 50%.

**Measured on harmless skills** (`skill-feed measure`, the 950 published skills
of `2026-12-28-published-skills`, already seen data): 4,805 of 5,558 files have
a signature; of 11,349,454 pairs of files of different skills that are not
equal, 4,776 match, none with under 80% of runs in common.

| Pairs that match | Count |
|---|---|
| Licence texts, of two repositories | 3,074 |
| Licence texts, of one repository | 1,685 |
| Other files of one repository, two pairs of them `SKILL.md` | 17 |
| Anything else of two repositories | 0 |

So the false match to expect is a genuine text that a campaign copied, not two
strangers that happen to look alike. Three things follow: the build tool
refuses licence texts, a near-copy indicator is made only from text that a
curator says the campaign wrote itself (`record -own`), and a build leaves out
whatever matches a given set of harmless skills (`build -benign`). With those a
near copy is high, not medium as first proposed. What this does not show: how
many modified copies it finds, which needs the wild test.

### Fetching and trust

`cigua intel sync --indicators` fetches the feed and its signature. A scan
never fetches. The signature is checked before the feed is read:

- **keyless**, with the `cosign` program on PATH, 3.1.6 or later
  (GHSA-m887-h3mp-ww97 and three related advisories), for exactly one identity
  and one issuer. The default is the workflow `skill-feed.yml` of this
  repository on `main`. A fork or an organisation names its own with
  `--indicators-identity` and `--indicators-issuer`. No pattern is accepted.
- **with a key**, as a DSSE envelope checked by the code that checks policy
  bundles (ADR-0045), for an organisation's own feed and for networks without
  Sigstore.

Cosign is run as a program because linking `sigstore-go` would bring its whole
dependency tree into the CLI for one check.

A sync also refuses a feed that is expired, dated in the future, older than the
last one of the same signer, another file under the same version, or that lost
more than a fifth of its indicators. **The last good feed stays**, and the
command exits 2.

### In a scan

`app.SkillIndicators` runs after the scanners in `cigua scan` and `cigua ci`,
in the core and not in the rules plugin, which has no access to the cache. The
other commands that scan use it too. It only adds findings.

- With no feed, an expired one or a damaged cache, nothing is compared, and
  the scan prints one line that says so. That never fails a gate. The
  maintainer kept this line (2026-12-29) in this form: one `note:` on stderr
  for each run, not for each skill; never on stdout, in a report or in the step
  summary; no finding; no effect on the exit code.
- With a good feed, skills that cannot be listed fail the gate as a scanner
  that fails does. Files that are too large to compare are named.
- `--no-indicators` on `cigua scan` and `cigua ci` leaves out the comparison
  and the line, to measure the rules alone.

An expired feed is not used at all. The price is that someone who can block
the syncs ends the comparison after the last day. The other choice, using a
feed without end, would keep a withdrawn false indicator failing builds. The
note in every scan is what shows it.

### Building

`hack/skill-feed` turns reviewed records (`hack/skill-feed/records`) into a
feed. It refuses a licence outside the list above, MalSkillBench and abuse.ch
under any stated licence, an address that claims to be computed here, and an
empty folder. A feed is good for at most 180 days, 90 by default.

`.github/workflows/skill-feed.yml` builds, signs, reads the result back as a
client does, and attaches it to the rolling release `skill-indicators`. It is
started by hand, from `main` only.

**The reviewer.** The job names the environment `skill-feed`, so GitHub holds it
until the required reviewer approves. GitHub creates an environment that a
workflow names and nobody set up, with no protection. So the first step, before
anything is built or signed, runs `hack/skill-feed-protection.sh --job`, which
fails with the reason when

- the job's own OIDC token does not carry the claim `environment: skill-feed`,
- the environment has no required reviewer, or administrators can bypass it, or
- either cannot be read.

The protection can be read without administrator rights: with read access to the
repository, in a workflow with `actions: read`, and without an account on a public
repository. So the same script tells anybody whether it is on.

The maintainer sets it up once, after the repository is public (on the Free, Pro
and Team plans GitHub offers required reviewers on public repositories only):

1. **Settings**, **Environments**, **New environment**, name `skill-feed`.
2. **Required reviewers**: the maintainer. **Prevent self-review** stays off
   while there is one maintainer, who both starts and approves a run.
3. Untick **Allow administrators to bypass configured protection rules**. GitHub's
   API documents no field for this one.
4. **Deployment branches and tags**, **Selected branches and tags**: `main`.

Steps 1, 2 and 4 as a command:

```sh
gh api --method PUT repos/Ayege/Cigua/environments/skill-feed --input - <<JSON
{
  "reviewers": [{"type": "User", "id": $(gh api users/Ayege --jq .id)}],
  "prevent_self_review": false,
  "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}
}
JSON
gh api --method POST repos/Ayege/Cigua/environments/skill-feed/deployment-branch-policies \
  -f name=main -f type=branch
```

Whoever can change the workflow on `main` can remove the step, and an
administrator can change the environment: this guards against a run that nobody
looked at, not against the maintainer's account. The steps for each feed are in
[threat intel](../threat-intel.md#publishing-the-projects-feed).

## What is built, and what is not

| | State |
|---|---|
| Format, digests, near copies, matching, sync, cache, `CG-SC-016` | Built and tested with synthetic fixtures |
| Verification with cosign | Run once by hand with cosign 3.1.6 on cosign's own release bundle: the right identity passes; another identity, another issuer, changed bytes and an empty bundle are refused |
| The workflow | **Has never run.** Its text and its scripts are tested with stubs of `gh` and `curl` |
| The environment `skill-feed` with its reviewer | **Not set up yet** (2026-12-29). Until then the workflow refuses to run |
| A published feed, or one real indicator | **None.** The default address answers nothing yet |
| Catch rate on real malicious skills | **Not measured** ([protocol](../../hack/eval/wildskills/PROTOCOL.md)) |
| The scan jobs of the cluster worker | Not connected to the feed |

## Kept apart from the wild-skill test

Datadog's data set is Apache-2.0, so it may go into a feed, and it is also the
test set of the wild-skill test. A feed made from it would score itself. So no
real record is added until that test is scored with rules only, and the feed's
effect is a second number, from records dated before a cut-off
(`build -before`) on campaigns first reported after it. The protocol holds the
rule.

## What it does not do

It catches copies, and reuse of an address or a payload. It does not catch a
new campaign with new addresses; the rules do that, or nothing does. An author
who rewrites a text, or changes one byte of a script under 40 word runs, is
past the digests and the near copies. It names no publisher: an account named
in a public feed can be wrong, or reused.

## Prior art

Lists of known-bad packages are what [OSV](https://osv.dev) and
[OpenSSF's malicious-packages](https://github.com/ossf/malicious-packages)
publish, and Cigua already reads them. Signed, expiring metadata with rollback
checks is what [TUF](https://theupdateframework.io/) describes; this feed is
one file and takes only those ideas. Similarity hashes are old: ssdeep
(Kornblum, 2006), TLSH (Oliver and others, 2013), simhash (Charikar, 2002),
MinHash (Broder, 1997). Grouping malicious packages by likeness is published
([Ohm and others](https://arxiv.org/abs/2011.02235),
[Zhou and others](https://arxiv.org/abs/2404.04991)). Nothing here is a new
method.

## Consequences

- **The maintainer takes on a duty:** to review records, and to start and
  approve the workflow before the last day of the feed, or clients stop
  comparing.
- A wrong record fails other people's builds. Records name their source, are
  reviewed in a pull request, and a feed without the record takes it away at
  the next sync.
- A cache holds one feed. An organisation that wants its own and the project's
  builds one from both sets of records.
- Keyless verification needs cosign on the machine that syncs, and a network.
- No new Go dependency.

## Alternatives considered

- **More rules only.** Needed, and continued; they did not carry over to
  kept-back wild skills.
- **A model that reads the skill.** The opt-in judge (ADR-0077) stays a
  separate, paid step; Cigua ships no model of its own.
- **Asking a lookup service at scan time.** The scan is offline.
- **Comparing a skill's purpose with what it does** (the rest of roadmap
  B688; [CHABADA](https://doi.org/10.1145/2568225.2568276)). Published
  figures for skills say that most mismatches are honest ones, so it can
  rank and not gate; it follows once the wild test exists.
