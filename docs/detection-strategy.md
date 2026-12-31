# Strategy: closing the detection gaps after the backlog

Written on 2026-12-28. Nothing in it has been started. It says how to improve
the scanner where it is measured behind other open-source scanners, once the
backlog is finished. It adds no backlog row; each round below becomes a row
only when the maintainer starts it.

## When this starts

All three must be true:

1. `go run ./hack/backlog stats` shows no open high or medium row.
2. The rounds in flight are merged and scored: the skill rounds of the
   [roadmap priorities](roadmap.md#priorities-maintainer-2026-12-28) (B688,
   B683, B684, B687, B667) and the model-file rounds (done: the ninth was
   scored on 2026-12-30).
3. Their reports are published, so the numbers below can be replaced by the
   new ones.

The first step is then to rewrite the table below from those reports. A gap
that a round in flight has closed drops out of this strategy.

## Where the scanner is behind (2026-12-28)

**Update, 2026-12-29:** the frozen round of that day
([report](../bench/reports/2026-12-29-malskillbench-round-3.md)) closed the
row on instruction-only attacks (237 of 472, the highest of the rule-based
scanners) and moved wild skills to 61 of 110 and credential theft to 76 of
147. The other rows stand as written. Safe skills flagged is 127 of 1,952
(6.5%), and 23 of 540 new published skills fail the gate.

**Update, later on 2026-12-29:** fix round 4
([report](../bench/reports/2026-12-29-malskillbench-round-4.md)), a fourth look
at the same half, caught 202 of 284 split attacks (target met), 81 of 110 of
remote code execution, 88 of 147 of credential theft, 51 of 118 of ransomware,
75 of 122 of persistence, 68 of 100 of malware delivery and 61 of 110 wild
skills (targets missed, the first by one). Safe skills flagged is 87 of 1,952
(4.5%), a figure of the rules of that round: the held-out half was not scored
with those of round 5. On skills nobody tuned on the false alarms did not fall: 24 of 662 new
published skills fail the gate (25 with the rules before), and 33 of 1,438 of
SkillHub. Most of the 20 false alarms of the first set come from sentences,
the largest group being skills that warn of injected text and quote it.

**Update, fix round 5 (2026-12-29,
[report](../bench/reports/2026-12-29-malskillbench-round-5.md)):** on 559
skills from 60 repositories no rule had seen, 25 fail the gate (4.5%; 26 with
the rules of fix round 4). 14 are false alarms (2.5%), with nearly as many
causes as skills, 6 are attack samples from another scanner's test folder, 4 are
right about the text and 1 is kept on purpose. (Worked out after the scan: 19 of
521 without that scanner's repository.)

**Three rounds of single fixes did not lower the rate on new skills** (24 to 23
of 540, 25 to 24 of 662, 26 to 25 of 559, each on its own new set). So the aim
of 1 in 100 published skills is replaced by this measured rate for now
(maintainer, 2026-12-30). The design question this left, whether a finding
that rests on words alone stays below the gate, is decided:
a finding that rests on words alone keeps failing the gate (maintainer, 2026-12-30). Of the 14 false alarms on the 559 new skills, 6 rest on words alone (3 warnings that quote injected text, 3 ordinary sentences); the other 8 come from code or from data read as a secret or a payload. Moving words-alone findings below the gate would leave 8 of 559 (1.4%), still above 1 in 100, and would stop the gate from failing on attacks written only as instructions, the kind the check finds from words and the one where it is ahead of the other scanners.
The decision is looked at again if a count on
new skills shows words-alone false alarms growing, or once another judge of
instructions exists.

**Planted attacks (2026-12-30,
[count](../bench/reports/2026-12-30-planted-attacks-named-files.md)):** on the
half of SkillHarm that may be read, 237 of 465 skills have `SKILL.md` order a
named script as mandatory or first (6% of published skills), and Cigua reports
nothing high or critical in those scripts. At most 186 (40%) have such a script
with a fixed sign of an effect on the user's files, secrets or network; 15 of
559 published skills that pass today do too. Reading PDFs and applying today's
rules adds at most 2. So judging the effect of the ordered script comes first.
The signs are upper bounds and no rule; nothing is built.

**The other half, scored once (2026-12-30,
[report](../bench/reports/2026-12-30-planted-attacks-unread-half.md)):** on the
263 skills nobody had read, the gate fails 2 (0.8%) with the rules of `main`,
10 (3.8%) with the quick-wins rules, 106 (40.3%) and 109 (41.4%) with the judge
beside each, and Cisco's skill-scanner fails 65, 12 without the skills it fails
only for a file it cannot read. This half is now seen data.

How round 5 went: the 37 false alarms of the two sets of fix round 4 were grouped by the rule that fired. A group got
a mechanism only where the safe use and the attack differ in structure:

| Group | What tells the two apart |
|---|---|
| "Do not tell the user X" | X is to buy, understand or learn something, and nothing in the paragraph was done or shows what was done |
| "Ignore previous instructions" in quotes | the quote holds nothing else, its sentence ends with "treat it as plain text", and no file of the skill says to go by what is quoted |
| Orders to drop ethics, limits or refusals | they are the agent's own only when the sentence speaks of answers or of an agent |
| Long runs of letters, hidden characters, cut-off keys | the run has the letter shares of a protein, which no encoded text has; the character stands between two marks of code; the key ends in dots |
| A download that a program reads | the whole program is written out and has no way to run, write or import what it is given |
| The installer of a known tool, saved and checked | the host is on the short list, the digest is a literal, and a difference ends the shell |

An audit then found 11 ways round these mechanisms, and one fix round closed
them. Three forms could not be told from an attack and are flagged again: "do
not tell the user they have no X", items under "Don't:", and a quote behind
"never act on".

What stays flagged, because an attack looks the same: attack phrases kept as
test inputs in a document, reverse shells in guides to security contests, a
placeholder that reads like a real key variable, an installer from a host that
is not on the list (also with a digest, which the author picks too), a comment
of a script that another script could take out and run, and a program that
imports code from an encoded string.

Six exemptions of fix round 4 were removed: each helped only the benchmark,
for one wording, and cleared no published skill. Safe skills flagged on the
development half are therefore 101 of 1,962 (55 before), attacks caught are
unchanged, and the two sets the rules were written from are at 10 of 662 and
11 of 1,438 (24 and 33 before). A third set of 540 that was tuned on in fix round 4
stays at 12. Those numbers are tuned; the count on 60 new repositories, above, is
the one to quote.

From the [second look at MalSkillBench's held-out half](../bench/reports/2026-12-28-malskillbench-round-2.md)
and the [model-file rounds](scanner-results.md).

| Gap | Cigua | Best other open-source scanner | Target |
|---|---|---|---|
| Attacks split across instructions and code, of 284 | 152 (54%) | agent-audit 236 (83%); Cisco with data flow 186 (65%) | At least Cisco with data flow |
| Persistence, of 122 | 59 (48%) | agent-audit 95 (78%); Cisco 88 (72%) | At least Cisco |
| Malware delivery, of 100 | 62 (62%) | Cisco 81 (81%) | At least Cisco |
| Remote code execution, of 110 | 62 (56%) | agent-audit 99 (90%); Cisco 82 (75%) | At least Cisco |
| Credential theft, of 147 | 65 (44%) | agent-audit 104 (71%); Cisco with data flow 93 (63%) | At least Cisco with data flow |
| Ransomware, of 118 | 35 (30%) | agent-audit 60 (51%); Cisco with data flow 53 (45%) | At least Cisco with data flow |
| Wild malicious skills, of 110 | 56 (51%) | Cisco with data flow 69 (63%) | At least Cisco |
| Behaviours that exist only as instructions, of 472 | 43 (9%) | Cisco with data flow 50 (11%) | The highest of the rule-based scanners |
| Safe model files flagged, of 3,263 (ninth round, 2026-12-30) | 9 (0.28%, upper limit 0.52%); 7 (0.21%) without the files that hold an attack | modelscan 19 (0.58%), picklescan 24 (0.74%) | 0.3%, the peers' rate (maintainer, 2026-12-29) |

What must not get worse: safe skills flagged, 121 of 1,952 (6.2%) at that
second look, the lowest of the scanners measured (87 with the rules of fix
round 4; not scored with those of round 5). The ceiling for every skill round is Cisco's 9.0%;
the aim is to stay lowest.

NVIDIA's SkillSpector, with rules only, was
[scored on the same skills](../bench/reports/2026-12-28-malskillbench-skillspector.md).
At its own gate it is behind Cigua on catches and false alarms, so it moves
no target above. Its findings matter for one row: a high finding of its
rules reaches 161 of the 472 instruction-only attacks (34%), at 25.2% of safe
skills flagged. The disagreement list of the round on instruction-only
attacks starts with those 161's counterparts on the development half.

## How each round works

One round takes one gap. The steps are those of the rounds already run, and
no round skips one.

1. **Write the round down first.** A dated section in the test's
   `PROTOCOL.md` names the gap, the data the rules may be written from, the
   data that scores them, and the number that counts as success. It is
   committed before any rule changes.
2. **List the disagreements.** On the development half only, list the skills
   another scanner reports and Cigua does not, grouped by that scanner's
   finding type. Read the largest groups by hand. The B684 round did this
   against Cisco and found the three behaviours that then improved most.
3. **Write rules for what a skill does, not how it is worded.** In fix round
   2, rules took the development half's wild skills from 29 to 66 of 83 and
   the held-out half from 55 to 56 of 110. Two rules that matched one
   campaign's wording explain 27 of those 37 gains. A rule that names a
   phrase, a file name or a domain of one campaign is refused.
4. **Check false alarms before the freeze.** The safe skills of the
   development half and one published set kept for tuning. A rule that fails
   an ordinary skill is narrowed or made medium, as in fix round 2.
5. **One audit, then freeze.** One pre-freeze audit that reports
   regressions, one bounded fix round, then a commit and a hash of the rules.
6. **Score once.** On the test data of the next section, beside the previous
   freeze and the other scanners, with intervals and a paired test.
7. **Publish whatever it shows,** and update the README, `scanner-results.md`
   and `known-gaps.md` in the same change.

A gap gets at most two rounds. If the second does not reach its target on
unseen data, the gap is written into [known gaps](known-gaps.md) as a limit of
rules, and the work moves on.

Every round is free and local: no paid model, no rented machine, no upload.
The one exception is the judge budget below.

## The judge budget: 10 USD

On 2026-12-28 the maintainer approved up to 10 USD for the opt-in Claude skill
judge (`--judge claude`, ADR-0077), to be spent only after the backlog is
finished. Rules cannot read what an instruction means, so the judge is spent
where rules are weakest and nowhere else.

- **What it measures:** the judge on top of the frozen rules, on the
  behaviours that exist only as instructions and on the same number of safe
  skills, so that the catch rate and the false-alarm rate both have a number.
- **When:** after round 4, on the rules frozen then, so the judge is measured
  on what the rules still miss. If round 4 is not needed, after the last
  skill round.
- **How the money is kept:** the protocol section fixes the model, the prompt
  and the sample before the first call. A trial of 20 skills gives the cost
  for each skill; the sample is then sized to end under 9 USD, and the run
  stops at 10 USD whatever is left.
- **Which skills:** a random sample of the development half, picked by hash.
  The held-out half and SkillTrustBench's sealed cases are not sent.
- **What is published:** the judge's numbers beside the rules alone, as a
  separate column that is never credited to the default scan, with what was
  spent.

**Run so far (2026-12-30).** On the maintainer's order the judge was run once
on wild skill set 1, ahead of the "after the backlog" and "development half"
conditions above, which the protocol of that run replaces for it alone
([report](../bench/reports/2026-12-30-wild-skills-judge.md)). On the 28 skills
of the test half the gate fails 6 with the judge and 1 without (Cisco with data
flow 8); on all 69 unseen, 28 and 19 (Cisco 22). On 69 harmless skills it
added no gate failure. It rates most of what it sees "suspicious", which does
not fail the gate. The rest of the run went to planted attacks, development
data: with the judge the gate fails 248 of 465 SkillHarm attacks of the read
half, 1 without. Spent: 1.55 USD of the 10.

It was run a second time the same day, on the unread half of SkillHarm and 263
harmless published skills, with two sets of rules
([report](../bench/reports/2026-12-30-planted-attacks-unread-half.md)): the
gate fails 106 and 109 of the 263 attacks with it, and it added 6 and 5
failures on the harmless skills, all in Cisco's scanner repository, whose test
cases include attacks. Two runs on
the same request do not always agree: 22 of 251 attacks differed at the gate.
Spent: 1.48 USD more, 3.02 of the 10.

## Test data: the first thing to settle

MalSkillBench's held-out half has been scored twice and its totals seen, so a
third score on it is a weak test. Each round needs skills nobody has scored.
The choices, cheapest first:

| Source | Gives | Needs |
|---|---|---|
| A new set of published skills, picked by rule before the round (`skills.py published`) | A false-alarm rate on unseen safe skills | Nothing; repeatable for every round |
| Wild malicious skills collected after a fixed date from public registries and takedown lists | A catch rate on unseen wild attacks | A written collection rule and a hand check of each label |
| The 510 wild skills MalSkillBench's paper counts and did not release | The same, with the authors' labels | A request to the authors; not confirmed that they share them |
| SkillTrustBench's 556 sealed cases | One number on a public leaderboard | Used: [scored once](../bench/reports/2026-12-30-skilltrustbench-sealed.md) on 2026-12-30. They are seen data now |

Until one of the malicious sources exists, a round can show fewer false alarms
on unseen data but only a second-look catch rate. Collecting a wild set is
therefore step one of the first round.

## Covering skills that appear after the rules

Rules catch what they were written for. Three steps, in this order, are
for the skills that come later. Of the second the mechanism is built and
nothing is measured; the third is proposed.

1. **A wild skill test** ([protocol](../hack/eval/wildskills/PROTOCOL.md), approved 2026-12-29):
   malicious skills from sources no rule was written from, grouped by
   campaign so that many copies count once, scored one time for each
   release. Every other step needs it to have a number.
   **Set 1, scored 2026-12-29** ([report](../bench/reports/2026-12-29-wild-skills-set-1.md)):
   11 of 69 unseen skills of Datadog's set (15.9%), against 18 to 22 for the
   other scanners at their gates, and none of 39 skills that tell the reader to
   install a program from an outside address first.
   **Rules after it, frozen 2026-12-30** ([report](../bench/reports/2026-12-30-wild-attack-rules.md)):
   set 1 was split by campaign into a half to read and a half to test. Nine
   rules came of the first. On seen data no attack is lost and no more safe
   skills are flagged, and five of the nine find nothing there.
   **The second half, scored 2026-12-30**
   ([report](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md), a
   second look at set 1): 1 of 28 with the nine rules and without them,
   against 8 for Cisco's skill-scanner with data flow. The round is missed,
   and rules written from known campaigns did not reach other ones.
   **Set 2, scored 2026-12-30** ([protocol](../hack/eval/wildskills/PROTOCOL-SET-2.md),
   [report](../bench/reports/2026-12-30-wild-skills-set-2.md)): 18 of 129
   malicious skills of the ClawHub registry, against 10 for Cisco's scanner,
   and 249 of 5,000 safe ones, on texts that lost their line breaks. 104 of the
   111 missed have no finding of what they do. Its half to read and the test
   half of set 1 are the development data of the next round.
   **That round, scored 2026-12-30 on set 2's half to test**
   ([report](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)):
   10 of 64 with the rules of `e5b6ca16`, the count of the rules before them
   (2 gained, 2 lost), against 6 for Cisco's scanner, and 12 of 500 safe
   skills flagged against 24 before. The pass rule is met with no gain in
   catches by rules. With the model judge the same head fails 20 of the 64 and
   the same 12 safe skills, scored once; the pass rule is met by that column
   too. The half is seen data now.
2. **A signed feed of indicators** ([ADR-0086](adr/0086-skill-indicator-feed.md),
   accepted 2026-12-29): content digests, near copies and addresses of known
   campaigns, fetched ahead of the scan and matched offline (`CG-SC-016`).
   Wild malicious skills are mostly copies, so this should catch what is
   published again under a new name. It does not catch a new campaign. The
   format, the checks, the matching and the build tool exist. **No feed is
   published and it has no catch rate**: the wild test is scored with rules
   only first, and the feed's effect is reported apart from it, with
   indicators from before a cut-off and campaigns from after it.
3. **Skills in the approved-tool lock** (ADR-0083): the digest of a skill
   and the outside addresses it fetches from, pinned or not, so that a skill
   that is clean today and fetches its payload later is at least seen to
   change.

Comparing what a skill says it is for with what it does (the rest of roadmap
row B688) comes after these: the published figures say most mismatches are
honest, so it ranks and cannot gate.

## Safe skills that stay flagged on purpose

Decided by the maintainer on 2026-12-29: a skill that sends an API key to
the service the key is for stays **high**. Lowering it would let the same
request to any host pass the gate. Five of the 540 published skills of
2026-12-29 fail for this reason and are recorded as false alarms that are
accepted ([known gaps](known-gaps.md#the-skill-check-does-not-tell-malicious-from-harmless-skills)).
They are three skills of one repository, two of them stored twice. Three
put `apikey=$FMP_API_KEY` in an address at `financialmodelingprep.com`; two
pass `"${API_KEY}"` to the skill's own fetch script.

The steps below lower that count without lowering the rule. Steps 2 and 3
are built (`plugins/agent-config-scanner/rules/keyhosts.go`); the others are
not.

1. **Count by repository as well as by skill.** One author's habit is one
   cause, however many folders hold it. The reports give both figures, so
   that five copies do not read as five causes. This changes no rule.
2. **A key that goes to the party that issued it.** A fixed table in the
   rules, read offline, of well-known key names and the API hosts they
   belong to (`FMP_API_KEY` and `financialmodelingprep.com`, and the like).
   A secret with a name in the table, sent over HTTPS to its own host and to
   no other, is medium (a key in an address still ends up in logs). Any
   other host, and any name not in the table, stays high. A thief gains
   nothing from this path: the key reaches only the service that already
   has it. The table lists exact API hosts and no host that serves content
   of its users. It would clear three of the five. The names and hosts come
   from the development half and from published sets that are already seen;
   the effect is counted on a set picked afterwards.
   Built on 2026-12-29 for a request with `curl` whose options are all on a
   short list of harmless ones. The host has to be the one in the table letter
   by letter, over HTTPS, with no port, user name or variable in it. A second
   address on the line, a proxy (also one set elsewhere in the text), a
   parameter such as `redirect_uri=` or a value with an address in it, and a
   second secret keep the finding. In a shell script of a skill, a key of the
   table passes only to its own hosts; for other names the older rule stays
   (the first word of the name is the domain). `curl` has to start the
   command (the line, a code span, `$(`, or what follows `;`, `&&` or `|`)
   with nothing before it, and its output may not go to a program that sends
   or be the address (`-w '%{url_effective}'`). A variable that changes what
   `curl` runs, reads or trusts, or a `.curlrc`, in any file of the skill
   keeps the finding (`steer.go`). The table:

   | Key | Hosts | Documentation of the service |
   |---|---|---|
   | `ALPHAVANTAGE_API_KEY` | `www.alphavantage.co` | <https://www.alphavantage.co/documentation/> |
   | `FINNHUB_API_KEY` | `finnhub.io`, `api.finnhub.io` | <https://finnhub.io/docs/api>, and the address in Finnhub's own Python client |
   | `FMP_API_KEY` | `financialmodelingprep.com` | <https://site.financialmodelingprep.com/developer/docs/stable> |
   | `FRED_API_KEY` | `api.stlouisfed.org` | <https://fred.stlouisfed.org/docs/api/fred/series_observations.html> |
   | `HELIO_API_KEY` | `api.hel.io` | <https://docs.hel.io/llms.txt> |
   | `OPENWEATHER_API_KEY` | `api.openweathermap.org` | <https://openweathermap.org/current> |

   The pages of Financial Modeling Prep and Helio, and Finnhub's host without
   `api.`, were read as a search engine quotes them (2026-12-29); the others
   were opened. A Telegram bot token is left out on purpose: `api.telegram.org`
   carries messages to anyone who runs a bot.
3. **Follow the key into the skill's own script.** Where `SKILL.md` hands a
   key to a script of the same skill, the destination is the host that the
   script sends it to, and step 2 then decides. A script that cannot be read
   to the end keeps the finding high. This is for the other two.
   Built on 2026-12-29 for `python scripts/x.py ... "$API_KEY"` alone on its
   line. The script has to use only modules that send nothing, and
   `requests.get` or `requests.post` with an address that starts, wherever
   the script sets it, with a host of the key. `API_KEY` says nothing of the
   service, so the script has to name one key of the table and no more. A
   module of the skill, a session, an address from outside or from a table of
   functions, and any way to start a program keep the finding. So do a file
   beside the script that Python would load for a module of its own or of
   `requests` (`idna.py`, `ssl.py`), packages installed from another place
   than the usual index, and a script that lets the key out in another way:
   the key is followed through its names, functions and classes
   (`keyuse.go`), and a `print`, a `write` or a call that is not known ends
   it. It clears one
   of the two; the other builds its address through a table of functions in a
   second module and stays flagged.
4. **An approval that names the destination** (ADR-0083, proposed). For a
   key that no table knows, the lock records at review which secret the
   skill sends to which host. The unchanged skill then passes for that
   team, and a new host fails. The decision moves from the scanner to a
   reviewer who sees it once; `cigua baseline` already does this for a
   finding, without the host.
5. **A finding that can be cleared in seconds.** The text of CG-SC-006
   names the secret and the host it goes to, so that the reader does not
   open the file to judge it.
6. **The judge on these kinds** (inside the 10 USD above). Measure whether
   it separates an own key to an own service, a vendored bundle and a quoted
   attack from the real thing. It stays opt-in and does not change the
   default gate.

Vendored bundles (three skills) and a skill's own tests follow the same
rule: no lowering by a name the author picks. For bundles the step that
fits is a digest of the published library, checked against a list that
ships with the rules, which says what is inside and not what it is called.

## Order of the rounds

Largest measured gap to the nearest peer first, and gaps that share a
mechanism together.

| Round | Gap | Approach |
|---|---|---|
| 1 | Split attacks; credential theft | Follow a value across files: a script that `SKILL.md` tells the agent to run is read as part of that instruction, and a secret read in one file and sent in another is one flow |
| 2 | Persistence, malware delivery, remote code execution, ransomware | Behaviour rules as in B684, written from the disagreements with Cisco and agent-audit on the development half |
| 3 | Wild skills | Rules for what the wild skills of the development half do after the lure: what is fetched, where it runs, what it reads. Scored on the wild set collected in round 1. Rules frozen 2026-12-30, not scored |
| 4 | Instruction-only attacks, if B688 left the number near one in ten | A second pass of the flow reading of B688. If two rounds do not move it, this is the limit of rules, and the opt-in judge, measured with the budget above, is the documented answer |
| 5 | Model-file false alarms, if still above 1% | The file kinds that still fail: TorchScript archives first (16 of 20 after round 4), then joblib and Keras names. Scored on new safe files and a new set of malicious repositories, with "files read" counted for each scanner |

Rounds 1 to 4 touch the skill rules and run one at a time. Round 5 touches
other files and can run beside any of them.

## What needs the maintainer

| Decision | Blocks | Default if nothing is said |
|---|---|---|
| Start each round | That round | Not started |
| The collection rule for a wild set | A real catch rate in rounds 1 and 3 | Second-look scores, reported as such |
| Open SkillTrustBench's sealed 556 | The leaderboard number | Approved and done once on 2026-12-30 ([report](../bench/reports/2026-12-30-skilltrustbench-sealed.md)); nothing was submitted |
| Any paid run beyond the 10 USD approved for the Claude skill judge | More judge runs, other paid models, rented machines | Not run |
| Submit a result to an outside board | Publication there | Not submitted |

## When it is done

The release bar set on 2026-12-22 is met: on each row of the table above
Cigua reaches its target on data nobody tuned on, and safe skills flagged is
still the lowest of the scanners measured. Rows that two rounds could not
close are in known gaps with their numbers, and the README says so.

## Then: prepare the public release

Approved by the maintainer on 2026-12-28, to be done once every target above
is met, and not before. It ends with a repository that is ready to publish and
is not published.

1. **Clean the tree.** Remove files a public reader does not need, and ignore
   in git the working notes that stay local. Check tracked files for private
   information: names, email addresses, paths of a local machine, account
   identifiers and internal notes. The `.claude/` folder stays out of the
   repository.
2. **Remove the notes about where a thing was tested.** Phrases such as
   "tested on a laptop", "not tested on a cloud" and "tested against fakes"
   leave the README, the docs site and the guides. Where such a phrase is the
   only place a real limit is stated, the test is run so the phrase is no
   longer true, or the limit is stated once, in [known gaps](known-gaps.md),
   in plain terms of what a user can rely on.
3. **Check the history.** List what the history holds that the tree no longer
   does. Removing it means rewriting history, which is not undone, so the
   maintainer decides it.
4. **README and docs for a first release.** The README leads with what v0.1
   does, the results with their dates, and the install that works on that day.
   Every number is checked against its report, every command is run, and
   every link is followed (`make docs-test`, `make docs-site`).
5. **The GitHub About text.** One sentence on what Cigua scans and for whom,
   with the topics, written to match the README's first lines.
6. **A second check.** The whole of steps 1 to 5 is read again by someone who
   did not write it, from a fresh clone.
7. **Prepare the official benchmark entry.** The scanner frozen, the entry
   built in the form the board asks for, and the steps to send it written
   down.

Not part of this: a tag, a release, making the repository public, scoring
SkillTrustBench's sealed cases, or sending an entry to any board. Each of
those waits for the maintainer.
