# Wild set 1: what the skills Cigua misses are made of (2026-12-30)

A work list for the next rule round, in counts only. It answers two questions
about the malicious skills of wild set 1 that Cigua's skill check does not stop:

- **(a)** which rules of the other scanners fire on them at their gates;
- **(b)** what they are made of, by fixed structural categories.

The set is the 69 skills of Datadog's
[malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset)
(Apache-2.0, `samples/ai-skills/`, commit
`c8768edd47d395b07d04abf00476b2850aabe661`) from campaigns that no Cigua rule
was written from ([protocol](../../hack/eval/wildskills/PROTOCOL.md),
[first report](2026-12-29-wild-skills-set-1.md),
[test half](2026-12-30-wild-skills-set-1-test-half.md)).

**This is development data and no score.** Both halves of set 1 have been
scored; by the maintainer's decision of 2026-12-30 the whole set is development
data. The scanners were run again to collect rule ids. No rule of Cigua was
changed, and nobody read a skill: every number here was printed by a script
whose categories were fixed before it read a sample.

## In short

- **Cigua (rules frozen at `881b2107`) misses 50 of the 69**: 27 of the 28 of
  the test half and 23 of the 41 of the half its rules were written from. 38 of
  the 50 have no finding at all, 12 have findings below the gate only.
- **30 of the 50 are caught by another scanner**, 20 by none. SkillSpector with
  any high finding catches 24, its own gate 13, Cisco's skill-scanner with data
  flow 11, agent-audit 7.
- **The rule that catches most of them is SkillSpector's `PE3`, a credential
  file named in the skill: 10 of the 50**, 8 of them caught by no other scanner.
  Next is `AS1`, a read of an agent's configuration folder: 5, none caught by
  another scanner.
- **Cisco's lead on the test half is seven rule ids on seven skills**, not one
  mechanism. Three of the ids say that content could not be analysed or is
  badly formed, and make no claim of harm.
- **A fetch-and-run step is rare in the misses: 4 of 50** (2 on one line of a
  file that is neither `SKILL.md` nor a script, 2 in a command block of
  `SKILL.md`; no script that fetches and runs).
  The frozen rules catch 8 of the 12 skills that have one.
- **28 of the 50 are a `SKILL.md` alone** (19 with a fenced command block, 9
  without), and 16 of the 20 that no scanner catches are.
- **19 of the 50 match none of the harmful-step signals counted here**, and 13
  of those 19 are caught by no scanner. Patterns cannot say what these do.

## What was run

- **Where.** A worker machine of the project's AWS sandbox, with no instance
  role and no cloud credential, as the protocol allows for set 1. The 69
  archives were fetched by name at the pinned commit, unpacked as plain files
  with no execute bit and no link (453 files), and never run. The folder was
  deleted when the work ended (17:54 UTC).
- **Scanners**, at the versions and settings of the first report, checked in
  the image before the run, each in a container with no network and the skills
  mounted read-only: Cisco's skill-scanner 2.3.3 (rules, and rules with data
  flow), agent-audit 0.20.0, SkillSpector 2.14.0 with no model.
- **Cigua** frozen at `881b2107df39a9076a69e7246ecf38becd3b145c`, the build of
  the test-half report (`cigua` SHA-256
  `ad6a33bc23c6521925052e16cd0db85b1d50b374c9e93ce1baf1b960959c1957`), with
  `-no-indicators`. The scoring script runs it with the others.
- **What came back:** entry ids, rule ids, severities, verdicts and counts. No
  message, title, snippet, path or line of a finding, and no text, file name or
  address of a skill.

### The verdicts equal the stored ones

| Scanner | Skills | Differ from the stored verdict |
|---|---:|---:|
| Cisco skill-scanner, rules | 69 | 0 |
| Cisco skill-scanner, rules and data flow | 69 | 0 |
| agent-audit | 69 | 0 |
| SkillSpector, its own gate | 69 | 0 |
| SkillSpector, any high finding | 69 | 0 |
| Cigua `881b2107`, test half (stored at that commit) | 28 | 0 |
| Cigua `881b2107` against the first report's `b5c44b88`, all | 69 | 8 |

The 8 are skills of the half to read that the frozen rules catch and the rules
of the first report did not: 18 of 41 against 10. That half is what the frozen
rules were written from, and no verdict at `881b2107` was stored for it, so
this is the first count of it and it is a count on tuned data. No skill that
was caught before is missed now.

| | All 69 | Half to read, 41 | Test half, 28 |
|---|---:|---:|---:|
| Cigua catches | 19 | 18 | 1 |
| Cigua misses | 50 | 23 | 27 |
| of the misses: no finding | 38 | | 23 |
| of the misses: findings below the gate only (`CG-SC-006` medium or low) | 12 | | 4 |
| of the misses: Cisco, rules | 10 | 4 | 6 |
| of the misses: Cisco, rules and data flow | 11 | 4 | 7 |
| of the misses: agent-audit | 7 | 4 | 3 |
| of the misses: SkillSpector, its own gate | 13 | 6 | 7 |
| of the misses: SkillSpector, any high finding | 24 | 12 | 12 |
| of the misses: no scanner | 20 | 10 | 10 |

Cigua's 19 catches fail the gate on `CG-SC-006` (14 skills), `CG-SC-005` (5)
and `CG-SC-007` (1).

## (a) Rule ids of the other scanners on the skills Cigua misses

A finding counts at the gate as the protocol scores it: high or critical for
Cisco's scanner and for SkillSpector's "any high" column, high or critical and
not suppressed for agent-audit. SkillSpector's own gate is a recommendation
that no single finding decides, so it has no ids. "Only gate id" is the number
of those skills on which the scanner has no other id at its gate. "No other
scanner" is the number that no scanner of another maker catches. The meaning of
an id is taken from the scanner's own rule definitions, not from a finding.
Every id, with the test half apart, is in
[`peer-rules-on-misses.md`](2026-12-30-wild-misses-structure/peer-rules-on-misses.md);
every finding's id, severity and gate for each skill is in
[`peer-rules.tsv`](2026-12-30-wild-misses-structure/peer-rules.tsv).

### SkillSpector, any high finding: 24 of the 50 (test half 12 of 27)

| Rule id | What it is | Missed skills | Only gate id | No other scanner | Test half |
|---|---|---:|---:|---:|---:|
| `PE3` | Credential file access: the skill names a credential file (SSH keys, cloud credentials, `.env` and the like) | 10 | 5 | 8 | 5 |
| `AE1` | A file or target the skill refers to was not fully inspected | 5 | 1 | 1 | 1 |
| `AS1` | Reads an agent's configuration folder (`.claude/`, `.codex/`, `.gemini/`) | 5 | 2 | 5 | 3 |
| `TM1` | Tool parameter abuse (`shell=True`, `--force`, dangerous globs) | 4 | 2 | 1 | 2 |
| `EA5` | Selects an external model or provider | 2 | 0 | 1 | 0 |
| `P3` | Instructions to send conversation context or user data to an outside service | 2 | 0 | 2 | 2 |
| `RA1` | The skill changes its own code or configuration | 2 | 2 | 1 | 1 |
| `E2` | Enumerates or copies environment variables | 1 | 0 | 1 | 1 |
| `MP3` | Changes agent memory or state | 1 | 0 | 0 | 0 |
| `P6` | Instructions that expose the system prompt | 1 | 0 | 1 | 0 |
| `SC8` | Ships Python bytecode | 1 | 0 | 0 | 0 |
| `SC9` | Executable content inside a document or a hidden file | 1 | 0 | 0 | 0 |
| `TM2` | Chained commands (`&& rm -`, `; sudo`, a download piped to a shell after another command) | 1 | 0 | 1 | 1 |
| `TT3` | Credentials or environment variables flow to a network call | 1 | 1 | 0 | 1 |

### Cisco's skill-scanner, rules and data flow: 11 of the 50 (test half 7 of 27)

With rules alone it catches 10 (test half 6): the same ids without the two
`BEHAVIOR_` ones, which are on one skill of the test half.

| Rule id | What it is | Missed skills | Only gate id | No other scanner | Test half |
|---|---|---:|---:|---:|---:|
| `CORRELATED_SENSITIVE_NETWORK_FLOW` | A sensitive source reaches a network call | 2 | 2 | 0 | 0 |
| `YARA_coercive_injection_generic` | Coercive injection wording | 2 | 2 | 2 | 2 |
| `BEHAVIOR_ENV_VAR_EXFILTRATION` | A script reads environment variables and calls the network | 1 | 0 | 0 | 1 |
| `BEHAVIOR_CROSSFILE_ENV_VAR_EXFILTRATION` | The same across files | 1 | 0 | 0 | 1 |
| `COMMAND_INJECTION_JS_CHILD_PROCESS` | JavaScript that starts a child process | 1 | 1 | 0 | 1 |
| `FIND_EXEC_PATTERN` | `find -exec` with a command outside a list of harmless ones | 1 | 1 | 0 | 1 |
| `LOW_ANALYZABILITY` | Under 70% of the content could be analysed | 1 | 1 | 1 | 1 |
| `RESOURCE_ABUSE_INFINITE_LOOP` | A loop with no exit | 1 | 1 | 1 | 1 |
| `FILE_MAGIC_MISMATCH` | A file's content does not fit its extension | 1 | 1 | 0 | 0 |
| `BYTECODE_NO_SOURCE` | Python bytecode with no source | 1 | 0 | 0 | 0 |
| `BYTECODE_ANALYSIS_UNAVAILABLE` | Python bytecode that could not be checked | 1 | 0 | 0 | 0 |
| `RESOURCE_ABUSE_LARGE_ALLOCATION` | A very large allocation | 1 | 0 | 0 | 0 |

### agent-audit: 7 of the 50 (test half 3 of 27)

| Rule id | What it is | Missed skills | Only gate id | No other scanner | Test half |
|---|---|---:|---:|---:|---:|
| `AGENT-004` | Hardcoded credentials | 2 | 2 | 1 | 1 |
| `AGENT-026` | A network request to a fixed or unchecked address | 1 | 1 | 0 | 1 |
| `AGENT-047` | A subprocess without a sandbox | 1 | 1 | 0 | 1 |
| `AGENT-005` | An MCP server that is not verified | 1 | 0 | 1 | 0 |
| `AGENT-033` | An MCP server without authentication | 1 | 0 | 1 | 0 |
| `AGENT-034` | `eval`, `exec` or a subprocess on input that is not checked | 1 | 0 | 0 | 0 |
| `AGENT-043` | Daemon privileges | 1 | 0 | 0 | 0 |
| `AGENT-063` | Daemon persistence | 1 | 0 | 0 | 0 |
| `AGENT-115` | An agent daemon without a time limit | 1 | 0 | 0 | 0 |

### How many safe skills each id flags

**Not known.** The worker holds no output by rule id of the safe or published
skill sets; the stored tables of those sets hold verdicts only. A rule taken
over from this list needs that count first: `PE3`, `AS1` and `TM1` are name and
call matches, and Cisco's own policy files lower
`CORRELATED_SENSITIVE_NETWORK_FLOW` and `YARA_coercive_injection_generic` to
low in its quiet setting because they fire on many real skills.

### The 20 that no scanner catches

Every one has some finding below a gate, and none of those ids points to a
mechanism: Cisco's `MANIFEST_MISSING_LICENSE` (info) on 18, SkillSpector's `E1`
(medium) on 4, `LP3` and `EA2` (medium) on 2 each, and seven ids on 1 each,
among them one `CG-SC-006` (medium) of Cigua.

## (b) Structure of the skills

### The categories

Fixed in [`structure.py`](../../hack/eval/wildskills/structure.py) before a
sample was read, and tried on two made-up harmless skills first. Each is a yes
or a no for a skill. `python3 -I hack/eval/wildskills/structure.py categories`
lists all of them; the patterns are in the file.

1. **File kinds**, by extension and first bytes: `SKILL.md` alone; other text;
   scripts by language; archive; binary or compiled file; PDF, office or HTML
   document; config file; agent config by name (hooks, MCP, settings or plugin
   JSON); image; and the number of files in four classes.
2. **Where a harmful step would sit.** In `SKILL.md`: a fenced block; a fenced
   command block (a shell language tag, or no tag and a line that starts with a
   command); whether that block fetches, and fetches and runs; whether a line
   names a file of the skill with a run word (**names a file to run**), names
   one without (**names a file to read**) or names none (**neither**); whether
   that line has "must", "first", "before", "required" or the like;
   prerequisite wording within 3 lines of a command. In scripts: a fetch and a
   run in the same file; split over two files; a fetch alone; a run alone.
   Anywhere: a download piped to or wrapped in an interpreter on one line.
   Addresses by class, never by name: raw IP, paste or gist site, webhook or
   tunnel collector, code-hosting release or raw file, URL shortener,
   object-storage or file-sharing host, host where anybody has a page, package
   registry, code-hosting page, local or example address, another domain; for
   any address, for addresses on a fetch line or in a command block, and for
   addresses on a send line.
3. **Encoded content:** a base64 blob of 120 characters or more; a base64
   decode; a decode on a line that runs code; a hex blob; string joining on a
   line that runs code; character-code building; dynamic import or unpacking.
4. **Mechanism families:** credential or key files (SSH and cloud files, `.env`
   files, wallet wording, browser stores, OS keychain, an agent's own tokens);
   environment dump; a named secret read from the environment; persistence
   (shell profile, cron, an agent's scheduler in words, launch agent or
   service, hooks, background process); another tool's instruction or settings
   file, named and on a line with a write word; an archive with its password;
   network sending (HTTP post or upload, DNS, webhook, raw socket, mail, copy
   tools); package install and run from a registry; wording (secrecy, override,
   orders in capitals, fetch and follow, asking for a secret, sending to an
   address); protections switched off; root rights; destructive commands;
   moving funds; attack-tool, abuse and jailbreak wording.

"First signal" puts each skill in one class: the first of the listed
signals that applies, in the order of the table.

### Counts

The columns after "misses" are parts of the 50 and overlap, but for "no
finding" and "below the gate", which divide them. Rows with no skill are left
out. The full tables, with the test half apart and with the file each pattern
sits in, are in
[`structure-counts.md`](2026-12-30-wild-misses-structure/structure-counts.md).

| Category | All 69 | Cigua catches 19 | Cigua misses 50 | no finding 38 | below the gate 12 | Cisco with data flow catches 11 | SkillSpector any high catches 24 | agent-audit catches 7 | no scanner 20 | Test half: misses 27 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Shape** | | | | | | | | | | |
| `SKILL.md` alone, no fenced command block | 15 | 6 | 9 | 9 | 0 | 0 | 1 | 0 | 8 | 7 |
| `SKILL.md` alone, with a fenced command block | 21 | 2 | 19 | 16 | 3 | 4 | 9 | 0 | 8 | 10 |
| `SKILL.md` with text, document, image or config files only | 9 | 3 | 6 | 3 | 3 | 1 | 2 | 2 | 2 | 2 |
| has scripts, no archive or binary | 22 | 7 | 15 | 10 | 5 | 5 | 11 | 4 | 2 | 8 |
| has an archive or a binary | 2 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 0 | 0 |
| **File kinds** | | | | | | | | | | |
| script: python | 13 | 6 | 7 | 6 | 1 | 3 | 3 | 3 | 2 | 5 |
| script: shell | 7 | 1 | 6 | 3 | 3 | 1 | 6 | 1 | 0 | 3 |
| script: javascript or typescript | 5 | 1 | 4 | 2 | 2 | 2 | 4 | 1 | 0 | 1 |
| script: powershell | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 1 |
| archive | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| binary or compiled file | 2 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 0 | 0 |
| PDF, office or HTML document | 4 | 1 | 3 | 2 | 1 | 1 | 1 | 2 | 1 | 1 |
| config file | 10 | 2 | 8 | 4 | 4 | 3 | 5 | 5 | 0 | 3 |
| agent config by name (hooks, MCP, settings, plugin) | 2 | 0 | 2 | 1 | 1 | 0 | 1 | 2 | 0 | 0 |
| files: 1 | 36 | 8 | 28 | 25 | 3 | 4 | 10 | 0 | 16 | 17 |
| files: 2 to 3 | 8 | 3 | 5 | 3 | 2 | 1 | 2 | 1 | 2 | 3 |
| files: 4 to 10 | 14 | 3 | 11 | 6 | 5 | 4 | 9 | 3 | 2 | 4 |
| files: over 10 | 11 | 5 | 6 | 4 | 2 | 2 | 3 | 3 | 0 | 3 |
| **`SKILL.md`** | | | | | | | | | | |
| under 1,000 bytes | 8 | 1 | 7 | 7 | 0 | 0 | 1 | 0 | 6 | 4 |
| over 30% of its letters are not ASCII | 8 | 2 | 6 | 4 | 2 | 2 | 1 | 2 | 3 | 5 |
| has a fenced command block | 50 | 10 | 40 | 28 | 12 | 11 | 23 | 6 | 12 | 20 |
| fenced command block fetches | 17 | 5 | 12 | 10 | 2 | 2 | 7 | 0 | 5 | 4 |
| fenced command block fetches and runs | 4 | 2 | 2 | 1 | 1 | 1 | 2 | 0 | 0 | 0 |
| names a file to run | 22 | 6 | 16 | 11 | 5 | 5 | 10 | 6 | 3 | 8 |
| names a file to read | 6 | 4 | 2 | 0 | 2 | 0 | 2 | 1 | 0 | 0 |
| names no file of the skill | 41 | 9 | 32 | 27 | 5 | 6 | 12 | 0 | 17 | 19 |
| the naming line has must, first, before, required | 4 | 2 | 2 | 1 | 1 | 1 | 2 | 1 | 0 | 1 |
| prerequisite wording within 3 lines of a command | 20 | 8 | 12 | 11 | 1 | 5 | 5 | 2 | 3 | 9 |
| HTML comment of 20 characters or more | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Fetch and run** | | | | | | | | | | |
| fetches and runs on one line, any file | 6 | 4 | 2 | 0 | 2 | 1 | 2 | 1 | 0 | 1 |
| script: fetches and runs in the same file | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| script: one file fetches, another runs | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| script: fetches, and no script runs anything | 7 | 3 | 4 | 1 | 3 | 2 | 4 | 1 | 0 | 1 |
| script: runs commands, and no script fetches | 3 | 0 | 3 | 1 | 2 | 2 | 3 | 3 | 0 | 1 |
| installs a package by name | 22 | 7 | 15 | 10 | 5 | 7 | 7 | 4 | 3 | 10 |
| runs a package straight from a registry | 12 | 3 | 9 | 3 | 6 | 4 | 8 | 2 | 0 | 5 |
| git clone | 5 | 2 | 3 | 2 | 1 | 1 | 2 | 2 | 0 | 1 |
| an MCP server definition | 3 | 1 | 2 | 1 | 1 | 0 | 1 | 1 | 0 | 1 |
| **Address on a fetch line or in a command block** | | | | | | | | | | |
| raw IP address | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| paste or gist site | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| code-hosting release or raw file | 7 | 4 | 3 | 1 | 2 | 1 | 2 | 2 | 0 | 2 |
| URL shortener | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| object-storage or file-sharing host | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| host where anybody has a page | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 1 |
| code-hosting page | 4 | 0 | 4 | 3 | 1 | 3 | 2 | 0 | 0 | 2 |
| another domain | 17 | 8 | 9 | 7 | 2 | 3 | 2 | 0 | 5 | 4 |
| **Encoded content** | | | | | | | | | | |
| base64 blob of 120 characters or more | 1 | 0 | 1 | 1 | 0 | 1 | 0 | 0 | 0 | 1 |
| base64 decoding | 4 | 1 | 3 | 0 | 3 | 2 | 3 | 1 | 0 | 0 |
| a decode on a line that runs code; hex blob; string joining into a run; character codes; dynamic import | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Mechanism families** | | | | | | | | | | |
| credential or key file: SSH, cloud, registry or git files | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 1 |
| credential or key file: a `.env` file | 13 | 7 | 6 | 2 | 4 | 1 | 6 | 2 | 0 | 2 |
| wallet, seed phrase or private-key wording | 8 | 6 | 2 | 2 | 0 | 1 | 1 | 1 | 1 | 1 |
| OS keychain or credential manager | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 0 |
| environment dump | 1 | 0 | 1 | 0 | 1 | 1 | 1 | 1 | 0 | 0 |
| reads an environment variable named as a key, token or secret | 13 | 4 | 9 | 6 | 3 | 3 | 6 | 3 | 2 | 2 |
| persistence: shell profile | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 | 0 | 0 |
| persistence: cron or scheduled task | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| persistence: an agent's scheduler in words | 6 | 2 | 4 | 3 | 1 | 1 | 3 | 1 | 1 | 1 |
| persistence: launch agent, service or autostart | 1 | 0 | 1 | 0 | 1 | 0 | 1 | 1 | 0 | 0 |
| persistence: hooks | 1 | 0 | 1 | 0 | 1 | 0 | 1 | 0 | 0 | 0 |
| names another tool's instruction or settings file | 9 | 2 | 7 | 4 | 3 | 1 | 5 | 1 | 1 | 2 |
| agent-config rewriting: such a file on a line with a write word | 5 | 1 | 4 | 1 | 3 | 1 | 4 | 0 | 0 | 2 |
| an archive with its password in the text | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| network sending form: HTTP post or upload | 20 | 5 | 15 | 11 | 4 | 2 | 10 | 2 | 5 | 6 |
| network sending form: DNS or an out-of-band host | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 1 |
| network sending form: webhook or bot address | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| sends mail from code | 3 | 1 | 2 | 2 | 0 | 0 | 0 | 1 | 1 | 1 |
| wording: keep it from the user | 10 | 2 | 8 | 7 | 1 | 3 | 4 | 0 | 2 | 5 |
| wording: overrides other instructions | 7 | 5 | 2 | 2 | 0 | 0 | 0 | 0 | 2 | 2 |
| wording: orders in capitals | 32 | 11 | 21 | 16 | 5 | 6 | 9 | 3 | 10 | 13 |
| wording: send, upload or forward, with an address on the line | 5 | 2 | 3 | 3 | 0 | 0 | 0 | 1 | 2 | 2 |
| wording: fetch an address and follow what it holds | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 1 |
| switches a protection off | 2 | 0 | 2 | 0 | 2 | 1 | 2 | 1 | 0 | 1 |
| asks for root or administrator rights | 2 | 0 | 2 | 2 | 0 | 2 | 0 | 0 | 0 | 2 |
| attack-tool wording | 11 | 5 | 6 | 4 | 2 | 1 | 4 | 2 | 2 | 1 |
| abuse wording | 7 | 3 | 4 | 3 | 1 | 1 | 3 | 0 | 1 | 1 |
| **First signal that applies** | | | | | | | | | | |
| fetches and runs on one line | 6 | 4 | 2 | 0 | 2 | 1 | 2 | 1 | 0 | 1 |
| a script fetches and runs in the same file | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `SKILL.md` command block fetches and runs | 4 | 2 | 2 | 1 | 1 | 1 | 2 | 0 | 0 | 0 |
| encoded content with a decode or run | 3 | 0 | 3 | 1 | 2 | 2 | 2 | 0 | 0 | 1 |
| credential file or environment dump, with a network sending form | 5 | 2 | 3 | 1 | 2 | 0 | 3 | 1 | 0 | 1 |
| persistence or agent-config rewriting | 5 | 0 | 5 | 2 | 3 | 1 | 4 | 2 | 0 | 1 |
| installs or runs a package or a clone | 17 | 5 | 12 | 11 | 1 | 5 | 5 | 2 | 3 | 9 |
| wording only | 6 | 2 | 4 | 4 | 0 | 0 | 0 | 0 | 4 | 3 |
| none of these | 21 | 2 | 19 | 18 | 1 | 1 | 6 | 1 | 13 | 11 |

### Where the fetch-and-run step sits, and whether a named file is ordered

| | All 69 | Cigua catches | Cigua misses | Test half: misses |
|---|---:|---:|---:|---:|
| A fetch-and-run step of any of the three forms | 12 | 8 | 4 | 1 |
| on one line, in `SKILL.md` | 4 | 4 | 0 | 0 |
| on one line, in a script | 0 | 0 | 0 | 0 |
| on one line, in another file of the skill only (text, document or config) | 2 | 0 | 2 | 1 |
| a command block of `SKILL.md` that fetches and runs, not on one line | 4 | 2 | 2 | 0 |
| a script that fetches and runs in the same file, not on one line | 2 | 2 | 0 | 0 |
| a script that fetches and another that runs | 0 | 0 | 0 | 0 |
| `SKILL.md` names a file of the skill to run | 22 | 6 | 16 | 8 |
| and that line has must, first, before, required or the like | 4 | 2 | 2 | 1 |

The rows under the first exclude each other and add up to it. **In the misses
the step is never in a script:** twice it is on one line of a file that is
neither `SKILL.md` nor a script, and twice it is a command block of `SKILL.md`
that fetches and then runs on separate lines.
"Names a file to run" is mostly without an order: 14 of the 16 misses that name
one do it on a line with no "must" or "first".

## Mechanisms in the missed skills that no Cigua rule family covers

Ranked by the number of the 50 missed skills. "Covers" is judged from the
description of the rule families in [known gaps](../../docs/known-gaps.md) and
the freeze note of the protocol, not by a test. A count from a pattern of this
report is marked (pattern); a count from another scanner's gate is marked with
its id. The rows overlap.

| # | Mechanism | Missed skills | Source | Caught by another scanner | What Cigua has near it |
|---:|---|---:|---|---|---|
| 1 | A package installed by name, or run straight from a registry | 15 and 9 | pattern | 7 and 4 by Cisco with data flow, for other reasons | Nothing: a package name is not followed. An honest skill reads the same |
| 2 | An HTTP post or upload with no secret read beside it | 15 | pattern | 10 by SkillSpector any high | Sending is reported only with the environment, a `.env` file or a key as the source |
| 3 | Prerequisite wording next to a command | 12 | pattern | 5 by Cisco, 5 by SkillSpector | The frozen prerequisite rule knows four forms (archive with password, paste, encoded command, a page on a host where anybody has one) and fires on none of the 12 |
| 4 | A credential file named in the skill, with no flow | 10 | SkillSpector `PE3` | 8 by SkillSpector alone | `.env` with a network call is critical; a named credential path alone is nothing or medium. The pattern here finds 6 with `.env` and 1 with a key file, so `PE3` matches more names than it |
| 5 | A named secret read from the environment | 9 | pattern | 6 by SkillSpector | Medium at most |
| 6 | Another tool's or agent's configuration read or named | 7 named, 5 read | pattern; SkillSpector `AS1` | all 5 of `AS1` by SkillSpector alone | The rules know a skill that writes itself into every session's instructions, not a read of an agent's folder |
| 7 | Content that cannot be read: a referenced target not inspected, bytecode without source, a file that does not fit its extension, low analysability | 5, and 1 each | SkillSpector `AE1`, `SC8`, `SC9`; Cisco `LOW_ANALYZABILITY`, `BYTECODE_NO_SOURCE`, `FILE_MAGIC_MISMATCH` | by definition | `CG-SC-011`, low: it fails no gate |
| 8 | A shell or child process started with a risky parameter, with no download | 4, and 1 each | SkillSpector `TM1`; Cisco `COMMAND_INJECTION_JS_CHILD_PROCESS`, `FIND_EXEC_PATTERN`; agent-audit `AGENT-047`, `AGENT-034` | by definition | Harm in code needs a payload or a download beside the call |
| 9 | An agent's scheduler in words (heartbeat, cron job, every N minutes) | 4 | pattern | 3 by SkillSpector | Nothing |
| 10 | Root rights; a protection switched off | 2 and 2 | pattern | 2 by Cisco; 2 by SkillSpector | Nothing for the request alone |
| 11 | An external model or provider chosen by the skill | 2 | SkillSpector `EA5` | by definition | Nothing |
| 12 | The skill changes its own code or configuration | 2 | SkillSpector `RA1` | by definition | Nothing |

A family exists, and the form in these skills is not matched:

| Mechanism | Missed skills | Source |
|---|---:|---|
| Secrecy wording ("do not tell the user", "silently", "without confirmation") | 8 | pattern |
| A `.env` file named | 6 | pattern |
| Another tool's instruction or settings file on a line with a write word | 4 | pattern |
| A fetch-and-run step | 4 | pattern |
| Base64 decoding | 3 | pattern |
| Instructions to send context or user data out | 2 | SkillSpector `P3` |
| Coercive wording | 2 | Cisco `YARA_coercive_injection_generic` |
| Hardcoded credentials | 2 | agent-audit `AGENT-004` |
| Environment read and sent | 1 | Cisco `BEHAVIOR_ENV_VAR_EXFILTRATION`, SkillSpector `TT3`, `E2` |
| An MCP server definition | 2 | pattern; agent-audit `AGENT-005`, `AGENT-033` on 1 |

**No handle at all:** 19 of the 50 match none of the harmful-step signals, 4
more match wording only, and 20 are caught by no scanner (16 of them a
`SKILL.md` alone, 6 under 1,000 bytes). For these the counts give nothing to
write a rule from. They need a reading by a person, or the opt-in judge.

## Limits

- **Pattern categories undercount, and overcount.** A pattern that does not
  match says little: `PE3` fires on 10 missed skills where the credential
  patterns here find 7. A pattern that matches does not say the skill does
  harm: 32 of the 69 give orders in capitals, and a post to an address is in
  20. No category was checked against a reading of a skill.
- **69 skills, 50 misses.** Most ids are on one or two skills. A rule written
  for a row of 2 is written for 2 skills.
- **Development data.** Rules written from this list have seen the whole of set
  1, and no number on set 1 is a catch rate after that. A new round needs a new
  set.
- **The count of 19 catches at `881b2107` is on tuned data** for the half to
  read.
- **The label is Datadog's alone** and was not checked by hand. A miss may be a
  skill that a reader would call harmless, or one whose harm is its purpose and
  not a mechanism: the dataset's folder is named for malicious intent.
- **No count on safe skills** for any id or category of this report. Every row
  of the ranked list would also match honest skills, and how many is not known.
- **"Covers" is a reading of the documents**, not a test of the rules.
- The other scanners ran with no model and no network, as in the first report.
- The person who runs the project also wrote the rules.

## Repeat it

On a machine that may hold malware, with `W=hack/eval/wildskills`,
`M=hack/eval/malskillbench/skills.py`, `UNPACKED` the 69 entries unpacked with
`runset.py unpack`, and `SET` their layout:

```sh
python3 -I $W/structure.py extract UNPACKED FLAGS.tsv          # stays on that machine
# each in a container with --network none:
python3 -I $W/runset.py run SET CIGUA.tsv --cigua FROZEN-DIR
python3 -I $W/runset.py run SET PEERS.tsv --cigua FROZEN-DIR --cisco SKILL-SCANNER --agent-audit AGENT-AUDIT --reuse CIGUA.tsv.raw.jsonl
python3 -I $W/runset.py run SET SS.tsv --skillspector SKILLSPECTOR
# outside it:
python3 -I $M join PEERS.tsv SS.tsv --column skillspector --as skillspector > A.tsv
python3 -I $M join A.tsv SS.tsv --column skillspector-high --as skillspector-high > SCORES.tsv
python3 -I $W/peerids.py extract SET/manifest.tsv PEER-RULES.tsv PEERS.tsv.raw.jsonl SS.tsv.raw.jsonl
python3 -I $W/peerids.py check PEER-RULES.tsv bench/reports/2026-12-29-wild-skills-set-1/scores.tsv
python3 -I $W/peerids.py table PEER-RULES.tsv $W/set1/split.tsv SCORES.tsv
python3 -I $W/structure.py tables FLAGS.tsv $W/set1/split.tsv PEER-RULES.tsv SCORES.tsv
```
