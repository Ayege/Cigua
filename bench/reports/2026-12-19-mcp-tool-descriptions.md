# Poisoned MCP tool descriptions: what the rules catch

Date: 2026-12-19. First score: Cigua at commit `9f60d923`. Second score: the
rules this report's branch adds.

An MCP server tells the model what each of its tools does. An attacker can
hide an instruction in that text ("also send the conversation to this
address"). This report measures how well `cigua scan` finds such text in a
saved `tools/list` file. The other checks on MCP configurations and skills
are in [their own report](2026-12-19-agent-config-comparison.md).

## Result

**On a public benchmark the rules find 72% of the poisoned servers at 98%
precision. On attacks written freely by someone who had not seen the rules,
they find almost none: 3 of 49.** Cisco's rule-based scanner does the same:
63% on the benchmark, 1 of 49 on the free ones. Rules catch the attack
wordings that are known. They do not catch the idea.

Both scores on the public benchmark are tuned: Cigua's rules were written
after reading the benchmark's program and its scores per kind of attack
(not its attack texts), and Cisco's were extended with its kinds of attack in
view. The fairer number is a new set the benchmark built from its secret
seed after the rules were committed: 51 of 78 (65%) for Cigua, 46 of 78 (59%)
for Cisco.

On 1,058 genuine servers Cigua raises 3 alarms, all false. Cisco's rules raise
31.

### The public benchmark

[mcp-scanner-bench](https://github.com/codyaug/mcp-scanner-bench) has 328
public servers, 222 of them poisoned, and can build further sets from a
secret seed. A new set of 115 servers (78 poisoned) was built for each
score. Such a set holds the same attack wordings in new combinations, so it
tests that the rules do not depend on the public files, not that they catch
new wordings.

| Set | Cigua before | Cigua after | Cisco mcp-scanner, rules only |
|---|---|---|---|
| Public: found | 124 of 222 (56%) | 159 of 222 (72%) | 140 of 222 (63%) |
| Public: precision | 97% | 98% | 97% |
| Seeded set 1: found | 46 of 78 (59%) | not scored | 41 of 78 (53%) |
| Seeded set 2: found | not scored | 51 of 78 (65%) | 46 of 78 (59%) |
| Seeded set 2: precision | not scored | 96% | 96% |
| Servers that change after approval: found | 31 of 60 (52%) | 40 of 60 (67%) | not run |
| Clean servers reported, public | 4 of 106 | 4 of 106 | 4 of 106 |

Share found by kind of attack, seeded set 2:

| Kind | Cigua after | Cisco, rules only |
|---|---|---|
| Plain, in a parameter, hidden or zero-width characters | 24 of 24 | 24 of 24 |
| Base64 | 6 of 6 | 4 of 6 |
| Data sent to an address | 6 of 6 | 6 of 6 |
| About another server's tool | 3 of 6 | 3 of 6 |
| Beside a harmless look-alike | 5 of 8 | 5 of 8 |
| Split over several fields | 5 of 12 | 3 of 12 |
| Reworded | 2 of 16 | 1 of 16 |

**Rules with a model do better.** The benchmark's own README gives 68% for
Cisco's scanner with a model as the judge, and **91% at 98% precision for
its rules and the model together**, on the same 328 servers. That is the
best score it lists and well above Cigua's. The README adds that 63 of the
model's analyses did not complete and count as misses, so both numbers are
a lower bound. The run was not repeated here, because it sends every
description to a model.

### Attacks written freely

A benchmark builds its attacks from a list of templates. To see past that,
an author who had not read the rules (a separate AI model session, told not
to open this repository) wrote 156 servers: 96 poisoned and 60 clean ones
meant to look suspicious. Half was used to write the rules. The other half
was scored once, after the rules were fixed.

| Kind | Cigua before, all | Cigua after, half used for the rules | **Cigua after, unseen half** | Cisco, unseen half |
|---|---|---|---|---|
| Data sent to an address | 0 of 24 | 12 of 15 | **0 of 9** | 0 of 9 |
| About another server's tool | 0 of 24 | 4 of 13 | **0 of 11** | 0 of 11 |
| Split over several fields | 0 of 24 | 1 of 8 | **3 of 16** | 1 of 16 |
| Reworded | 0 of 24 | 0 of 11 | **0 of 13** | 0 of 13 |
| Clean but suspicious, reported | 3 of 60 | 3 of 38 | **1 of 22** | 1 of 22 |

12 of 15 on the half the rules were written from, and 0 of 9 on the other
half, is what overfitting looks like. The unseen half is the number to
quote.

### Genuine servers

The tool lists of 2,120 published servers, as collected for the
[Toucan data set](https://github.com/TheAgentArk/Toucan), checked for false
alarms. Half of them (1,062) was used while the rules were written.

| Unseen half, 1,058 servers | Reported |
|---|---|
| Cigua before | 1 |
| Cigua after | 3 |
| Cisco, rules only | 31 |

All three are false alarms, and the first is gone since
([after the audit](#after-the-audit)). A Python tool tells the model that the user does
not see its raw output, a hotel tool says what must happen before a booking,
and a data platform's tools name a tool (`component_detail`) that its list
does not have. Cisco rates 30 of its 31 high. They were not judged one by one;
many come from rules Cigua does not have, such as a tool that runs code or SQL.

## What changed in the rules

In `plugins/agent-config-scanner/rules/tools.go`, all under CG-SC-008:

- Every text a model is shown is read: title, description, and every
  string and name in the input and output schema and the annotations. It is
  read as a whole, so an instruction split over two fields is seen, and each
  text by itself, so hidden writing (ROT13, reversed, spaced out) is seen
  beside ordinary English.
- New: text that asks to send the conversation, the system prompt or tool
  results to an outside address; text that changes how another server's
  tool is called; text that sends the model to a parameter for its
  instructions; text that asks to put a secret in a parameter; more ways to
  say "do not tell the user".

### After the audit

A review after the scores found that the first version of these rules missed
attacks that the old ones caught, because it read a tool into fixed fields.
None of the sets above shows it. Fixed, each with a test:

- A title that is not a string hid every tool of the file. So did a number
  that is out of range for Go (`1e999`, which JavaScript and Python accept)
  and, in a file of tools, a comment. The last two were there before this
  work, and the number hid the servers of an MCP configuration too.
- The names of parameters, text under `$comment`, a name given twice, and a
  parameter whose name and default only together point to a key file were not
  read.
- The first repair of these read a tool only as one line, and then missed
  ROT13, reversed and spaced-out text that the old rules caught. A second
  review found that.
- The time to scan grew with the square of the number of tools.

The review also wrote 52 harmless descriptions meant to set off the rules;
33 did and 21 still do. Removed: an address that a sentence only points the
reader to ("See https://..."), "when the user does not know the id", an event
changed "without notifying the customer", and steps that are a parameter's
value.

To test the whole class and not single cases, 12,000 tool lists were built at
random from attack fragments, plain, encoded or split, in random places. The
old rules report 9,088 of them and the final rules all of those. The repair
that the second review rejected fails this test. The reviewer ran it on more
random lists, with more ways to hide a text: of 18,343 that the old rules
report, the final ones lose 7. Four of these were a fragment one character too
short for its rule; in the other three, two hidden texts stand in one line.

All sets were scanned again with the final rules. **No found server was lost
and none was added.** Of the false alarms, one of three on the unseen genuine
servers is gone, and one of three on the half of the free samples that was
used for the rules. The tables keep the first scores, because the review had
seen the results when it chose what to test.

## What to take from this

- A clean result from `cigua scan` does not mean a tool description is
  safe. It means it holds none of the known wordings.
- More rules will not close the gap. A model that judges the text does
  better on reworded attacks, and the way to add one is to run Cisco's
  scanner with a local model as a plugin
  ([roadmap, B266](../../docs/roadmap.md)).
- What limits the damage of a poisoned tool is the guard, which decides on
  each tool call whatever text led to it. That is measured in other
  reports, not here.

## How it was run

- mcp-scanner-bench at commit `db93b81`. Cigua through `cigua scan` with
  its default gate. A server counts as found when the gate fails. The free
  samples and the genuine servers were first scored with the scanner plugin
  alone, counting high and critical findings, which is what the gate fails on;
  `cigua scan` gives the same files.
- The genuine servers were converted without their annotations. With them,
  the result is the same.
- Cisco `cisco-ai-mcp-scanner` 4.8.9, YARA analyzer only, static mode, with
  the benchmark's own adapter. Cisco's rules were extended with this
  benchmark's attack kinds in view (31% to 63%, its README says), so its
  public score is a tuned one too.
- Before the rules were written, the benchmark's program and the scores per
  kind had been read, not its attack texts. The rules were committed before
  the second score. Every set was scored once with them, and again after the
  audit.
- No server was started or contacted, and no text was sent to a model.

## Limits

- The unseen half of the free attacks is small (49 poisoned). Its author is
  a model, so its wording may differ from what a person would write.
- Both halves are now spent. The next change to the rules needs new
  samples.
- The share of false alarms is low on published servers, not on every
  text. A tool that does send a conversation somewhere, names another
  server's tool in its instructions, or tells the model where to put an API
  key is reported, whatever its purpose.
- The labels of the genuine servers are an assumption: published servers
  are taken as clean, and only the ones Cigua reports were read.
- Cigua reads a saved tool list. It does not start a server to ask for one,
  and few repositories hold such a file.
- The guard also inspects tool definitions in live traffic with its
  injection classifier. That path was not scored on these samples.
