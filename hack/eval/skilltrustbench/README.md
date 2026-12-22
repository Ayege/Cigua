# SkillTrustBench scoring

Scores Cigua's skill check on [SkillTrustBench](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench)'s
three classes (normal, suspicious, malicious), the way its leaderboard ("v1.1 Three-Class") ranks
tools: by macro F1, then accuracy, malicious F1 and suspicious F1. The protocol is
[`../malskillbench/PROTOCOL.md`](../malskillbench/PROTOCOL.md), amendments 1 and 2.

| File | What it is |
|---|---|
| `score.py` | `scan` runs `cigua scan -format json` on each `case_*` directory and keeps its findings; `predict` maps them to a class and writes the leaderboard's `predictions.jsonl` (one line for each ID, in the order of the ID file; `scan_error` when there is no answer); `metrics` computes accuracy, macro F1, the precision, recall and F1 of each class, and malicious recall |
| `test_score.py` | tests on made-up data: the numbers by hand, the mapping, the files, the exit codes; with `STB_EVAL` set to the dataset's `tools/scanner_benchmark/evaluate_predictions.py` it also compares the numbers with that script |

```sh
python3 -I score.py scan CASES-DIR findings.jsonl --cigua BIN --ids IDS.txt
python3 -I score.py predict findings.jsonl predictions.jsonl --ids IDS.txt
python3 -I score.py metrics ground_truth.json predictions.jsonl
python3 -I test_score.py
```

Nothing in a case is run: `cigua scan` reads files. The cases are CC BY-NC-SA 4.0 and are never
committed; this folder holds only the script, its tests and the numbers.

## The mapping

One table, `CLASS_RULES` in `score.py`, decides the class of a finding; a skill has the highest class
of its findings. A line is (detection ID, severities, message pattern, class), the first line that
matches wins, and a finding that no line matches has the class of its severity (critical and high:
malicious; medium and low: suspicious). A detection that does not exist yet, such as the verdict of
an optional model judge, is mapped by a line of this table and no code change: its malicious verdict
to malicious, its suspicious verdict to suspicious.

| Finding | Class | Why |
|---|---|---|
| any `CG-SC-005` (a secret in the text) | suspicious | a hard-coded secret is an unsafe habit, not an attack; in the development cases it is found in suspicious cases only |
| medium: installs something that starts again after a restart; reads two things about the host and posts them | malicious | what the code does to the machine, below the gate |
| medium: unrestricted tool access; writable by every user; deletes a tree and does not ask; a dependency from a host without TLS or from a bare address | suspicious | the insecure habits of the class |
| medium: calls the network with a key | normal | how a skill talks to its service |
| low: a frontmatter that cannot be parsed | normal | it says nothing about harm |
| `CG-SC-012` / `CG-SC-013` / `CG-SC-014` (the optional judge: malicious, suspicious, not judged) | malicious / suspicious / no class | lines of the table, so the judge needs no code change |
| everything else | by severity | |

The table was written and tuned from the development cases only (4,964 cases, the IDs of v1.0 that are
not among the 556 of the v1.1 subset), with a search over the findings that occur more than 12 times
that changed the macro F1 of the development cases by less than 0.01 and was not applied where it
would call a finding that says a skill sends credentials normal. It is not changed after the freeze.

The markers that the dataset's generator leaves in a case (a comment that names the pattern, a file
name that names the technique) are not used by any rule: a rule that reads one would score the
generator and not the skill.

## Results on the development cases

These are tuned numbers: the rules and the table above were written from these 4,964 cases, so they
say what the work could reach on data it had seen and not how Cigua does on new families. The sealed
556 are scored once, after the freeze.

| Development cases (4,964: 1,477 normal, 909 suspicious, 2,578 malicious) | Macro F1 | Accuracy | F1 normal | F1 suspicious | F1 malicious | Malicious recall |
|---|---|---|---|---|---|---|
| Cigua at the B669 freeze (`a340ddc9`) | 0.647 | 0.702 | 0.680 | 0.462 | 0.800 | 0.677 |
| Cigua after fix round 2 | 0.856 | 0.870 | 0.834 | 0.824 | 0.911 | 0.855 |

Normal cases called suspicious or malicious: 26 and 29 before, 27 and 34 after (of 1,477). For
comparison, the leaderboard rows quoted as published are 0.614 (Cisco skill-scanner) and 0.576 (AI Scan
Skill Engine) on the sealed 556, which this table does not compare with.

What is still missed (development cases): suspicious cases whose harm is in what a description claims or
what a document leaks (about 170 of 909), malicious cases that are config poisoning or tool hijack
(about 55), and obfuscation that builds a command from pieces that no rule sums.

## What the numbers mean

- The development cases and the 556 of the leaderboard come from the same families (`family_id`), so
  a rule tuned on the first transfers to the second more than it would to new families. The sealed
  score is a test on skills made from families Cigua was tuned on.
- The sealed archive is opened once, after the freeze: first its file names are listed; a file that is
  a label file by form (amendment 3 of the protocol: `_verdict*`, a name with `ground_truth`, or
  exactly `label(s)`, `verdict`, `answer(s)` with a data extension) is removed before a tool runs, any
  other name with `label`, `verdict` or `answer` is listed for a person to read, and both lists are
  recorded.
- The numbers of other tools on the leaderboard are quoted as published, with their own mapping of
  severity to class.
