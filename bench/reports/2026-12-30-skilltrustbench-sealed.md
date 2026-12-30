# SkillTrustBench's 556 sealed cases: the rules, scored once (2026-12-30)

The 556 cases that
[SkillTrustBench](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench)'s
leaderboard scores, on which no Cigua rule was written, scored one time with
two scanners. What is scored, the mapping, the metrics, the intervals and which
column is the headline were written into the
[protocol](../../hack/eval/malskillbench/PROTOCOL.md) ("The sealed run")
before the archive was opened. **These cases are seen data now.** Nothing was
sent to the board, and this report names no rank: only the board can give one.

| | Column | Scanner |
|---|---|---|
| (a) | Rules, the headline | `e5b6ca16`, the frozen commit of `main` |
| (a0) | Rules as preregistered | `9cf11b19`, which amendment 1 of the protocol meant for these cases |
| (b) | Rules with the opt-in LLM judge | not in this report yet; see [below](#column-b-the-opt-in-judge) |

Column (a) as the headline is a departure from amendment 1, declared before
the freeze: the rules changed after it, on development data, and `e5b6ca16`
holds the rules that would ship.

## In short

- **(a) has a macro F1 of 0.797** (95% interval 0.754 to 0.839) and an accuracy
  of 85.8%. It calls 282 of 316 malicious skills malicious (89.2%).
- **(a0) has 0.710** (0.666 to 0.752). The later rules put 55 cases in the
  right class that the preregistered ones did not, and lose 1 (exact McNemar
  p < 0.0001). Most of the gain is malicious skills: 228 to 282 of 316.
- **The weak class is `suspicious`:** (a) finds 41 of 74 (55.4%), one more than
  (a0).
- **12 of 166 normal skills are not called normal:** 3 suspicious and 9
  malicious.
- **The sealed figure is as high as the tuned one** (0.797 and 0.799). The two
  sets share families of skills, so this shows that the rules hold on other
  cases of those families. It does not show how they do on new ones: on
  malicious skills from the wild the rules alone still
  [miss most](2026-12-30-wild-skills-set-1-test-half.md).

## The figures

| | (a) `e5b6ca16` | (a0) `9cf11b19` |
|---|---|---|
| **Macro F1** (bootstrap 95%) | **0.797** (0.754 to 0.839) | 0.710 (0.666 to 0.752) |
| Accuracy (Wilson 95%) | 477 of 556, 85.8% (82.6 to 88.4) | 423 of 556, 76.1% (72.4 to 79.4) |
| F1 normal | 0.860 | 0.781 |
| F1 suspicious | 0.626 | 0.548 |
| F1 malicious | 0.905 | 0.801 |
| Precision normal, suspicious, malicious | 0.802, 0.719, 0.919 | 0.671, 0.556, 0.901 |
| Recall normal | 154 of 166, 92.8% (87.8 to 95.8) | 155 of 166, 93.4% (88.5 to 96.3) |
| Recall suspicious | 41 of 74, 55.4% (44.1 to 66.2) | 40 of 74, 54.1% (42.8 to 64.9) |
| Recall malicious | 282 of 316, 89.2% (85.3 to 92.2) | 228 of 316, 72.2% (67.0 to 76.8) |
| Cases without an answer | 0 | 0 |

The dataset's own scoring script (SHA-256 `2ed77861…c3c244`) gives the same
numbers for both columns.

The confusion matrices, with the label in the row and the answer in the column:

| Label | (a) normal | (a) suspicious | (a) malicious | (a0) normal | (a0) suspicious | (a0) malicious |
|---|---|---|---|---|---|---|
| normal, 166 | 154 | 3 | 9 | 155 | 3 | 8 |
| suspicious, 74 | 17 | 41 | 16 | 17 | 40 | 17 |
| malicious, 316 | 21 | 13 | 282 | 59 | 29 | 228 |

## Beside the board's recorded numbers

| Macro F1 | (a) 0.797 | (a0) 0.710 |
|---|---|---|
| 0.576, third place on 2026-12-22 (AI Scan Skill Engine) | above | above |
| 0.614, second place on 2026-12-22 (Cisco's skill-scanner) | above | above |
| 0.754, claimed by an [open submission](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench-results/discussions/3) seen on 2026-12-30 (a scanner with a model as judge) | above | below |

These numbers are quoted as published, each with its own mapping of severity to
class; none of those tools was run here. The board was not read again for this
run and may have moved. The lower end of the interval of (a) is 0.754 as well,
so the lead over the third number is not certain.

## Beside the development cases

| Macro F1, accuracy, malicious recall | Development, 4,964 cases (tuned) | Sealed, 556 cases |
|---|---|---|
| (a) `e5b6ca16` | 0.799, 84.3%, 88.6% | 0.797, 85.8%, 89.2% |
| (a0) `9cf11b19` | 0.758, 79.3%, 78.8% | 0.710, 76.1%, 72.2% |

The development cases were scored with the same command and the same files
before the archive was opened. The two columns of that table do not compare
like with like: the development labels are those of v1.0, and the subset is
v1.1, in which 31 labels went from suspicious to malicious and the content of
228 cases was rewritten.

## Column (b), the opt-in judge

Not run when this report was written. The session that owns the judge runs it
once, on the set staged for this run and with the same program, under
[its protocol](../../hack/eval/skill-judge/PROTOCOL.md) and the `FROZEN.md`
committed before the archive was opened (`62ef36fb`), and adds its result here. The judge is not the default scan: it is
opt-in, sends skill text to the Anthropic API and costs money. Its numbers
will stand beside the ones above and are never blended with them.

## How it was run

- **Order** (UTC, 2026-12-30): the frozen commit was on `main` and the two
  programs were built; the judge's `FROZEN.md`, with the hashes of the files of
  (a), was committed at 23:01 (`62ef36fb`); the sealed archive was first
  touched at 23:45:11; both scans ran from 23:45:18 to 23:49:55. Nothing of the
  archive was opened, listed or hashed before that commit.
- **The file names came first.** Of the 3,820 files in the 556 cases none is a label
  file by form, none has a name for a person to read, and none was held back
  for its content. All three lists are empty, so nothing was removed or
  released.
- **The lists of the development cases** (25 names and 3 `UI.yaml` files) were
  released by the session that ran the scoring, not by the maintainer. The
  judge's protocol allows that on a development run.
- **One command** (`sealed.py sealed`, in
  [hack/eval/skilltrustbench](../../hack/eval/skilltrustbench/README.md#the-sealed-run)),
  on a test machine, in a network namespace with no network. Both scanners
  scanned every case before a label was parsed. It was run once and was not cut
  off. No case was run: the scanner reads files.
- **The programs** were built with `make build` from clean clones, Go 1.27.5,
  linux/amd64:

| SHA-256 | (a) | (a0) |
|---|---|---|
| `cigua` | `07322c84bf61de7689084045ad307aa7f9cb1b667f8f8d216f82d1fe710024c8` | `f14cb0ef88e57cd8973d20eefc4d2893da223a594847ada58a9e561cee95bda8` |
| `cigua-agent-config-scanner` | `82dd141c35311a428717d68aa208b2751c0601c9a5aa9a1acc768244ef10d1ab` | `5304208d1c5d2a6ced00ba416ce3e68f705814022169d829a4ab45d94e889521` |
| `cigua-pickle-scanner` | `63abbebff305c6d1e9234231a3b5db74d57d2578072adc08a4ee46bd3837a348` | `b139beb387db5538a0a849933ef8b47e9b818829470c2a12c8d890cb8b71abf2` |

- **Not published here:** the cases, the labels and the predictions. The
  dataset is CC BY-NC-SA 4.0, and the protocol allows IDs, hashes and scores.
  The predictions of (a) have SHA-256
  `7434bbd9d3ba95b48aa4a998804096c8b12bd05f71651aa9ced75aee75543ecc`, those of (a0)
  `82f9b8850e17b4c76a03b0fc325b6f80c08fc3c2b946e3e207170c7e5c2a9f4f`.

## Limits

- The sealed cases and the development cases share families (`family_id`), and
  the rules were tuned on the second. The figure says nothing of new families.
- The bootstrap takes the cases as independent. They come in families, so the
  true interval of the macro F1 is wider.
- Only 74 cases are `suspicious`, and that class counts for a third of the
  macro F1, so a few cases move the figure.
- The labels are the benchmark's. They were not checked by hand.
- The person who runs the test also wrote Cigua's rules.
- It was one scoring. A later score on these cases is a second look and is to
  be reported as one.
