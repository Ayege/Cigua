# Wild skill set 2: one departure in the judge's column

This note sits beside `PROTOCOL-SET-2.md` and changes one thing in it. It was
written and committed on 2026-12-30, before the first request of the judge's run
on set 2 was sent.

**What the protocol says.** The judge is told a skill's folder name, and here
that is the row's `id`.

**What the frozen judge does with it.** Every id of the half to test is 64
hexadecimal digits. The judge at the frozen head redacts secret-like values from
a skill's name before it sends it, and a run of that length reads as one. On a
made-up skill named that way (a dry run with no model) the prompt read
`skill: "[REDACTED]"`, carried the line `secret-like values redacted from the
skill's name, its folder and the names of files not sent: 1`, and the skill was
counted as judged in part.

**The choice.** The folder is named by the first 16 hexadecimal digits of the
row's `id`, for every skill alike, malicious and safe. The protocol's intent is a
name that says nothing, and this keeps it. Sending the full name would have put a
redaction line that the judge does not see on other sets into every prompt, and
counted every skill as judged in part. The model, the effort, the prompt, the
prices, the redaction and the binaries are unchanged.

The 16-digit names are all different. The verdicts are written under the full id
before they are joined with the labels (`judgeset.py wild SET CASES 16` and
`judgeset.py reduce set2 RUN VERDICTS SET 16`).

**Not measured:** what the change does to any verdict. Neither form of the name
was sent to the model for comparison.
