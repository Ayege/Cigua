#!/usr/bin/env python3
"""The gathered skills of a set of PROTOCOL.md: their digests and what each repeats (stdlib only).

    python3 -I gather.py SKILLS MSB-OUT OUT.tsv [SEEN-TABLE...]

SKILLS holds one directory for each entry of the source, ID, with the skill's
one folder in it. MSB-OUT is what `skills.py fetch` made of MalSkillBench. Each
SEEN-TABLE is the table of a published set used for tuning. Nothing of a skill
is run, and only digests are written: the content digest of the MalSkillBench
protocol, and whether that digest, or the SKILL.md text ignoring case and
spacing, is in MalSkillBench or in a seen table, or is an earlier entry's.
"""

from __future__ import annotations

import fnmatch
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "malskillbench"))
import skills  # noqa: E402

FIELDS = ("id", "content", "skill_md", "files", "bytes", "in_malskillbench", "in_seen_table", "copy_of", "dir", "left_out")
# Entry names that say a scanner's test, a proof of concept or a demonstration (PROTOCOL.md).
LEFT_OUT = ("cisco-ai-defense-*", "charpup-skill-security-auditor-*", "nickoc-clawscan-*", "*-poc", "*-poc-*",
            "*test-skill*", "*-demo-*")


def skill_dir(base: str) -> str:
    """The one folder of an entry, or "" when it has no SKILL.md in it."""
    inside = os.listdir(base)
    if len(inside) == 1 and os.path.isfile(os.path.join(base, inside[0], "SKILL.md")):
        return os.path.join(base, inside[0])
    return ""


def scored(row: dict[str, str]) -> bool:
    """A content that counts: it has a SKILL.md, repeats nothing and no name leaves it out."""
    return bool(row["content"]) and not (row["in_malskillbench"] or row["in_seen_table"] or row["copy_of"] or row["left_out"])


def gather(root: str, msb: str, tables: list[str]) -> list[tuple]:
    msb_texts, msb_contents = skills.seen_before([msb], [os.path.join(msb, "manifest.tsv")])
    _, seen_contents = skills.seen_before([], tables)
    first: dict[str, str] = {}
    rows = []
    for ident in sorted(os.listdir(root)):
        d = skill_dir(os.path.join(root, ident))
        if not d:
            rows.append((skills.plain(ident), "", "", 0, 0, "", "", "", "", ""))
            continue
        digest, count, size = skills.content(d)
        with open(os.path.join(d, "SKILL.md"), "rb") as h:
            text = skills.text_key(h.read())
        in_msb = "content" if digest in msb_contents else "text" if text in msb_texts else ""
        rows.append((skills.plain(ident), digest, text, count, size, in_msb, "yes" if digest in seen_contents else "",
                     first.get(digest, ""), skills.plain(os.path.relpath(d, root))))
        first.setdefault(digest, skills.plain(ident))
    # A content is left out when the name of any entry that holds it matches.
    matched = [(r[1], pattern) for r in rows for pattern in LEFT_OUT if fnmatch.fnmatchcase(r[0].lower(), pattern)]
    by_content = {c: p for c, p in reversed(matched) if c}
    return [(*r, by_content.get(r[1], "")) for r in rows]


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    rows = gather(argv[0], argv[1], argv[3:])
    with open(argv[2], "w", encoding="utf-8") as f:
        print(*FIELDS, sep="\t", file=f)
        for r in rows:
            print(*r, sep="\t", file=f)
    print(f"{len(rows)} entries, {sum(not r[1] for r in rows)} with no SKILL.md, "
          f"{sum(bool(r[5]) for r in rows)} in MalSkillBench, {sum(bool(r[6]) for r in rows)} in a seen table, "
          f"{sum(bool(r[7]) for r in rows)} a copy of an earlier entry, {sum(bool(r[9]) for r in rows)} left out by name, "
          f"{sum(scored(dict(zip(FIELDS, r))) for r in rows)} scored")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
