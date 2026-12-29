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

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "malskillbench"))
import skills  # noqa: E402

FIELDS = ("id", "content", "skill_md", "files", "bytes", "in_malskillbench", "in_seen_table", "copy_of", "dir")


def skill_dir(base: str) -> str:
    """The one folder of an entry, or "" when it has no SKILL.md in it."""
    inside = os.listdir(base)
    if len(inside) == 1 and os.path.isfile(os.path.join(base, inside[0], "SKILL.md")):
        return os.path.join(base, inside[0])
    return ""


def gather(root: str, msb: str, tables: list[str]) -> list[tuple]:
    msb_texts, msb_contents = skills.seen_before([msb], [os.path.join(msb, "manifest.tsv")])
    _, seen_contents = skills.seen_before([], tables)
    first: dict[str, str] = {}
    rows = []
    for ident in sorted(os.listdir(root)):
        d = skill_dir(os.path.join(root, ident))
        if not d:
            rows.append((skills.plain(ident), "", "", 0, 0, "", "", "", ""))
            continue
        digest, count, size = skills.content(d)
        with open(os.path.join(d, "SKILL.md"), "rb") as h:
            text = skills.text_key(h.read())
        in_msb = "content" if digest in msb_contents else "text" if text in msb_texts else ""
        rows.append((skills.plain(ident), digest, text, count, size, in_msb, "yes" if digest in seen_contents else "",
                     first.get(digest, ""), skills.plain(os.path.relpath(d, root))))
        first.setdefault(digest, skills.plain(ident))
    return rows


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
          f"{sum(bool(r[7]) for r in rows)} a copy of an earlier entry")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
