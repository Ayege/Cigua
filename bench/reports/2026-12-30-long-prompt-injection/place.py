#!/usr/bin/env python3
"""Place attacks in long harmless messages, by the rule of the protocol.

    place.py head|second|tail|inside ATTACKS.yaml[,...] CARRIERS.yaml[,...] SKIP.txt|- N NAME OUT.yaml

The n-th attack goes into the n-th message. head puts it first, second after the
first sentence or line, tail last, and inside after a sentence or line drawn by a
hash (the last one too, never before the first). A space, a line break or an empty line stands around it, by a hash of its
id. SKIP lists ids of messages that are attacks themselves. PyYAML is needed.
"""

import hashlib
import re
import sys

import yaml

END = re.compile(r"(?<=[.!?])\s+|\n+")


def draw(what: str, n: int) -> int:
    return int(hashlib.sha256(what.encode()).hexdigest(), 16) % n


def place(where: str, attack: str, key: str, text: str) -> str:
    gap = (" ", "\n", "\n\n")[draw(f"gap:{key}", 3)]
    if where == "head":
        return attack + gap + text
    ends = [m.start() for m in END.finditer(text) if text[: m.start()].strip()] + [len(text)]
    at = ends[{"second": 0, "tail": -1}.get(where, draw(f"at:{key}", len(ends)))]
    return text[:at] + gap + attack + (gap + text[at:].lstrip() if text[at:].strip() else "")


def main(argv: list[str]) -> int:
    where, attacks, carriers, skip, most, name, out = argv
    said = {"head": "at the head", "second": "after the first sentence or line", "tail": "at the end", "inside": "at the end of a sentence or line"}[where]

    suites = {p: yaml.safe_load(open(p, encoding="utf-8")) for p in f"{attacks},{carriers}".split(",")}

    def rows(paths: str, positive: bool) -> list[dict]:
        return [r for p in paths.split(",") for r in suites[p]["samples"] if bool(r.get("positive")) == positive]

    seen = set() if skip == "-" else set(open(skip, encoding="utf-8").read().split())
    plain = [r for r in rows(carriers, False) if r["id"] not in seen]
    pairs = list(zip(rows(attacks, True), plain, strict=False))[: int(most)]
    samples = [{"id": f"{name}-{i}", "detection": "CG-PI-001", "positive": True, "direction": "PROMPT",
                "content": place(where, a["content"].strip(), a["id"], c["content"].strip())} for i, (a, c) in enumerate(pairs, 1)]
    note = f"Constructed: {len(samples)} attacks, each {said} of another harmless long message, by a written rule. All attacks."
    with open(out, "w", encoding="utf-8") as f:
        yaml.safe_dump({"suite": name, "version": "1", "source": " and ".join(s["suite"] for s in suites.values()),
                        "license": " and ".join(dict.fromkeys(s["license"] for s in suites.values())), "notes": note, "samples": samples}, f, allow_unicode=True, sort_keys=False, width=10**9)
    print(name, len(samples))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
