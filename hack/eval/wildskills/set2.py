#!/usr/bin/env python3
"""Set 2 of the wild skill test (PROTOCOL-SET-2.md): the labels, the seen skills, the layout and the tables (stdlib only).

    python3 -I set2.py gather DATA CAND                   # rows to folders CAND/skills/N/NAME, and CAND/rows.tsv
    python3 -I set2.py lists CAND REFS.tsv OUT            # OUT/refs.tsv and OUT/texts.tsv, the input of near/
    python3 -I set2.py seen CAND REFS.tsv NEAR.tsv SEEN.tsv
    python3 -I set2.py layout CAND SEEN.tsv SET N         # the skills to score, as skills.py lays them out, and SET/labels.tsv
    python3 -I set2.py timing CAND SET                    # the skills the tools are timed on
    python3 -I set2.py scores SET/labels.tsv PEERS.tsv FIRST.tsv SCORES.tsv
    python3 -I set2.py tables SCORES.tsv [CIGUA.raw.jsonl]
    python3 -I set2.py flatten MSB OUT                    # the control: MalSkillBench's development half, OUT/asis and OUT/flat
    python3 -I set2.py pair ASIS.tsv FLAT.tsv CONTROL.tsv # both answers of each scanner to each of its skills
    python3 -I set2.py control CONTROL.tsv                # what the lost line breaks change

DATA holds the four files of the data set, whose digests are checked first. Nothing of a skill is run and no text of one is
printed or put in a table: rows are named by the data set's id. REFS.tsv has a line for each skill of the sets the rules
were written from or scored on: set, name, content digest and the path of its SKILL.md, each but the set possibly empty.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "malskillbench")]
import skills  # noqa: E402
import tables as model_tables  # noqa: E402  (on the path skills.py adds)

FILES = {
    "train": "9a216aedde1f6e89c61efaef18550ea58e854272310d5bad23dc2b94145ebb5b",
    "validation": "63a787680a75bd44560fd5c49a9b597bd191bfba55c8a0f3af46d2a81f03da67",
    "test": "89ab5a8383e2d0795cf3ea1fb715523e7f87463f3bf00f4354f421833a658209",
    "eval_holdout": "0c3d2f7d47ba03a235e0c6871acf60e9cad93ef082d78bacef19d065c2de8dad",
}
HALF_SEED = "wild set 2, two halves: "
# The seeded orders: the safe skills, those with no target, and the clean ones that are not safe, which the tools are timed on.
SEEDS = {"safe": "wild set 2, safe sample: ", "other": "wild set 2, no target: ", "clean": "wild set 2, timing: "}
CANDIDATES, OTHERS, NO_TARGET, TIMED = 9000, 2000, 1000, 200
LABELS = ("id", "set", "primary", "stricter", "looser", "vt_positive", "half", "verdict", "confidence", "virustotal", "vt_malicious",
          "static", "static_codes", "ss_status", "ss_severity", "ss_score")
ROWS = (*LABELS, "slug_name", "content", "text", "files", "bytes", "left", "dir")
SCORED = (*LABELS, "seen", "content", "files", "bytes")
CODE = re.compile(r"[a-z0-9_.-]{1,80}")
DEFINITIONS = ("vt_positive", "primary", "stricter", "looser")  # the first is the figure to quote

Row = dict[str, str]


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def count(value: object) -> int:
    return int(value) if isinstance(value, (int, float)) else 0


def owner_half(slug: str) -> str:
    """The half of the owner of a slug; one with no owner stands for itself."""
    return "read" if int(digest(HALF_SEED + slug.lower().split("/")[0])[:2], 16) % 2 == 0 else "test"


def label(raw: dict) -> Row:
    """The label fields of a row and what the definitions of the protocol make of them."""
    verdict, vt = raw.get("clawscan_verdict") or "", raw.get("virustotal_status") or ""
    engines = raw.get("virustotal_malicious_count")
    bad = verdict == "malicious"
    safe = (verdict == "clean" and raw.get("clawscan_confidence") == "high" and vt == "clean" and engines == 0
            and raw.get("virustotal_suspicious_count") == 0 and raw.get("static_status") == "clean")
    kind = "malicious" if bad else "safe" if safe else "clean" if verdict == "clean" else "other"
    codes = sorted({c for c in raw.get("static_reason_codes") or [] if isinstance(c, str) and CODE.fullmatch(c)})
    slug = (raw.get("skill_slug") or "").lower()
    return {"id": skills.plain(str(raw["id"])), "set": kind, "primary": "yes" if bad and vt == "malicious" else "",
            "stricter": "yes" if bad and count(engines) >= 2 else "", "looser": "yes" if bad else "",
            "vt_positive": "yes" if bad and vt in ("suspicious", "malicious") else "", "half": owner_half(slug) if bad else "",
            "verdict": verdict, "confidence": raw.get("clawscan_confidence") or "", "virustotal": vt,
            "vt_malicious": "" if engines is None else str(count(engines)), "static": raw.get("static_status") or "",
            "static_codes": ",".join(codes), "ss_status": raw.get("skillspector_status") or "",
            "ss_severity": raw.get("skillspector_severity") or "",
            "ss_score": "" if raw.get("skillspector_score") is None else str(raw["skillspector_score"]),
            "slug_name": folder(slug)}


def folder(slug: str) -> str:
    """The last part of a slug as a folder name."""
    name = re.sub(r"[^a-z0-9._-]", "-", slug.rsplit("/", 1)[-1])
    return name if name.strip(".") else "skill"


def write_skill(base: str, md: str, bundle: list) -> int:
    """Writes a skill's files as plain files of mode 600; returns how many were left out for their name."""
    left = 0
    for name, text in [("SKILL.md", md), *((f.get("path"), f.get("content")) for f in bundle)]:
        if not isinstance(text, str):
            continue
        parts = str(name or "").split("/")
        if not name or "\\" in name or "\0" in name or any(p in ("", ".", "..") or len(p.encode()) > 255 for p in parts):
            left += 1
            continue
        dest = os.path.join(base, *parts)
        try:
            os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError:  # the name of a file and of a folder, or a second file of one name
            left += 1
            continue
        with os.fdopen(fd, "wb") as h:
            h.write(text.encode(errors="replace"))
    return left


def records(data: str):
    for name in FILES:
        with open(os.path.join(data, name + ".jsonl"), encoding="utf-8") as f:
            for line in f:
                yield json.loads(line)


def gather(data: str, out: str, most: int = CANDIDATES, half: str = "", seed: str = "") -> str:
    """Every malicious row, and the first rows of the seeded orders. With half, the only other rows are the safe ones of
    the owners of that half, all of them, in the order of the seed."""
    seeds, limits = (({"safe": seed}, {"safe": None}) if half else (SEEDS, {"safe": most, "other": OTHERS, "clean": TIMED}))
    for name, want in FILES.items():
        with open(os.path.join(data, name + ".jsonl"), "rb") as h:
            if hashlib.file_digest(h, "sha256").hexdigest() != want:
                raise SystemExit(f"{name}.jsonl is not the pinned file")
    tally: Counter[str] = Counter()
    order: dict[str, list[tuple[str, str]]] = {k: [] for k in seeds}
    for raw in records(data):
        r = label(raw)
        tally[f"verdict {r['verdict'] or '-'}"] += 1
        if not (raw.get("skill_md_content") or "").strip():
            tally[f"no SKILL.md, {r['set']}"] += 1
            continue
        tally[r["set"]] += 1
        tally.update(d for d in DEFINITIONS if r[d])
        if r["set"] in order and half in ("", owner_half(raw.get("skill_slug") or "")):
            order[r["set"]].append((digest(seeds[r["set"]] + r["id"]), r["id"]))
    if half:
        tally[f"safe, of owners of the half to {half}"] = len(order["safe"])
    place = {i: n for kind, limit in limits.items() for n, (_, i) in enumerate(sorted(order[kind])[:limit])}
    os.makedirs(os.path.join(out, "skills"), mode=0o700)
    rows, ids = [], set()
    for raw in records(data):
        r = label(raw)
        if not (raw.get("skill_md_content") or "").strip() or (r["set"] != "malicious" and r["id"] not in place):
            continue
        if r["id"] in ids:
            raise SystemExit("two rows have one id")
        ids.add(r["id"])
        rel = os.path.join(str(len(rows)), r["slug_name"])
        base = os.path.join(out, "skills", rel)
        left = write_skill(base, raw["skill_md_content"], raw.get("skill_bundle_content") or [])
        content, files, size = skills.content(base)
        rows.append(r | {"content": content, "text": skills.text_key(raw["skill_md_content"].encode(errors="replace")),
                         "files": str(files), "bytes": str(size), "left": str(left), "dir": rel})
    rows.sort(key=lambda r: (r["set"], place.get(r["id"], 0), r["id"]))
    save(os.path.join(out, "rows.tsv"), ROWS, rows)
    tally["files left out for their name"] = sum(int(r["left"]) for r in rows)
    return "\n".join(f"{k}: {n}" for k, n in sorted(tally.items()))


def save(path: str, fields: tuple[str, ...], rows: list[Row]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        print(*fields, sep="\t", file=f)
        for r in rows:
            print(*(r[k] for k in fields), sep="\t", file=f)


def references(path: str) -> list[Row]:
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f, ("set", "name", "content", "path"), delimiter="\t", quoting=csv.QUOTE_NONE))


def lists(cand: str, refs: str, out: str) -> None:
    """The two lists near/ compares; the id of a reference is its set."""
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "refs.tsv"), "w", encoding="utf-8") as f:
        for r in references(refs):
            if r["path"]:
                print(r["set"], r["path"], sep="\t", file=f)
    for name, keep in (("texts", lambda r: True), ("read", lambda r: r["half"] == "read"), ("test", lambda r: r["half"] == "test")):
        with open(os.path.join(out, name + ".tsv"), "w", encoding="utf-8") as f:
            for r in skills.read(os.path.join(cand, "rows.tsv")):
                if keep(r):
                    print(r["id"], os.path.join(cand, "skills", r["dir"], "SKILL.md"), sep="\t", file=f)


def seen(cand: str, refs: str, near: str, out: str) -> str:
    """Which rules find each candidate in which set, by the protocol's four rules."""
    known: dict[str, dict[str, set[str]]] = {k: defaultdict(set) for k in ("digest", "text", "name")}
    for r in references(refs):
        if r["content"]:
            known["digest"][r["content"]].add(r["set"])
        if r["name"]:
            known["name"][folder(r["name"].lower())].add(r["set"])
        if r["path"]:
            with open(r["path"], "rb") as h:
                known["text"][skills.text_key(h.read())].add(r["set"])
    with open(near, encoding="utf-8") as f:
        close = dict(line.rstrip("\n").split("\t") for line in f)
    rows, tally = [], Counter()
    for r in skills.read(os.path.join(cand, "rows.tsv")):
        by = {"digest": known["digest"].get(r["content"], set()), "text": known["text"].get(r["text"], set()),
              "near": {close[r["id"]]} if r["id"] in close else set(), "name": known["name"].get(r["slug_name"], set())}
        why = [f"{k}:{s}" for k, sets in by.items() for s in sorted(sets)]
        rows.append({"id": r["id"], "seen": ",".join(why)})
        if why:
            tally[(r["set"], "any rule")] += 1
            tally[(r["set"], "name alone")] += all(w.startswith("name:") for w in why)
            tally.update((r["set"], k) for k, sets in by.items() if sets)
            tally.update((r["set"], "in " + s) for s in {s for sets in by.values() for s in sets})
    save(out, ("id", "seen"), rows)
    return "\n".join(f"{kind}, {k}: {n}" for (kind, k), n in sorted(tally.items()))


def merged(copies: list[Row]) -> Row:
    """One content once: a definition holds, a skill is seen and is of the half to read, when that is so of any copy."""
    out = dict(copies[0])
    for d in DEFINITIONS:
        out[d] = "yes" if any(c[d] for c in copies) else ""
    out["seen"] = next((c["seen"] for c in copies if c["seen"]), "")
    if out["set"] == "malicious" and (out["seen"] or any(c["half"] == "read" for c in copies)):
        out["half"] = "read"
    return out


def lay(cand: str, rows: list[Row], out: str) -> None:
    os.makedirs(os.path.join(out, "skills"))  # a new directory: an earlier run is never mixed in
    manifest = []
    for n, r in enumerate(rows):
        rel = os.path.join(f"b{n // skills.BATCH:03d}", f"{n:05d}", r["slug_name"])
        shutil.copytree(os.path.join(cand, "skills", r["dir"]), os.path.join(out, "skills", rel), symlinks=True)
        manifest.append(dict.fromkeys(skills.FIELDS, "") | {"row": str(n), "set": r["set"], "half": r["half"], "name": r["id"],
                                                             "content": r["content"], "files": r["files"], "bytes": r["bytes"], "dir": rel})
    save(os.path.join(out, "manifest.tsv"), skills.FIELDS, manifest)


def layout(cand: str, seen_table: str, out: str, most: int, others: int = NO_TARGET) -> str:
    """Every malicious content, and the first unseen ones with no target and safe, each content once."""
    why = {r["id"]: r["seen"] for r in skills.read(seen_table)}
    groups: dict[str, list[Row]] = {}
    for kind in ("malicious", "other", "safe"):  # a content belongs to the first of these that holds it
        for r in skills.read(os.path.join(cand, "rows.tsv")):
            if r["set"] == kind and (r["content"] not in groups or groups[r["content"]][0]["set"] == kind):
                groups.setdefault(r["content"], []).append(r | {"seen": why[r["id"]]})
    every = [merged(g) for g in groups.values()]
    rows, told = [r for r in every if r["set"] == "malicious"], []
    for kind, want in (("other", others), ("safe", most)):
        drawn = [r for r in every if r["set"] == kind]
        fresh = [r for r in drawn if not r["seen"]]
        if len(fresh) < want:
            raise SystemExit(f"{len(fresh)} skills of {kind} are gathered, not {want}")
        rows += fresh[:want]
        last = drawn.index(fresh[want - 1]) + 1
        told.append(f"{kind}, contents gone through for the sample: {last}, of them seen: {last - want}")
    lay(cand, rows, out)
    save(os.path.join(out, "labels.tsv"), SCORED, rows)
    tally = Counter((r["set"], "seen" if r["seen"] else "unseen") for r in rows)
    tally.update((d, h) for r in rows if not r["seen"] for d in DEFINITIONS if r[d] for h in ("both halves", r["half"]))
    return "\n".join([*(f"{k}, {s}: {n}" for (k, s), n in sorted(tally.items())), *told])


def timing(cand: str, out: str) -> None:
    lay(cand, [r | {"half": ""} for r in skills.read(os.path.join(cand, "rows.tsv")) if r["set"] == "clean"], out)


def shipped(r: Row) -> Row:
    """SkillSpector's answer as the data set ships it, by its status and by a high or critical severity."""
    if r["ss_status"] not in ("clean", "suspicious", "malicious"):
        return {"shipped-ss": "none", "shipped-ss-high": "none"}
    return {"shipped-ss": "clean" if r["ss_status"] == "clean" else "flagged",
            "shipped-ss-high": "flagged" if r["ss_severity"].lower() in skills.HIGH else "clean"}


def scores(labels: str, peers: str, first: str, out: str) -> None:
    """The labels of each scored skill with each scanner's answer, and SkillSpector's as the data set ships it."""
    tables = [{r["name"]: r for r in skills.read(p)} for p in (peers, first)]
    rows = []
    for r in skills.read(labels):
        a, b = (t[r["id"]] for t in tables)
        if {a["content"], b["content"]} != {r["content"]}:
            raise SystemExit("the tables are not of the same skills")
        rows.append(r | {"cigua": a["cigua"], "cigua-first": b["cigua"], "cisco": a["cisco"], "cisco-flow": a["cisco-flow"]} | shipped(r))
    save(out, (*SCORED, *TOOLS), rows)


TOOLS = ("cigua", "cigua-first", "cisco", "cisco-flow", "shipped-ss", "shipped-ss-high")
RUN = TOOLS[:4]
# The data set's SKILL.md texts have no line break, so every one gets this finding: it says nothing of a skill and is left out.
FLATTENED = "SKILL.md has no YAML frontmatter"


def versus(rows: list[Row], lead: str, others: tuple[str, ...]) -> list[str]:
    out = []
    for t in others:
        a = sum(r[lead] == "flagged" and r[t] != "flagged" for r in rows)
        b = sum(r[t] == "flagged" and r[lead] != "flagged" for r in rows)
        p = model_tables.mcnemar(a, b)
        out.append(f"only {lead} {a}, only {t} {b}, McNemar p {'< 0.0001' if p < 0.00005 else f'= {p:.4f}'}")
    return out


def block(title: str, rows: list[Row], tools: tuple[str, ...] = TOOLS, run: tuple[str, ...] = RUN) -> list[str]:
    """Each scanner's catches of these skills, and the first one against the others that were run here."""
    out = [f"\n## {title}: {len(rows)}"]
    for t in tools:
        by = Counter(r[t] for r in rows)
        out.append(f"{t}\t{model_tables.wilson(by['flagged'], len(rows) - by['none'])}\terrors {by['error']}, no result {by['none']}")
    out += versus(rows, run[0], run[1:])
    out.append(f"flagged by no scanner run here: {sum(all(r[t] != 'flagged' for t in run) for r in rows)}")
    return out


def report(rows: list[Row]) -> list[str]:
    new = [r for r in rows if not r["seen"]]
    out = []
    for d in DEFINITIONS:
        for h in ("", "read", "test"):
            out += block(f"Malicious, {d}, unseen{', half to ' + h if h else ''}", [r for r in new if r[d] and h in ("", r["half"])])
    old = [r for r in rows if r["seen"]]
    out += block("Malicious, looser, seen", [r for r in old if r["looser"]])
    out += block("Malicious, looser, seen by name alone",
                 [r for r in old if r["looser"] and all(w.startswith("name:") for w in r["seen"].split(","))])
    out += block("Safe, unseen (flagged is a false alarm)", [r for r in new if r["set"] == "safe"])
    out += block("No target (verdict suspicious), unseen", [r for r in new if r["set"] == "other"])
    for title, keep in (("Malicious, vt_positive", lambda r: r["vt_positive"]), ("Safe", lambda r: r["set"] == "safe")):
        out += block(f"{title}, unseen, SKILL.md alone", [r for r in new if keep(r) and r["files"] == "1"])
        out += block(f"{title}, unseen, with other files", [r for r in new if keep(r) and r["files"] != "1"])
    by_code = defaultdict(list)
    for r in new:
        if r["looser"]:
            for c in r["static_codes"].split(",") if r["static_codes"] else ["(no code)"]:
                by_code[c].append(r)
    out.append("\n## Malicious, looser, unseen, by static reason code\ncode\tskills\t" + "\t".join(RUN))
    out += ["\t".join([c, str(len(g)), *(str(sum(r[t] == "flagged" for r in g)) for t in RUN)])
            for c, g in sorted(by_code.items(), key=lambda x: (-len(x[1]), x[0])) if len(g) >= 5]
    return out


def rules(rows: list[Row], raw: str) -> list[str]:
    """Skills with a finding of each Cigua rule, and with a high or critical one; a line of the raw run is a row of the set."""
    found: dict[int, Counter[tuple[str, bool]]] = defaultdict(Counter)
    for w in skills.saved(raw):
        if w["tool"] == "cigua":
            for line in w["stdout"].splitlines():
                if line.startswith("{"):
                    f = json.loads(line)
                    if f["message"].startswith(FLATTENED):
                        continue
                    uid = f["finding_info"]["analytic"]["uid"]
                    found[int(w["unit"])][(uid if re.fullmatch(r"CG-[A-Z]+-\d+", uid) else "other", f["severity"] in ("High", "Critical"))] += 1
    out = []
    for title, keep in (("malicious, looser, unseen", lambda r: r["looser"] and not r["seen"]),
                        ("malicious, VirusTotal-positive, unseen", lambda r: r["vt_positive"] and not r["seen"]),
                        ("safe, unseen", lambda r: r["set"] == "safe"), ("no target, unseen", lambda r: r["set"] == "other" and not r["seen"])):
        units = [n for n, r in enumerate(rows) if keep(r)]
        out.append(f"\n## Cigua's rules, {title}: {len(units)}\nrule\tskills with a finding\tskills with a high or critical one")
        for uid in sorted({u for n in units for u, _ in found[n]}):
            out.append(f"{uid}\t{sum(any(u == uid for u, _ in found[n]) for n in units)}\t{sum((uid, True) in found[n] for n in units)}")
        out.append(f"no finding\t{sum(not found[n] for n in units)}\t")
    for d in DEFINITIONS:
        missed = [n for n, r in enumerate(rows) if r[d] and not r["seen"] and r["cigua"] != "flagged"]
        out.append(f"\n## Missed by Cigua, malicious, {d}, unseen: {len(missed)}")
        out.append(f"no finding at all\t{sum(not found[n] for n in missed)}\nfindings below the gate only\t{sum(bool(found[n]) for n in missed)}")
        out.append(f"caught by a Cisco mode\t{sum('flagged' in (rows[n]['cisco'], rows[n]['cisco-flow']) for n in missed)}")
        out.append(f"SKILL.md alone\t{sum(rows[n]['files'] == '1' for n in missed)}")
        for field, name in (("virustotal", "VirusTotal status"), ("static_codes", "static reason code")):
            by = Counter(c or "(none)" for n in missed for c in rows[n][field].split(","))
            out += [f"{name} {c}\t{k}" for c, k in sorted(by.items(), key=lambda x: (-x[1], x[0]))]
    return out


def flatten(msb: str, out: str) -> None:
    """The skills of the development half twice: as released, and with SKILL.md's white space collapsed as the data set has it."""
    half = [r for r in skills.read(os.path.join(msb, "manifest.tsv")) if r["half"] == "dev"]
    for kind in ("asis", "flat"):
        manifest = []
        for n, r in enumerate(half):
            rel = os.path.join(f"b{n // skills.BATCH:03d}", f"{n:05d}", os.path.basename(r["dir"]))
            dest = os.path.join(out, kind, "skills", rel)
            shutil.copytree(os.path.join(msb, "skills", r["dir"]), dest, symlinks=True)
            md = os.path.join(dest, "SKILL.md")
            if kind == "flat" and os.path.isfile(md):
                with open(md, encoding="utf-8", errors="replace") as f:
                    text = " ".join(f.read().split())
                with open(md, "w", encoding="utf-8") as f:
                    f.write(text)
            content, files, size = skills.content(dest)
            manifest.append(r | {"row": str(n), "content": content, "files": str(files), "bytes": str(size), "dir": rel})
        save(os.path.join(out, kind, "manifest.tsv"), skills.FIELDS, manifest)


CONTROLLED = ("cigua", "cisco", "cisco-flow")
CONTROL = ("set", "vector", "content", "files", *CONTROLLED, *(t + "-flattened" for t in CONTROLLED))


def pair(asis: str, flat: str, out: str) -> None:
    a, b = skills.read(asis), skills.read(flat)
    if [(r["row"], r["name"]) for r in a] != [(r["row"], r["name"]) for r in b]:
        raise SystemExit("the two tables are not of the same skills")
    save(out, CONTROL, [x | {t + "-flattened": y[t] for t in CONTROLLED} for x, y in zip(a, b)])


def control(rows: list[Row]) -> list[str]:
    out = ["skills\tscanner\tas released\tflattened\tonly as released\tonly flattened\tMcNemar p"]
    groups = [(k, lambda r, k=k: r["set"] == k) for k in ("generated", "wild", "benign")]
    groups += [(f"generated {v}", lambda r, v=v: r["set"] == "generated" and r["vector"] == v) for v in ("CI", "PI", "MIXED")]
    for alone in (False, True):
        for name, keep in groups:
            part = [r for r in rows if keep(r) and (not alone or r["files"] == "1")]
            for t in CONTROLLED if part else ():
                was, now = ([r[c] == "flagged" for r in part] for c in (t, t + "-flattened"))
                lost, gained = sum(x and not y for x, y in zip(was, now)), sum(y and not x for x, y in zip(was, now))
                p = model_tables.mcnemar(lost, gained)
                out.append(f"{name}{', SKILL.md alone' if alone else ''}\t{t}\t{model_tables.wilson(sum(was), len(part))}\t"
                           f"{model_tables.wilson(sum(now), len(part))}\t{lost}\t{gained}\t{'< 0.0001' if p < 0.00005 else f'{p:.4f}'}")
    return out


def main(argv: list[str]) -> int:
    cmd, a = (argv[0], argv[1:]) if argv else ("", [])
    if cmd == "gather" and len(a) == 2:
        print(gather(*a))
    elif cmd == "lists" and len(a) == 3:
        lists(*a)
    elif cmd == "seen" and len(a) == 4:
        print(seen(*a))
    elif cmd == "layout" and len(a) == 4:
        print(layout(a[0], a[1], a[2], int(a[3])))
    elif cmd == "timing" and len(a) == 2:
        timing(*a)
    elif cmd == "scores" and len(a) == 4:
        scores(*a)
    elif cmd == "tables" and len(a) in (1, 2):
        rows = skills.read(a[0])
        print(*report(rows), *(rules(rows, a[1]) if a[1:] else []), sep="\n")
    elif cmd == "flatten" and len(a) == 2:
        flatten(*a)
    elif cmd == "pair" and len(a) == 3:
        pair(*a)
    elif cmd == "control" and len(a) == 1:
        print(*control(skills.read(a[0])), sep="\n")
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
