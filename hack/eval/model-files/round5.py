#!/usr/bin/env python3
"""The fifth round of the fresh-file test: safe files of two strata (ROUND-5.md; stdlib and curl only).

    python3 -I round5.py run OUT seen-templates.sha256 SEEN... -- SCORE...   # SEEN: tables and lists of files used before
    python3 -I round5.py run OUT seen-templates.sha256 SEEN... --resume -- SCORE...   # the same SEEN as before
    python3 -I round5.py split TABLE OUT      # OUT-natural.tsv and OUT-quota.tsv, the group being the kind of the file
    python3 -I round5.py tables TABLE SEEN... [--against BEFORE SEEN...]...   # each earlier round, and all of them pooled
    python3 -I round5.py tags FILE...         # the type strings of restore_type_tag in each TorchScript archive

run takes the files of ROUND-5.md in the order of the rule, in the batches of round3.py. The natural stratum is drawn
first, as in rounds 2 and 3: a file counts toward the kind it was listed as (pickle, format, template, gguf), and the
kind its bytes show (round4.py's classify) is written down for the tables only. The quota stratum is drawn after it, as
in round 4: from the general draw, then from the tag lists, then GGUF files. A repository or a content that is in the
first stratum is left out of the second. The malicious stratum is not in this script yet.

How the rule is read where it leaves a choice, fixed before the freeze: "after the natural stratum's last candidate"
is, for each of pickle, format and template, after the last candidate of that kind that the natural stratum kept or
left out; the general draw of the quota stratum keeps only its own three kinds (a joblib file found there is left out,
as those come from the tag lists), and a template that looks up a table counts as a template.

The table's groups are "natural-KIND" and "quota-KIND". Two things differ from round 4 in what stays on the disk. Every
TorchScript archive is kept, because each is read whether flagged or not. A GGUF file that only fickling or ModelAudit
flags is deleted after its templates are written to gguf-templates.jsonl: the flag is about the test's own cut, and the
template is what is read by hand. A batch is also scored when all the files on the disk reach DISK bytes.
"""

from __future__ import annotations

import collections
import hashlib
import itertools
import json
import os
import pickletools
import shutil
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch  # noqa: E402
import round2  # noqa: E402
import round3  # noqa: E402
import round4  # noqa: E402  (which puts the scanner's directory on the path)
import scanner  # noqa: E402  (torchscript_type and the two member rules only: the grammar is the scanner's, not a copy)
import tables  # noqa: E402

START, STOP = 40_000, 160_000              # ranks by downloads of the general draw
GGUF_RANKS = {"natural": (15_000, 20_000), "quota": (20_000, 22_000)}
PAGE = 1_000
TAG_PAGES = 10
NATURAL = {"pickle": 700, "format": 100, "template": 200, "gguf": 150}
NATURAL_ARGS = 250
QUOTA = {"pickle": 50, "torchscript": 40, "joblib": 100, "keras": 100, "format": 20, "template": 30, "gguf": 30}
QUOTA_ARGS = 150
GENERAL = ("pickle", "format", "template")
DISK = 1_500_000_000                       # bytes on the disk, kept files and all, at which a batch is scored too
BY_CUT = ("fickling", "modelaudit")        # the tools whose flag on a cut GGUF file is not kept as a file
Job = tuple[str, str, str, str]


def family(path: str) -> str:
    """The kind a file was listed as (round2.picks), told from its path."""
    low = path.lower()
    if os.path.basename(path) in ("chat_template.jinja", "tokenizer_config.json"):
        return "template"
    return "gguf" if low.endswith(".gguf") else "pickle" if low.endswith(fetch.PICKLES) else "format"


class Batches(round3.Batches):
    TABLE = "round5.tsv"
    stratum = "natural"

    def keep(self, group: str, source: str, revision: str, path: str, data: bytes, named: str = "") -> None:
        kind = round4.classify(group, path, data) if self.stratum == "natural" else group
        fetch.Store.keep(self, f"{self.stratum}-{kind}", source, revision, path, data, named)
        if group in round2.TEMPLATES:
            self.digests[len(self.rows) - 1] = {round2.digest(t) for t in round2.templates(path, data)}
        self.on_disk += len(data)
        if self.on_disk >= DISK or sum(r[5] for r in self.rows[self.done:]) >= self.limit:
            self.flush()

    def prune(self, scored: list[tables.Row]) -> None:
        """Deletes the files of a scored batch that no scanner flagged, but for the archives and the GGUF files above."""
        for r in scored:
            d = os.path.join(self.out, r["group"], r["dir"])
            kind = r["group"].partition("-")[2]
            by = {t for t in round3.tools(r) if r[t] in tables.FLAGGED}
            if not os.path.isdir(d) or kind == "torchscript" or by and not (kind == "gguf" and by <= set(BY_CUT)):
                continue
            if by:
                with open(os.path.join(d, os.listdir(d)[0]), "rb") as f:
                    texts = round2.gguf_templates(f.read())[0]
                with open(os.path.join(self.out, "gguf-templates.jsonl"), "a", encoding="utf-8") as f:
                    print(json.dumps({"dir": r["dir"], "source": r["source"], "path": r["path"], "templates": texts}), file=f)
            shutil.rmtree(d)

    def close(self) -> None:
        super().close()
        split(os.path.join(self.out, self.TABLE), os.path.join(self.out, "safe"))


def listed(out: str, used: set[str]) -> dict[str, list[Job]]:
    """Every candidate by list, in order of downloads; their ranks go to OUT/ranks.tsv."""
    ranks: list[tuple[str, int, str]] = []

    def models(name: str, query: str, first: int, last: int):
        n = 0
        for n, m in enumerate(itertools.islice(fetch.listing(-(-last // PAGE), query), last), 1):
            if n > first:
                ranks.append((name, n, m["id"]))
                yield m
        print(f"list {name}: {n} models read, to rank {last}", flush=True)

    lists = {"general": round2.picks(models("general", "", START, STOP), used)}
    for stratum, (first, last) in GGUF_RANKS.items():
        lists[f"gguf-{stratum}"] = round2.gguf_picks(models(f"gguf-{stratum}", "&filter=gguf", first, last), used)
    for kind, tags in round4.TAGS.items():
        lists[kind] = [j for t in tags for j in round2.picks(models(t, f"&filter={t}", 0, TAG_PAGES * PAGE), used) if j[0] in ("pickle", "format")]
    os.makedirs(out)
    with open(os.path.join(out, "ranks.tsv"), "w", encoding="utf-8") as f:
        wanted = {j[1] for js in lists.values() for j in js}
        print("list", "rank", "repository", sep="\t", file=f)
        for r in ranks:
            if r[2] in wanted:
                print(*r, sep="\t", file=f)
    return lists


def after(jobs: list[Job], tried: set[tuple[str, str]]) -> dict[str, int]:
    """For each kind of the general draw, the place in jobs after its last candidate that was tried."""
    cut = dict.fromkeys(GENERAL, 0)
    for n, j in enumerate(jobs, 1):
        if (j[1], fetch.plain(j[3])) in tried:
            cut[j[0]] = n
    return cut


def run(out: str, seen_file: str, used_files: list[str], score: round3.Score, resume: bool = False) -> None:
    with open(seen_file, encoding="utf-8") as f:
        seen = set(f.read().split())
    jobs_file, cut_file = os.path.join(out, "jobs.json"), os.path.join(out, "natural-done.json")
    if resume:
        store = Batches(out, score, resume=True)
        with open(jobs_file, encoding="utf-8") as f:
            lists = {k: [tuple(j) for j in js] for k, js in json.load(f).items()}
        seen |= set().union(*store.digests.values())
    else:
        lists = listed(out + ".lists", round2.repositories(used_files))
        store = Batches(out, score)
        with open(jobs_file, "w", encoding="utf-8") as f:
            json.dump(lists, f)
        with open(os.path.join(out, "candidates.tsv"), "w", encoding="utf-8") as f:
            print("list", "kind", "repository", "revision", "path", sep="\t", file=f)
            for name, js in lists.items():
                for j in js:
                    print(name, *j[:3], fetch.plain(j[3]), sep="\t", file=f)
        os.replace(os.path.join(out + ".lists", "ranks.tsv"), os.path.join(out, "ranks.tsv"))
        os.rmdir(out + ".lists")
        store.save()
    hashes = round4.known(used_files)
    rows = lambda stratum: [r for r in store.rows if r[0].startswith(stratum + "-")]  # noqa: E731
    tried = lambda: {(r[2], r[4]) for r in store.rows} | {(s[0], s[1]) for s in store.skipped}  # noqa: E731
    args = lambda rs: sum(os.path.basename(r[4]) == "training_args.bin" for r in rs)  # noqa: E731

    if not os.path.exists(cut_file):
        def new(kind: str, path: str, data: bytes) -> str:
            return "seen" if hashlib.sha256(data).hexdigest() in hashes else kind

        have = collections.Counter(family(r[4]) for r in rows("natural"))
        have["args"] = args(rows("natural"))
        done = tried()
        for name, kinds in (("general", GENERAL), ("gguf-natural", ("gguf",))):
            left = [j for j in lists[name] if (j[1], fetch.plain(j[3])) not in done]
            round2.collect(store, left, seen, {k: NATURAL[k] for k in kinds}, have, new, args_max=NATURAL_ARGS)
        store.flush()  # the strata share no batch
        with open(cut_file, "w", encoding="utf-8") as f:
            json.dump(after(lists["general"], tried()), f)
        print("the natural stratum is done:", dict(have), flush=True)
    with open(cut_file, encoding="utf-8") as f:
        cut = json.load(f)
    store.stratum = "quota"
    first, done = {r[2] for r in rows("natural")}, tried()
    hashes |= {r[6] for r in rows("natural")}

    def classed(kind: str, path: str, data: bytes) -> str:
        if hashlib.sha256(data).hexdigest() in hashes:
            return "seen"
        kind = round4.classify(kind, path, data)
        return "template" if kind == "lookup" else kind

    have = collections.Counter(r[0].partition("-")[2] for r in rows("quota"))
    have["args"] = args(rows("quota"))
    left = {k: [j for j in js if j[1] not in first and (j[1], fetch.plain(j[3])) not in done] for k, js in lists.items()}
    beyond = set(j for n, j in enumerate(lists["general"], 1) if n > cut[j[0]])
    left["general"] = [j for j in left["general"] if j in beyond]
    for name, kinds in (("general", GENERAL), *((k, (k,)) for k in round4.TAGS), ("gguf-quota", ("gguf",))):
        round2.collect(store, left[name], seen, {k: QUOTA[k] for k in kinds}, have, classed,
                       {k: v for k, v in round4.FAMILIES.items() if k != "template"}, QUOTA_ARGS)
    store.close()


def strata(table: str) -> dict[str, list[tables.Row]]:
    """The rows of each stratum, their group the kind of the file."""
    out: dict[str, list[tables.Row]] = {"natural": [], "quota": []}
    for r in tables.read(table):
        stratum, _, kind = r["group"].partition("-")
        out[stratum].append({**r, "group": kind})
    return out


def split(table: str, to: str, parts: dict[str, list[tables.Row]] | None = None) -> list[str]:
    names = []
    for stratum, rows in (strata(table) if parts is None else parts).items():
        names.append(f"{to}-{stratum}.tsv")
        with open(names[-1], "w", encoding="utf-8") as f:
            if rows:
                print(*rows[0], sep="\t", file=f)
            for r in rows:
                print(*r.values(), sep="\t", file=f)
    return names


def report(table: str, seen_files: list[str], against: list[list[str]]) -> None:
    with tempfile.TemporaryDirectory() as d:
        natural, quota = split(table, os.path.join(d, "t"))
        print("# The natural stratum: the false alarm rate")
        round2.report(natural, seen_files)
        now = round2.counted(tables.read(natural), seen_files)
        rounds = [round2.counted(tables.read(a[0]), a[1:]) for a in against]
        compare(now, rounds, [a[0] for a in against])
        print("\n# The quota stratum: NOT a false alarm rate, its kinds are drawn beyond their share")
        round2.report(quota, seen_files)


def compare(now: list[tables.Row], rounds: list[list[tables.Row]], names: list[str]) -> None:
    """Each tool's share of the rows of now beside that of each earlier round, and of all of them pooled."""
    if rounds:
        print("\n## Against earlier rounds, Fisher's exact test, two-sided")
    pooled = [r for rows in rounds for r in rows]
    for title, keep in (("All files", lambda r: True), ("Those that hold a pickle", lambda r: r["pickle"] == "yes"),
                        ("Those that hold a chat template", lambda r: r["group"] in round2.TEMPLATES)):
        for name, then in [*zip(names, rounds)] + ([("pooled", pooled)] if len(rounds) > 1 else []):
            for t in round3.tools(now[0]):
                if all(t in r for r in then):
                    (k1, n1), (k2, n2) = (round3.share([r for r in rs if keep(r)], t) for rs in (then, now))
                    print(f"  {title}, {name}: {t} {k1} of {n1} then, {k2} of {n2} now, p = {tables.fisher(k1, n1, k2, n2):.4f}")


def calls(body: bytes) -> list[object]:
    """The second argument of each call of restore_type_tag, read opcode by opcode with pickletools: nothing is loaded.
    None stands for one that is not text. ValueError when the pickle cannot be read to its end."""
    mark, thing = object(), object()
    stack: list = []
    memo: dict = {}
    out: list[object] = []

    def to_mark() -> list:
        at = len(stack) - 1 - stack[::-1].index(mark)
        items = stack[at + 1:]
        del stack[at:]
        return items

    try:
        for op, arg, _ in pickletools.genops(body):
            n = op.name
            if n in ("GET", "BINGET", "LONG_BINGET"):
                stack.append(memo[arg])
            elif n in ("PUT", "BINPUT", "LONG_BINPUT"):
                memo[arg] = stack[-1]
            elif n == "MEMOIZE":
                memo[len(memo)] = stack[-1]
            elif n == "MARK":
                stack.append(mark)
            elif n == "POP_MARK":
                to_mark()
            elif n == "DUP":
                stack.append(stack[-1])
            elif n == "GLOBAL":
                stack.append(("global", arg.replace(" ", ".")))
            elif n == "STACK_GLOBAL":
                name, module = stack.pop(), stack.pop()
                stack.append(("global", f"{module}.{name}"))
            elif n == "TUPLE":
                stack.append(("tuple", to_mark()))
            elif n in ("TUPLE1", "TUPLE2", "TUPLE3"):
                k = int(n[-1])
                stack[-k:] = [("tuple", stack[-k:])]
            elif n == "REDUCE":
                given, func = stack.pop(), stack.pop()
                if func == ("global", scanner.TYPE_TAG):
                    items = given[1] if isinstance(given, tuple) and given[0] == "tuple" else []
                    out.append(items[1] if len(items) == 2 and isinstance(items[1], str) else None)
                stack.append(thing)
            else:
                before, made = op.stack_before, op.stack_after
                if pickletools.stackslice in before:
                    to_mark()
                    before = before[:before.index(pickletools.markobject)]
                if len(before) > len(stack):
                    raise ValueError("stack underflow")
                if before:
                    del stack[-len(before):]
                stack += [arg if isinstance(arg, str) and "UNICODE" in n or n in ("STRING", "BINSTRING", "SHORT_BINSTRING") else thing] * len(made)
    except (IndexError, KeyError, ValueError, TypeError) as e:
        raise ValueError(f"not read to its end: {type(e).__name__}: {e}") from None
    return out


def tags(path: str) -> dict:
    """The type strings of an archive by member; those the scanner's grammar refuses, those in a member where the scanner
    does not take a type tag (cause a2), and the members that could not be read here."""
    out: dict = {"file": path, "types": {}, "refused": [], "elsewhere": [], "unread": []}
    with zipfile.ZipFile(path) as z:
        named = [(i, *scanner.member_name(i)) for i in z.infolist()]
        names = [n for _, n, _ in named]
        takes = scanner.torchscript_pickles(names, scanner.torchscript_sources(names))
        for info, name, _ in named:
            if not name.lower().endswith(".pkl"):
                continue
            body = z.read(info)
            if b"restore_type_tag" not in body:
                continue
            try:
                found = calls(body)
            except ValueError as e:
                out["unread"].append([name, str(e)])
                continue
            out["types"][name] = dict(collections.Counter(str(t) for t in found))
            out["refused"] += sorted({str(t) for t in found if t is None or not scanner.torchscript_type(t)})
            if found and name not in takes:
                out["elsewhere"].append(name)
    return out


def main() -> int:
    args = sys.argv[1:]
    if args[:1] == ["run"] and "--" in args and args.index("--") >= 4:
        at = args.index("--")
        mine, options = args[1:at], args[at + 1:]
        resume = "--resume" in mine
        mine = [a for a in mine if a != "--resume"]
        if len(mine) < 3:
            print(__doc__, file=sys.stderr)
            return 2
        run(mine[0], mine[1], mine[2:], round3.scorer(mine[0], options), resume)
    elif args[:1] == ["split"] and len(args) == 3:
        print(*split(args[1], args[2]), sep="\n")
    elif args[:1] == ["tables"] and len(args) > 2:
        parts: list[list[str]] = [[]]
        for a in args[2:]:
            if a == "--against":
                parts.append([])
            else:
                parts[-1].append(a)
        report(args[1], parts[0], parts[1:])
    elif args[:1] == ["tags"] and len(args) > 1:
        for path in args[1:]:
            print(json.dumps(tags(path)))
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
