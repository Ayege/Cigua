#!/usr/bin/env python3
"""The third round of the fresh-file test: safe files only, fetched and scored in batches (ROUND-3.md; stdlib and curl only).

    python3 -I round3.py known-gguf ROUND2.tsv > DIGESTS                    # the templates of round 2's GGUF files
    python3 -I round3.py run OUT seen-templates.sha256 USED... -- SCORE...   # SCORE: the options of score.py
    python3 -I round3.py run OUT seen-templates.sha256 --resume -- SCORE...  # goes on after a stop
    python3 -I round3.py tables TABLE SEEN... [--against BEFORE SEEN...]

run takes the files of ROUND-3.md as round2.py takes them, from other ranks.
Whenever the files on disk reach BATCH bytes, score.py scores the files of the
batch and every file that no scanner flagged is deleted; its row in
OUT/manifest.tsv keeps its SHA-256. OUT/round3.tsv is then the table of every
file, as score.py writes it. Under FREE bytes free on the disk the run stops,
and --resume goes on from the files not yet tried. Nothing is loaded.

known-gguf fetches round 2's GGUF files again, at the revision that was
scored, and prints the digests of their chat templates when the bytes are the
ones scored. tables prints round2.py's tables, and with --against the share of
each tool beside that of an earlier round (BEFORE, counted with its own SEEN
files), with Fisher's exact test.
"""

from __future__ import annotations

import collections
import concurrent.futures
import hashlib
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch  # noqa: E402
import round2  # noqa: E402
import tables  # noqa: E402

START = 40_000         # models ranked before it are round 2's ranges: pickles, other formats and templates
PAGES = 100            # of 1,000 models each: up to rank 100,000
GGUF_START = 5_000     # the same for the models that have a GGUF file
GGUF_PAGES = 10
BATCH = 800_000_000    # bytes of files on disk at which a batch is scored
FREE = 2 << 30         # bytes free on the disk under which the run stops
SCORE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "score.py")

Score = Callable[[str, str], None]  # (the batch's manifest, the table to write)


def tools(row: tables.Row) -> list[str]:
    return [c for c in row if c not in tables.FIELDS]


class Batches(fetch.Store):
    """A fetch.Store whose files are scored in batches. When the files on disk reach `limit` bytes, `score` scores
    the files kept since the last batch, and each one that no scanner flagged is deleted; its row stays. The rows,
    the files left out and the digests of the templates kept are written before each batch is scored, so that a run
    that stopped goes on from there."""

    TABLE = "round3.tsv"  # the table of every file, which close writes

    def __init__(self, out: str, score: Score, resume: bool = False, limit: int | None = None, free: int | None = None):
        self.score, self.limit, self.free = score, BATCH if limit is None else limit, FREE if free is None else free
        self.digests: dict[int, set[str]] = {}
        if not resume:
            super().__init__(out)
            self.batches = self.done = 0
        else:
            self.out = out
            self.rows = [(*r[:5], int(r[5]), *r[6:]) for r in self.read("manifest.tsv")]
            self.skipped = [tuple(r) for r in self.read("skipped.tsv")]
            with open(os.path.join(out, "templates.sha256"), encoding="utf-8") as f:
                self.digests[-1] = set(f.read().split())
            scored = [tables.read(t) for t in self.tables()]
            self.batches, self.done = len(scored), sum(map(len, scored))
            if self.done > len(self.rows):
                raise SystemExit("the batches name more files than the manifest")
            listed = {(r[0], r[1]) for r in self.rows}
            for group in (g for g in os.listdir(out) if os.path.isdir(os.path.join(out, g))):
                for d in os.listdir(os.path.join(out, group)):
                    if (group, d) not in listed:  # fetched after the last state was written, and never scored
                        shutil.rmtree(os.path.join(out, group, d))
            for batch in scored:
                self.prune(batch)
        self.on_disk = self.measure()
        self.check()

    def read(self, name: str) -> list[list[str]]:
        with open(os.path.join(self.out, name), encoding="utf-8") as f:
            return [line.split("\t") for line in f.read().splitlines()[1:]]

    def tables(self) -> list[str]:
        return sorted(os.path.join(self.out, n) for n in os.listdir(self.out) if re.fullmatch(r"batch-\d+\.tsv", n))

    def measure(self) -> int:
        return sum(r[5] for r in self.rows if os.path.isdir(os.path.join(self.out, r[0], r[1])))

    def keep(self, group: str, source: str, revision: str, path: str, data: bytes, named: str = "") -> None:
        super().keep(group, source, revision, path, data, named)
        if group in round2.TEMPLATES:
            self.digests[len(self.rows) - 1] = {round2.digest(t) for t in round2.templates(path, data)}
        self.on_disk += len(data)
        if self.on_disk >= self.limit:
            self.flush()

    def save(self) -> None:
        super().close()
        with open(os.path.join(self.out, "templates.sha256"), "w", encoding="utf-8") as f:
            print(*sorted(set().union(*self.digests.values())), sep="\n", file=f)

    def prune(self, scored: list[tables.Row]) -> None:
        """Deletes the files of a scored batch that no scanner flagged."""
        for r in scored:
            d = os.path.join(self.out, r["group"], r["dir"])
            if not any(r[t] in tables.FLAGGED for t in tools(r)) and os.path.isdir(d):
                shutil.rmtree(d)

    def flush(self, last: bool = False) -> None:
        self.save()
        new = self.rows[self.done:]
        if new:
            name = os.path.join(self.out, f"batch-{self.batches + 1:02d}")
            with open(name + ".manifest.tsv", "w", encoding="utf-8") as f:
                print(*tables.FIELDS, sep="\t", file=f)
                for r in new:
                    print(*r, sep="\t", file=f)
            self.score(name + ".manifest.tsv", name + ".tsv")
            scored = tables.read(name + ".tsv")
            if [(r["group"], r["dir"], r["sha256"]) for r in scored] != [(r[0], r[1], r[6]) for r in new]:
                raise SystemExit(f"{name}.tsv does not name the files of its batch")
            self.prune(scored)
            self.batches, self.done = self.batches + 1, len(self.rows)
        self.on_disk = self.measure()
        if not last:
            self.check()

    def check(self) -> None:
        free = shutil.disk_usage(self.out).free
        df = subprocess.run(["df", "-h", "/"], capture_output=True, text=True, check=False).stdout.strip().splitlines()
        print(f"batches {self.batches}, files {len(self.rows)}, on disk {self.on_disk} bytes; {df[-1] if df else ''}", flush=True)
        if free < self.free:
            self.save()
            raise SystemExit(f"stopped: {free} bytes free on the disk, under {self.free}; go on with --resume")

    def close(self) -> None:
        self.flush(last=True)
        head, parts = None, self.tables()
        with open(os.path.join(self.out, self.TABLE), "w", encoding="utf-8") as f, \
                open(os.path.join(self.out, self.TABLE + ".raw.jsonl"), "w", encoding="utf-8") as raw:
            for t in parts:
                with open(t, encoding="utf-8") as g:
                    lines = g.read().splitlines()
                if head is None:
                    head = lines[0]
                    print(head, file=f)
                elif lines[0] != head:
                    raise SystemExit(f"{t} was scored with other tools than the first batch")
                for line in lines[1:]:
                    print(line, file=f)
                with open(t + ".raw.jsonl", encoding="utf-8") as g:
                    raw.write(g.read())
        print(len(parts), "batches,", len(self.rows), "files; kept, as a scanner flagged them:",
              sum(os.path.isdir(os.path.join(self.out, r[0], r[1])) for r in self.rows))


def scorer(out: str, options: list[str]) -> Score:
    def score(manifest: str, table: str) -> None:
        subprocess.run([sys.executable, "-I", SCORE, out, table, "--manifest", manifest, *options], check=True)
    return score


def run(out: str, seen_file: str, used_files: list[str], score: Score, resume: bool = False) -> None:
    with open(seen_file, encoding="utf-8") as f:
        seen = set(f.read().split())
    if resume:
        store = Batches(out, score, resume=True)
        with open(os.path.join(out, "jobs.json"), encoding="utf-8") as f:
            jobs, gguf = ([tuple(j) for j in js] for js in json.load(f))
        seen |= set().union(*store.digests.values())
    else:
        used = round2.repositories(used_files)
        jobs = round2.picks(itertools.islice(fetch.listing(PAGES), START, None), used)
        gguf = round2.gguf_picks(itertools.islice(fetch.listing(GGUF_PAGES, "&filter=gguf"), GGUF_START, None), used)
        store = Batches(out, score)
        with open(os.path.join(out, "jobs.json"), "w", encoding="utf-8") as f:
            json.dump([jobs, gguf], f)
        with open(os.path.join(out, "candidates.tsv"), "w", encoding="utf-8") as f:
            print("kind", "repository", "revision", "path", sep="\t", file=f)
            for j in jobs + gguf:
                print(*j[:3], fetch.plain(j[3]), sep="\t", file=f)
    tried = {(r[2], r[4]) for r in store.rows} | {(s[0], s[1]) for s in store.skipped}
    have = collections.Counter(r[0] for r in store.rows)
    have["args"] = sum(os.path.basename(r[4]) == "training_args.bin" for r in store.rows)
    left = [[j for j in js if (j[1], fetch.plain(j[3])) not in tried] for js in (jobs, gguf)]
    round2.collect(store, left[0], seen, {k: q for k, q in round2.QUOTAS.items() if k != "gguf"}, have)
    round2.collect(store, left[1], seen, {"gguf": round2.QUOTAS["gguf"]}, have)
    store.close()


def known_gguf(table: str) -> None:
    rows = [r for r in tables.read(table) if r["group"] == "gguf"]

    def get(r: tables.Row) -> tuple[tables.Row, bytes]:
        _, data = fetch.request(fetch.address(r["source"], r["revision"], r["path"]), "-r", f"0-{round2.HEAD - 1}", timeout=120)
        try:
            data = data[:round2.gguf_templates(data)[1] + round2.AFTER]
        except ValueError:
            return r, b""
        return r, data if hashlib.sha256(data).hexdigest() == r["sha256"] else b""

    out, missing = set(), []
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for r, data in pool.map(get, rows):
            if data:
                out |= {round2.digest(t) for t in round2.gguf_templates(data)[0]}
            else:
                missing.append(f"{r['source']} {r['path']}")
    print(*sorted(out), sep="\n")
    print(f"{len(rows) - len(missing)} of {len(rows)} GGUF files fetched again with the bytes that were scored;",
          f"not: {missing or 'none'}", file=sys.stderr)


def share(rows: list[tables.Row], tool: str) -> tuple[int, int]:
    """Flagged items of rows, an item being every row with one source and path, as round2.py counts them."""
    flagged: dict[str, bool] = {}
    for r in rows:
        name = f"{r['source']} {r['path']}"
        flagged[name] = flagged.get(name, False) or r[tool] in tables.FLAGGED
    return sum(flagged.values()), len(flagged)


def report(table: str, seen_files: list[str], against: list[str]) -> None:
    round2.report(table, seen_files)
    if not against:
        return
    now = round2.counted(tables.read(table), seen_files)
    then = round2.counted(tables.read(against[0]), against[1:])
    both = [t for t in tools(now[0]) if t in tools(then[0])]
    print("\n## Against the earlier round, Fisher's exact test, two-sided")
    for title, keep in (("All files", lambda r: True), ("Those that hold a pickle", lambda r: r["pickle"] == "yes"),
                        ("Those that hold a chat template", lambda r: r["group"] in round2.TEMPLATES)):
        for t in both:
            (k1, n1), (k2, n2) = share([r for r in then if keep(r)], t), share([r for r in now if keep(r)], t)
            print(f"  {title}: {t} {k1} of {n1} then, {k2} of {n2} now, p = {tables.fisher(k1, n1, k2, n2):.4f}")


def main() -> int:
    args = sys.argv[1:]
    if args[:1] == ["known-gguf"] and len(args) == 2:
        known_gguf(args[1])
    elif args[:1] == ["run"] and "--" in args and args.index("--") >= 3:
        at = args.index("--")
        mine, options = args[1:at], args[at + 1:]
        resume = "--resume" in mine
        mine = [a for a in mine if a != "--resume"]
        if len(mine) < 2 or not resume and len(mine) < 3:
            print(__doc__, file=sys.stderr)
            return 2
        run(mine[0], mine[1], mine[2:], scorer(mine[0], options), resume)
    elif args[:1] == ["tables"] and len(args) > 2:
        at = args.index("--against") if "--against" in args else len(args)
        report(args[1], args[2:at], args[at + 1:])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
