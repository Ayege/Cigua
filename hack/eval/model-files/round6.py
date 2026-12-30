#!/usr/bin/env python3
"""The sixth round of the fresh-file test: three strata of safe files, and the malicious files (ROUND-6.md; stdlib and curl only).

    python3 -I round6.py run OUT seen-templates.sha256 SEEN... [--resume] -- SCORE...    # SEEN: what was used before
    python3 -I round6.py tables OUT/round6.tsv SEEN... [--against BEFORE SEEN...]...     # each earlier round, and all pooled
    python3 -I round6.py held OUT                         # whether there are enough files to call the two fixes held
    python3 -I round6.py malicious OUT seen.sha256 seen-repositories.txt [--known ROUND1.tsv] [--resume] -- SCORE...
    python3 -I round6.py malicious-tables TABLE seen.sha256 seen-repositories.txt [--known ROUND1.tsv]
    python3 -I round6.py read TABLE SEEN...               # the files each tool read, by kind, in the table of any round
    python3 -I round6.py refused OUT/readings.jsonl       # needs Jinja 3.1.6 (tools-round6.txt): parses, never renders

run draws the natural stratum as round5.py does, from new ranks; then every TorchScript archive of the tag list up to
SCRIPT_MAX bytes; then files of the joblib and sklearn lists whose bytes name one of the 12 functions of B689. An archive
is told by the names in its zip directory, which is fetched first, and a function by its name in the bytes (functions):
no scanner has a part in either. OUT/sklearn-read.tsv lists every file read for a name, OUT/readings.jsonl what was
read of each file that a tool flagged, of each template that Cigua says Jinja refuses and of each archive; the pickles of
an archive go to OUT.pickles.

malicious takes the repositories over fetch.py's MAX_REPO, or with --known those round 1 scored, one at a time: fetched,
checked by CRC, scored, deleted. Nothing is ever loaded.
"""

from __future__ import annotations

import bz2
import collections
import concurrent.futures
import hashlib
import io
import itertools
import json
import lzma
import os
import pickletools
import re
import shutil
import subprocess
import sys
import tarfile
import time
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch  # noqa: E402
import hf_status  # noqa: E402
import round2  # noqa: E402
import round3  # noqa: E402
import round4  # noqa: E402  (which puts the scanner's directory on the path)
import round5  # noqa: E402
import scanner  # noqa: E402  (refused only: which template of a file Cigua's answer is about; no file is chosen with it)
import tables  # noqa: E402

START, STOP = 160_000, 280_000             # ranks by downloads of the natural draw
GGUF_START, GGUF_STOP = 22_000, 32_000     # the same among the models that have a GGUF file
SCRIPT_MAX = 300_000_000                   # bytes of a TorchScript archive
DIRECTORY = 1 << 20                        # bytes at the end of a zip that are fetched for its names
FUNCTION_FILES = 60                        # files that name one of the 12 functions
FUNCTION_TRIES = 3_000                     # candidates fetched to find them
FUNCTION_BYTES = 3_000_000_000             # and their bytes
PER_PUBLISHER = 5                          # of those files
UNPACKED = 200_000_000                     # bytes of a compressed pickle that are read
MOST = 3_000_000_000                       # bytes of the round's files on the disk at one time
FREE = 5_000_000_000                       # bytes free on the disk under which nothing more is fetched
KEPT_MISSES = 1_000_000_000                # bytes of missed malicious files that stay for reading
REPOSITORY_MAX = 2_000_000_000             # bytes of one malicious repository after unpacking
ENOUGH, PUBLISHERS = 10, 5                 # files of distinct content, and their publishers, to call a fix held
SAMPLE = 20                                # one in so many files that only BY_CUT flag is read by hand
READ_IN_FULL = ("cigua", "cigua-r5", "picklescan", "picklescan-file", "modelscan")
REFUSED = ("is not valid Jinja, so", "code that is not valid Jinja")  # one is in each message about a template Jinja refuses

FUNCTIONS = (  # hack/safelist/generate.py, the second block: SAFE_FUNCTIONS and NEWOBJ_FUNCTIONS of the scanner
    "numpy.mean", "sklearn.cluster._kmeans._kmeans_single_elkan", "sklearn.cluster._kmeans._kmeans_single_lloyd",
    "sklearn.feature_selection._mutual_info.mutual_info_classif", "sklearn.feature_selection._mutual_info.mutual_info_regression",
    "sklearn.feature_selection._univariate_selection.chi2", "sklearn.feature_selection._univariate_selection.f_classif",
    "sklearn.feature_selection._univariate_selection.f_regression", "sklearn.feature_selection._univariate_selection.r_regression",
    "sklearn.metrics._dist_metrics.newObj", "sklearn.neighbors._ball_tree.newObj", "sklearn.neighbors._kd_tree.newObj")

# Names that run code, open files or reach the network, and the ways to them: a file that names one is read by hand.
RUNS = re.compile(
    r"(builtins|__builtin__)\.(eval|exec|execfile|compile|open|getattr|setattr|delattr|globals|locals|vars|input|breakpoint|__import__|map|apply)$"
    r"|(os|nt|posix|subprocess|sys|socket|shutil|importlib|runpy|marshal|types|ctypes|pty|commands|code|codeop|webbrowser|urllib|requests|http"
    r"|ftplib|smtplib|telnetlib|multiprocessing|threading|asyncio|pickle|_pickle|cloudpickle|dill|joblib|timeit|cProfile|profile|pdb|bdb|pip"
    r"|operator|functools|platform|tempfile|pathlib|io|_io|inspect|ast|linecache|pydoc|imp|pkgutil|zipimport|logging\.config|numpy\.testing"
    r"|torch\.hub|torch\.serialization|torch\.load|torch\.jit)\.")
HARMLESS = re.compile(r"joblib\.numpy_pickle\.NumpyArrayWrapper$|torch\.jit\._pickle\.(restore_type_tag|build_\w+list)$")


def short(text: str) -> bytes:
    """SHORT_BINUNICODE, as protocol 4 writes a name."""
    return b"\x8c" + bytes([len(text)]) + text.encode()


def functions(data: bytes) -> list[str]:
    """Which of FUNCTIONS the bytes of a pickle name, compressed or not: GLOBAL's two lines, or, before STACK_GLOBAL, the
    function's name with its module's name anywhere in the pickle, or the module's with the function's (the other one is
    then taken from the memo). Bytes and not opcodes, as joblib writes arrays between the opcodes."""
    out = []
    for body in (b for _, b in bodies(data)):
        for full in FUNCTIONS:
            module, _, name = full.rpartition(".")
            m, n = short(module), short(name)
            after = rb"\x94?(?:h.|j....)\x93"
            if b"c%s\n%s\n" % (module.encode(), name.encode()) in body or m in body and n in body and (
                    re.search(re.escape(n) + rb"\x94?\x93", body, re.S) or re.search(re.escape(m) + after, body, re.S)):
                out.append(full)
    return sorted(set(out))


def inflated(data: bytes) -> bytes:
    """The bytes of a pickle that joblib compressed with zlib, gzip, bz2, lzma or xz, up to UNPACKED; others as they are."""
    for magic, make in ((b"\x1f\x8b", lambda: zlib.decompressobj(31)), (b"BZh", bz2.BZ2Decompressor), (b"\xfd7zXZ", lzma.LZMADecompressor),
                        (b"\x5d\x00", lzma.LZMADecompressor), (b"x", zlib.decompressobj)):
        if data.startswith(magic):
            try:
                return make().decompress(data, UNPACKED)
            except (OSError, EOFError, ValueError, zlib.error, lzma.LZMAError):
                pass
    return data


def bodies(data: bytes) -> list[tuple[str, bytes]]:
    """(member, bytes) of each pickle in a file: the file itself, or the members of a zip that end as one."""
    if data[:4] != b"PK\x03\x04":
        return [("", inflated(data))]
    out = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                if i.orig_filename.lower().endswith((".pkl", ".pickle", ".joblib", ".npy")) and i.file_size <= UNPACKED:
                    out.append((i.orig_filename, inflated(z.read(i))))
    except (zipfile.BadZipFile, ValueError, NotImplementedError, RuntimeError, OSError, EOFError, zlib.error, lzma.LZMAError):
        pass  # what was read so far
    return out


def imports(data: bytes) -> list[str]:
    """The names a pickle imports: opcode by opcode as far as pickletools reads, and by pattern over all the bytes, past
    the arrays that joblib and old PyTorch files put between the opcodes. Nothing is loaded."""
    out: set[str] = set()
    for _, body in bodies(data):
        texts: list[str | None] = []
        memo: dict = {}
        text = False
        try:
            for op, arg, _ in pickletools.genops(body):
                n = op.name
                if n in ("GLOBAL", "INST"):
                    out.add(arg.replace(" ", "."))
                elif n == "STACK_GLOBAL":
                    out.add(".".join(str(t) for t in ([None, None] + texts)[-2:]))
                elif n in ("GET", "BINGET", "LONG_BINGET"):
                    texts.append(memo.get(arg))
                elif n == "MEMOIZE" or n in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo[len(memo) if arg is None else arg] = texts[-1] if text and texts else None
                    continue
                text = "UNICODE" in n or "STRING" in n
                if text:
                    texts.append(arg if isinstance(arg, str) else None)
        except Exception:  # noqa: BLE001 - what follows is read by pattern
            pass
        for m in re.finditer(rb"c([A-Za-z_][\w.]*)\n([A-Za-z_][\w.]*)\n", body):
            out.add((m[1] + b"." + m[2]).decode())
        for m in re.finditer(rb"\x8c.([A-Za-z_][\w.]*)(?:\x94|q.)?\x8c.([A-Za-z_][\w.]*)(?:\x94|q.)?\x93", body, re.S):
            out.add((m[1] + b"." + m[2]).decode())
    return sorted(out)


def runs(names: list[str]) -> list[str]:
    """Those that can run code, or whose module or name was not read."""
    return [n for n in names if "None" in n.rsplit(".", 1) or RUNS.match(n) and not HARMLESS.match(n)]


class Batches(round5.Batches):
    """round5.Batches with less left on the disk. A file is deleted after its batch is scored, whatever flagged it, but for
    what is read by hand (ROUND-6.md, "Hand reading"); of a TorchScript archive only the pickles stay."""

    TABLE = "round6.tsv"

    def __init__(self, out: str, score: round3.Score, resume: bool = False):
        self.readings = os.path.join(out, "readings.jsonl")
        self.decided: dict[tuple[str, str], bool] = {}
        if resume and os.path.exists(self.readings):
            with open(self.readings, encoding="utf-8") as f:
                self.decided = {(r["group"], r["dir"]): r["keep"] for r in map(json.loads, f)}
        super().__init__(out, score, resume=resume, free=FREE)

    def ready(self, size: int = 0) -> None:
        """Stops the run before a fetch that would leave less than FREE on the disk."""
        if (free := shutil.disk_usage(self.out).free) - size < FREE:
            raise SystemExit(f"stopped before a fetch of {size} bytes: {free} free on the disk, and {FREE} must stay; go on with --resume")

    def room(self, size: int) -> None:
        """The same, and scores what waits when the file does not fit beside it under MOST."""
        if self.on_disk + size > MOST:
            self.flush()
        self.ready(size)

    def close(self) -> None:
        round3.Batches.close(self)
        table = os.path.join(self.out, self.TABLE)
        round5.split(table, os.path.join(self.out, "safe"), strata(table))

    def said(self) -> dict[tuple[str, str, str], str]:
        """What Cigua and ModelAudit printed for each file of the last batch."""
        out = {}
        for t in self.tables()[-1:]:
            with open(t + ".raw.jsonl", encoding="utf-8") as f:
                for r in map(json.loads, f):
                    if r["tool"] in ("cigua", "modelaudit"):
                        out[r["tool"], r["group"], r["dir"]] = r["out"]
        return out

    def prune(self, scored: list[tables.Row]) -> None:
        said = None
        for r in scored:
            key, d = (r["group"], r["dir"]), os.path.join(self.out, r["group"], r["dir"])
            if not os.path.isdir(d):
                continue
            if key not in self.decided:
                said = self.said() if said is None else said
                got = self.reading(r, os.path.join(d, os.listdir(d)[0]), said.get(("cigua", *key), ""), said.get(("modelaudit", *key), ""))
                self.decided[key] = got["keep"] if got else False
                if got:
                    with open(self.readings, "a", encoding="utf-8") as f:
                        print(json.dumps(got), file=f)
            if not self.decided[key]:
                shutil.rmtree(d)

    def reading(self, r: tables.Row, path: str, cigua: str, modelaudit: str) -> dict:
        """What is written down of a scored file, and whether it stays; nothing for a file that needs no reading."""
        by = [t for t in round3.tools(r) if r[t] in tables.FLAGGED]
        refused, kind = any(m in cigua for m in REFUSED), r["group"].partition("-")[2]
        if not by and not refused and kind != "torchscript":
            return {}
        with open(path, "rb") as f:
            data = f.read()
        out: dict = {"group": r["group"], "dir": r["dir"], "source": r["source"], "path": r["path"], "sha256": r["sha256"], "by": by, "why": []}
        if any(t in READ_IN_FULL for t in by):
            out["why"].append("flagged")
        if refused:
            out["why"].append("refused")
        if r["path"].lower().endswith((".gguf", ".jinja", ".json")):
            try:
                out["templates"] = round2.templates(r["path"], data)
            except ValueError:
                out["templates"] = []
        else:
            out["imports"] = imports(data)
            out["runs"] = runs(out["imports"])
            if out["runs"]:
                out["why"].append("names")
        if kind != "gguf":  # every GGUF file is cut by the test, which ModelAudit calls critical
            out["critical"] = critical(modelaudit)
            if out["critical"]:
                out["why"].append("critical")
        if by and int(r["sha256"][:8], 16) % SAMPLE == 0:
            out["why"].append("sample")
        out["keep"] = bool(out["why"])
        if kind == "torchscript":
            out["keep"] = False
            try:
                out["archive"] = {"tags": round5.tags(path), "members": round4.skipped(data)}
            except Exception as e:  # noqa: BLE001 - a damaged archive: it is named, and the run goes on
                out["archive"] = {"error": f"{type(e).__name__}: {e}"}
            to = os.path.join(self.out + ".pickles", r["group"] + "-" + r["dir"])
            os.makedirs(to, exist_ok=True)
            for n, (name, body) in enumerate(bodies(data)):
                with open(os.path.join(to, f"{n:03d}.pkl"), "wb") as f:
                    f.write(body)
                out["archive"].setdefault("pickles", []).append(name)
        return out


def critical(text: str) -> list[str]:
    """The messages of ModelAudit's critical findings."""
    try:
        return sorted({str(i.get("message")) for i in json.loads(text).get("issues", []) if i.get("severity") == "critical"})
    except (ValueError, AttributeError):
        return []


def listed(out: str, used: set[str]) -> dict[str, list[round5.Job]]:
    """Every candidate by list, in order of downloads; their ranks go to OUT/ranks.tsv."""
    ranks: list[tuple[str, int, str]] = []

    def models(name: str, query: str, first: int, last: int):
        n = 0
        for n, m in enumerate(itertools.islice(fetch.listing(-(-last // round5.PAGE), query), last), 1):
            if n > first:
                ranks.append((name, n, m["id"]))
                yield m
        print(f"list {name}: {n} models read, to rank {last}", flush=True)

    tagged = lambda t: [j for j in round2.picks(models(t, f"&filter={t}", 0, round5.TAG_PAGES * round5.PAGE), used) if j[0] == "pickle"]  # noqa: E731
    lists = {"general": round2.picks(models("general", "", START, STOP), used),
             "gguf": round2.gguf_picks(models("gguf", "&filter=gguf", GGUF_START, GGUF_STOP), used),
             "torchscript": tagged("torchscript"), "sklearn": list(dict.fromkeys(tagged("joblib") + tagged("sklearn")))}
    os.makedirs(out)
    wanted = {j[1] for js in lists.values() for j in js}
    with open(os.path.join(out, "ranks.tsv"), "w", encoding="utf-8") as f:
        print("list", "rank", "repository", sep="\t", file=f)
        for r in ranks:
            if r[2] in wanted:
                print(*r, sep="\t", file=f)
    return lists


def archives(store: Batches, jobs: list[round5.Job], hashes: set[str]) -> None:
    """Every TorchScript archive of the tag list up to SCRIPT_MAX bytes. Size and SHA-256 are the Hub's own metadata, and the
    zip's directory is fetched before the file, so what is no archive is not fetched whole."""
    for _, repo, sha, path in jobs:
        entry = (hf_status.files(f"models/{repo}", sha, [path]) or {}).get(path)
        if entry is None:
            store.skip(repo, path, "not listed")
            continue
        size, digest = int(entry["size"]), (entry.get("lfs") or {}).get("oid")
        url = fetch.address(repo, sha, path)
        if size > SCRIPT_MAX:
            store.skip(repo, path, f"too large: {size}")
            continue
        if digest in hashes:
            store.skip(repo, path, "seen")
            continue
        code, tail = fetch.request(url, "-r", f"{max(0, size - DIRECTORY)}-{size - 1}", timeout=120) if size else (0, b"")
        if code:
            store.skip(repo, path, f"curl exit {code}")
            continue
        try:
            names = [i.orig_filename for i in zipfile.ZipFile(fetch.Tail(tail, size)).infolist()]  # type: ignore[arg-type]
        except (zipfile.BadZipFile, NotImplementedError):
            names = []
        except ValueError:  # a directory longer than the part fetched: the file is fetched to be told
            names = ["m/constants.pkl", "m/code/a.py"]
        if not round4.scripted(names):
            store.skip(repo, path, "not a TorchScript archive")
            continue
        store.room(size)
        code, data = fetch.request(url, "--max-filesize", str(SCRIPT_MAX), timeout=3600)
        if code or not round4.torchscript(data):
            store.skip(repo, path, f"curl exit {code}" if code else "not a TorchScript archive")
        elif (digest := hashlib.sha256(data).hexdigest()) in hashes:
            store.skip(repo, path, "seen")
        else:
            hashes.add(digest)
            store.keep("torchscript", repo, sha, path, data)


def named(store: Batches, jobs: list[round5.Job], hashes: set[str]) -> None:
    """Files that name one of FUNCTIONS, in the order of the lists, until there are FUNCTION_FILES, or FUNCTION_TRIES
    candidates or FUNCTION_BYTES were read. Each file read is a line of sklearn-read.tsv, from which a run goes on."""
    log, kept = os.path.join(store.out, "sklearn-read.tsv"), {(r[2], r[4]) for r in store.rows}
    head = ["source", "path", "bytes", "answer", "functions"]
    lines: list[list[str]] = []
    if os.path.exists(log):
        with open(log, encoding="utf-8") as f:  # a file kept after the last state was written is fetched again, and all after it
            lines = list(itertools.takewhile(lambda r: r[3] != "kept" or (r[0], r[1]) in kept, (x.split("\t") for x in f.read().splitlines()[1:])))
    with open(log, "w", encoding="utf-8") as f:
        for r in [head, *lines]:
            print(*r, sep="\t", file=f)
    size = sum(int(r[2]) for r in lines)
    publishers = collections.Counter(r[0].partition("/")[0] for r in lines if r[3] == "kept")
    done = {(r[0], r[1]) for r in lines}
    left = [j for j in jobs if (j[1], fetch.plain(j[3])) not in done]
    tried = len(lines)

    def get(job: round5.Job) -> tuple[round5.Job, int, bytes]:
        store.ready()
        return job, *fetch.request(fetch.address(*job[1:]), "--max-filesize", str(fetch.MAX_FILE), timeout=120)

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for at in range(0, len(left), 64):
            for (_, repo, sha, path), code, data in pool.map(get, left[at:at + 64]):
                if sum(publishers.values()) >= FUNCTION_FILES or tried >= FUNCTION_TRIES or size >= FUNCTION_BYTES:
                    print(f"sklearn: {tried} candidates read, {size} bytes, {sum(publishers.values())} files kept", flush=True)
                    return
                tried, size = tried + 1, size + len(data)
                names, digest, owner = functions(data), hashlib.sha256(data).hexdigest(), repo.partition("/")[0]
                answer = ("too large" if code == fetch.TOO_LARGE else f"curl exit {code}" if code else "names none" if not names else
                          "seen" if digest in hashes else "publisher has enough" if publishers[owner] >= PER_PUBLISHER else "kept")
                with open(log, "a", encoding="utf-8") as f:
                    print(repo, fetch.plain(path), len(data), answer, " ".join(names), sep="\t", file=f)
                if answer == "kept":
                    hashes.add(digest)
                    publishers[owner] += 1
                    store.keep("functions", repo, sha, path, data)
    print(f"sklearn: the lists ended: {tried} candidates read, {size} bytes, {sum(publishers.values())} files kept", flush=True)


def run(out: str, seen_file: str, used_files: list[str], score: round3.Score, resume: bool = False) -> None:
    with open(seen_file, encoding="utf-8") as f:
        seen = set(f.read().split())
    jobs_file, stage_file = os.path.join(out, "jobs.json"), os.path.join(out, "stages.json")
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
    stages: dict[str, int] = {}  # the strata that are done, and how many files were left out by then
    if os.path.exists(stage_file):
        with open(stage_file, encoding="utf-8") as f:
            stages = json.load(f)
    used = round4.known(used_files)

    def new(kind: str, path: str, data: bytes) -> str:
        return "seen" if hashlib.sha256(data).hexdigest() in used else kind

    try:
        for stage in ("natural", "torchscript", "sklearn"):
            if stage in stages:
                continue
            store.stratum = stage
            tried = {(r[2], r[4]) for r in store.rows} | {(s[0], s[1]) for s in store.skipped[max(stages.values(), default=0):]}
            earlier = {r[2] for r in store.rows if not r[0].startswith(stage + "-")}  # a repository is in one stratum
            left = {k: [j for j in js if j[1] not in earlier and (j[1], fetch.plain(j[3])) not in tried] for k, js in lists.items()}
            hashes = used | {r[6] for r in store.rows}
            if stage == "natural":
                have = collections.Counter(round5.family(r[4]) for r in store.rows)
                have["args"] = sum(os.path.basename(r[4]) == "training_args.bin" for r in store.rows)
                for name, kinds in (("general", round5.GENERAL), ("gguf", ("gguf",))):
                    round2.collect(store, left[name], seen, {k: round5.NATURAL[k] for k in kinds}, have, new,
                                   args_max=round5.NATURAL_ARGS, ready=store.ready)
            elif stage == "torchscript":
                archives(store, left[stage], hashes)
            else:
                named(store, left[stage], hashes)
            store.flush()  # the strata share no batch
            stages[stage] = len(store.skipped)
            with open(stage_file, "w", encoding="utf-8") as f:
                json.dump(stages, f)
            print(f"the {stage} stratum is done", flush=True)
    except SystemExit:
        store.save()  # what was fetched since the last batch is scored after --resume
        raise
    store.close()


def strata(table: str) -> dict[str, list[tables.Row]]:
    """The rows of each stratum, their group the kind of the file; a table of another round is one stratum."""
    out: dict[str, list[tables.Row]] = {}
    for r in tables.read(table):
        stratum, _, kind = r["group"].rpartition("-")
        out.setdefault(stratum, []).append({**r, "group": kind})
    return out


def files_read(rows: list[tables.Row], title: str) -> None:
    """For each tool and kind, the files it gave a verdict on, those it does not support or could not read, and its share of
    flagged files beside. Cigua says "clean" of a file it has no reader for."""
    print(f"\n## Files read, {title}")
    print("| Tool | Kind | Files | Verdict | Not supported | Unread | Error | Flagged, of all | Flagged, of verdicts |")
    print("|---|---|---|---|---|---|---|---|---|")
    kinds = sorted({r["group"] for r in rows})
    for t in round3.tools(rows[0]) if rows else ():
        for kind in ["all", *kinds] if len(kinds) > 1 else kinds:
            got = collections.Counter(r[t] for r in rows if kind in ("all", r["group"]))
            n, verdict = sum(got.values()), got["flagged"] + got["clean"]
            print(f"| {t} | {kind} | {n} | {verdict} | {got['not supported']} | {got['unread']} | {got['error']} | "
                  f"{got['flagged'] + got['unread']} of {n} | {tables.wilson(got['flagged'], verdict)} |")


def unread(table: str) -> collections.Counter[str]:
    """The files of each stratum that Cigua names as read by none of its scanners (CG-SC-011), from the kept output."""
    out: collections.Counter[str] = collections.Counter()
    with open(table + ".raw.jsonl", encoding="utf-8") as f:
        for r in map(json.loads, f):
            out[r["group"].rpartition("-")[0]] += r["tool"] == tables.MAIN and "CG-SC-011" in r["out"]
    return out


def held(out: str) -> None:
    """The files that parts 2 and 3 of ROUND-6.md need, and the ones Cigua flags, whose cause is read by hand."""
    def count(title: str, rows: list[tables.Row]) -> None:
        contents, owners = {r["sha256"] for r in rows}, {r["source"].partition("/")[0] for r in rows}
        enough = len(contents) >= ENOUGH and len(owners) >= PUBLISHERS
        print(f"{title}: {len(contents)} files of {len(owners)} publishers, {'enough' if enough else 'TOO FEW to call the fix held'}")

    parts, read = strata(os.path.join(out, Batches.TABLE)), {}
    with open(os.path.join(out, "readings.jsonl"), encoding="utf-8") as f:
        for r in map(json.loads, f):
            read[r["sha256"]] = r
    types: collections.Counter[str] = collections.Counter()
    calls = []
    archives = [r for r in [r for rs in parts.values() for r in rs] if r["group"] == "torchscript"]
    for r in archives:
        got = read.get(r["sha256"], {}).get("archive", {}).get("tags", {})
        here = {m: t for m, t in got.get("types", {}).items() if m not in got["elsewhere"]}
        types.update(t for ts in here.values() for t in ts)
        calls += [r] if here else []
        if not got or got["refused"] or got["elsewhere"] or got["unread"]:
            print("  to read:", r["source"], r["path"], {k: got.get(k) for k in ("refused", "elsewhere", "unread")})
    count(f"B685: of {len(archives)} archives, those that call restore_type_tag where torch reads it", calls)
    print("  type strings, by archive member:", dict(types.most_common()))
    chosen = parts.get("sklearn", [])
    count("B689: files that name one of the 12 functions", chosen)
    names = {(r["source"], r["path"]): r["functions"].split() for r in tables.read(os.path.join(out, "sklearn-read.tsv")) if r["answer"] == "kept"}
    for full in FUNCTIONS:
        n = sum(full in names.get((r["source"], r["path"]), ()) for r in chosen)
        print(f"  {n:3} {full}{'' if n else ': NOT EXERCISED'}")
    for r in archives + chosen:
        if r[tables.MAIN] in tables.FLAGGED:
            print("  flagged, its cause to be read:", r["source"], r["path"])


def report(table: str, seen_files: list[str], against: list[list[str]]) -> None:
    parts = strata(table)
    count = lambda rows: round2.counted(rows, seen_files)  # noqa: E731
    name = lambda r: f"{r['source']} {r['path']}"  # noqa: E731
    for stratum, title in (("natural", "The natural stratum: the false alarm rate"), ("torchscript", "TorchScript archives (B685): NOT a rate"),
                           ("sklearn", "Files that name one of the 12 functions (B689): NOT a rate")):
        rows = count(parts.get(stratum, []))
        print(f"\n# {title}")
        if not rows:
            print("no files")
            continue
        tools = round3.tools(rows[0])
        tables.by(rows, "HEADLINE. Safe files" if stratum == "natural" else "Files, each content once", name, tools, "flagged")
        if stratum == "natural":
            tables.by([r for r in rows if r["pickle"] == "yes"], "Those that hold a pickle", name, tools)
            tables.by([r for r in rows if r["group"] in round2.TEMPLATES], "Those that hold a chat template", name, tools)
            for g in dict.fromkeys(r["group"] for r in rows):
                tables.by([r for r in rows if r["group"] == g], f"Files taken as {g}", name, tools)
            round5.compare(rows, [round2.counted(tables.read(a[0]), a[1:]) for a in against], [a[0] for a in against])
        else:
            print(f"  publishers: {len({r['source'].partition('/')[0] for r in rows})}")
        files_read(rows, stratum)
    print("\nfiles that cigua names as read by no scanner (CG-SC-011), copies included:", dict(unread(table)))


def refused(path: str) -> int:
    """Parses with Jinja every template that Cigua says Jinja refuses. 1 when Jinja accepts one: a failure of the scanner."""
    import jinja2
    from jinja2.ext import Extension

    if jinja2.__version__ != "3.1.6":
        raise SystemExit(f"Jinja 3.1.6 is wanted, not {jinja2.__version__}")

    class Generation(Extension):
        """transformers' {% generation %}, without which a template that has one would be refused for that alone."""
        tags = {"generation"}

        def parse(self, parser):
            next(parser.stream)
            return parser.parse_statements(("name:endgeneration",), drop_needle=True)

    env = jinja2.Environment(trim_blocks=True, lstrip_blocks=True, extensions=[Generation, "jinja2.ext.loopcontrols"])
    files = bad = 0
    with open(path, encoding="utf-8") as f:
        for r in map(json.loads, f):
            if "refused" not in r["why"]:
                continue
            files += 1
            about = [t for t in r.get("templates", []) if scanner.template_escape(t) == scanner.TEMPLATE_REFUSED]
            errors = []
            for t in about:
                try:
                    env.parse(t)
                except jinja2.TemplateSyntaxError as e:
                    errors.append(f"line {e.lineno}: {e.message}")
            ok = bool(about) and len(errors) == len(about)
            bad += not ok
            print("refused by Jinja" if ok else "JINJA ACCEPTS IT" if about else "NOT FOUND AGAIN", r["source"], r["path"], errors[:1], sep="\t")
    print(f"{files} files, {files - bad} refused by Jinja {jinja2.__version__}, {bad} not")
    return 1 if bad else 0


class Repositories(round3.Batches):
    """One malicious repository a batch. Its files are deleted when it is scored, but for a file that the study names
    and Cigua does not flag, which stays for reading while those are under KEPT_MISSES."""

    TABLE = "malicious.tsv"

    def __init__(self, out: str, score: round3.Score, resume: bool = False):
        super().__init__(out, score, resume=resume, limit=1 << 62, free=FREE)

    def prune(self, scored: list[tables.Row]) -> None:
        for r in scored:
            d = os.path.join(self.out, r["group"], r["dir"])
            missed = r["named"] == "yes" and r[tables.MAIN] not in tables.FLAGGED
            if os.path.isdir(d) and (not missed or self.kept(r) + int(r["bytes"]) > KEPT_MISSES):
                shutil.rmtree(d)

    def kept(self, but: tables.Row) -> int:
        """The bytes of the earlier batches' files that are still here."""
        return sum(r[5] for r in self.rows[:self.done] if r[1] != but["dir"] and os.path.isdir(os.path.join(self.out, r[0], r[1])))


def member(i: zipfile.ZipInfo, to: str) -> bool:
    """Fetches one archive of the study's zip into the file `to`, by a range request, and checks its CRC."""
    end = min(i.header_offset + 30 + 1024 + len(i.filename.encode()) + i.compress_size, fetch.MALHUG_SIZE - 1)
    for n in range(fetch.TRIES):
        time.sleep(30 * n)
        done = subprocess.run(["curl", "-sfL", "--retry", "2", "--max-time", "7200", "-A", fetch.AGENT, "-r", f"{i.header_offset}-{end}",
                               "-o", to + ".part", fetch.MALHUG], check=False)
        if done.returncode == 0 and unzipped(i, to):
            return True
    return False


def unzipped(i: zipfile.ZipInfo, to: str) -> bool:
    """Writes the member whose local header begins `to`.part into `to`, and deletes the part. Whether its CRC is right."""
    crc, left = 0, i.compress_size
    with open(to + ".part", "rb") as f, open(to, "wb") as g:
        head = f.read(30)
        ok = head[:4] == b"PK\x03\x04"
        f.seek(int.from_bytes(head[26:28], "little") + int.from_bytes(head[28:30], "little"), os.SEEK_CUR)
        plain = zlib.decompressobj(-15) if i.compress_type == zipfile.ZIP_DEFLATED else None
        try:
            while ok and left and (chunk := f.read(min(left, 1 << 20))):
                left -= len(chunk)
                chunk = plain.decompress(chunk) if plain else chunk
                crc = zlib.crc32(chunk, crc)
                g.write(chunk)
        except zlib.error:
            ok = False
    os.remove(to + ".part")
    return ok and not left and crc == i.CRC


def words(path: str) -> set[str]:
    with open(path, encoding="utf-8") as f:
        return set(f.read().split())


def scored_before(rows: list[tables.Row], hashes: set[str], repositories: set[str]) -> set[str]:
    """The model repositories of round 1's number, as tables.py counts them: a named file is there, and neither the
    repository nor a file of it was used before."""
    used = {r["source"] for r in rows if r["sha256"] in hashes or r["source"].partition("/")[2] in repositories}
    return {r["source"] for r in rows if r["named"] == "yes" and r["source"].startswith("model/")} - used


def malicious(out: str, seen_hashes: str, seen_repositories: str, score: round3.Score, known: str = "", resume: bool = False) -> None:
    seen = words(seen_repositories)
    tail = fetch.curl(fetch.MALHUG, "-r", f"{fetch.MALHUG_SIZE - (1 << 20)}-{fetch.MALHUG_SIZE - 1}", timeout=120)
    repo = lambda i: i.filename.removeprefix("malhug_result/").rsplit("/", 1)[0]  # noqa: E731
    infos = {repo(i): i for i in zipfile.ZipFile(fetch.Tail(tail, fetch.MALHUG_SIZE)).infolist() if not i.is_dir()}  # type: ignore[arg-type]
    if known:
        want = scored_before(tables.read(known), words(seen_hashes), seen)
        if missing := want - set(infos):
            raise SystemExit(f"not in the study's zip: {sorted(missing)}")
    else:
        want = {r for r, i in infos.items() if i.file_size > fetch.MAX_REPO and r.partition("/")[2] not in seen}
    print(len(want), "repositories,", sum(infos[r].compress_size for r in want), "bytes to fetch", flush=True)
    labels, store = fetch.labels(), Repositories(out, score, resume)
    done = {r[2] for r in store.rows} | {s[0] for s in store.skipped}
    store.flush()  # a repository that was fetched and not scored when the run stopped
    archive = os.path.join(out, "archive")
    for r in sorted(want - done):
        i = infos[r]
        if (free := shutil.disk_usage(out).free) - 3 * i.file_size < FREE:  # the archive, its part and its files
            store.save()
            raise SystemExit(f"stopped before {r}: {free} bytes free on the disk; go on with --resume")
        if not member(i, archive):
            store.save()
            raise SystemExit(f"{r} could not be fetched; go on with --resume, as none may be missing")
        try:
            with tarfile.open(archive) as t:
                size = sum(m.size for m in t)
        except (tarfile.TarError, EOFError, OSError, zlib.error):
            size = 0  # unpack says where it is damaged
        if size > REPOSITORY_MAX:
            store.skip(r, "", f"too large unpacked: {size}")
        else:
            fetch.unpack(store, r, archive, labels[r])
        os.remove(archive)
        store.flush()
    store.close()


def malicious_report(table: str, seen_hashes: str, seen_repositories: str, known: str = "") -> None:
    hashes, repositories = words(seen_hashes), words(seen_repositories)
    rows = tables.read(table)
    out = {r["source"] for r in rows if r["sha256"] in hashes or r["source"].partition("/")[2] in repositories}
    print("left out, used before:", sorted(out) or "none")
    rows = [r for r in rows if r["source"] not in out]
    models = [r for r in rows if r["named"] == "yes" and r["source"].startswith("model/")]
    print("left out, no file that the study names:", sorted({r["source"] for r in rows} - {r["source"] for r in models}) or "none")
    if not models:
        return
    tools, source = round3.tools(models[0]), lambda r: r["source"]
    if known:
        print("\nA CHECK ON KNOWN FILES, not a measurement")
        want = scored_before(before := tables.read(known), hashes, repositories)
        first = {(r["source"], r["path"], r["sha256"]): r for r in before if r["named"] == "yes"}
        here = {(r["source"], r["path"], r["sha256"]) for r in models}
        print("named files with other bytes than in round 1, or gone:", sorted(k[:2] for k in first if k[0] in want and k not in here) or "none")
        print("named files that round 1 did not score:", sorted(k[:2] for k in here if k not in first) or "none")
        caught = lambda rs, t: {r["source"] for r in rs if r[t] in tables.FLAGGED}  # noqa: E731
        then = [r for r in first.values() if r["source"] in want]
        now = caught(models, tables.MAIN)
        print(f"round 1: cigua {len(caught(then, tables.MAIN))} of {len(want)}, modelscan {len(caught(then, 'modelscan'))}; now cigua {len(now)}")
        print("caught in round 1 and not now:", sorted(caught(then, tables.MAIN) - now) or "none")
        print("caught now and not in round 1:", sorted(now - caught(then, tables.MAIN)) or "none")
        print("not caught now:", sorted(want - now) or "none")
        return
    tables.by(models, "HEADLINE. Malicious model repositories, by the files the study names", source, tools, "missed")
    if "modelscan" in tools:
        a, b = (len({r["source"] for r in models if r[t] in tables.FLAGGED}) for t in (tables.MAIN, "modelscan"))
        print(f"  the criterion, at least as many as modelscan: {a} against {b}, {'met' if a >= b else 'NOT MET'}")
    holds = {r["source"] for r in models if r["pickle"] == "yes"}
    tables.by([r for r in models if r["source"] in holds], "The same repositories, where a named file holds a pickle", source, tools)
    tables.by(models, "The same by publisher", lambda r: r["source"].split("/")[1], tools, "missed")
    tables.by(models, "The same files, each content once", lambda r: r["sha256"], tools)
    files_read([{**r, "group": "pickle" if r["pickle"] == "yes" else "other"} for r in models], "the named files")


def main() -> int:
    args = sys.argv[1:]
    at = args.index("--") if "--" in args else len(args)
    mine, options = args[1:at], args[at + 1:]
    resume, known = "--resume" in mine, ""
    mine = [a for a in mine if a != "--resume"]
    if args[:1] in (["malicious"], ["malicious-tables"]) and "--known" in mine[:-1]:
        k = mine.index("--known")
        known = mine[k + 1]
        del mine[k:k + 2]
    if args[:1] == ["run"] and len(mine) > 2 and options:
        run(mine[0], mine[1], mine[2:], round3.scorer(mine[0], options), resume)
    elif args[:1] == ["tables"] and len(mine) > 1:
        parts: list[list[str]] = [[]]
        for a in mine[1:]:
            if a == "--against":
                parts.append([])
            else:
                parts[-1].append(a)
        report(mine[0], parts[0], parts[1:])
    elif args[:1] == ["malicious"] and len(mine) == 3 and options:
        malicious(*mine, round3.scorer(mine[0], options), known, resume)
    elif args[:1] == ["malicious-tables"] and len(mine) == 3:
        malicious_report(*mine, known)
    elif args[:1] == ["read"] and mine:
        for stratum, rows in strata(mine[0]).items():
            files_read(round2.counted(rows, mine[1:]), f"{os.path.basename(mine[0])} {stratum}".strip())
    elif args[:1] == ["held"] and len(mine) == 1:
        held(mine[0])
    elif args[:1] == ["refused"] and len(mine) == 1:
        return refused(mine[0])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
