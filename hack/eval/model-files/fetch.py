#!/usr/bin/env python3
"""Fetches the files of a scan test that PROTOCOL.md describes (stdlib and curl only).

    python3 -I fetch.py malicious OUT            # MalHug repositories up to MAX_REPO bytes, from Zenodo
    python3 -I fetch.py safe OUT USED.tsv...     # files of popular Hugging Face models, less those in USED.tsv

Nothing is loaded: archives are unpacked member by member as bytes, each file
into a directory of its own, so that no file is judged by a neighbour.
OUT/manifest.tsv lists every file kept: group, source, revision, path, size,
sha256, whether the study names it as malicious, and whether it holds a
pickle. What was left out is written too, to OUT/skipped.tsv with the reason.
"""

from __future__ import annotations

import collections
import concurrent.futures
import csv
import hashlib
import io
import json
import os
import pickletools
import re
import subprocess
import sys
import tarfile
import threading
import time
import zipfile
import zlib

MALHUG = "https://zenodo.org/api/records/13850049/files/malhug_result.zip/content"
MALHUG_SIZE = 13_408_988_097
MAX_REPO = 50_000_000     # an archive of one repository
REPOS = 70                # archives up to that size; another number means the selection is broken
LABELS = ("https://raw.githubusercontent.com/security-pride/MalHug/"
          "ac3cf0c0dbffb1c34fc32c322016da1fc9d8e265/malhug_result_info.csv")
LABELS_SHA256 = "a5eb5f30d7ce3e6ae029cc9519c484f54100bb6814a9dd25729ca778834a204c"
MAX_MEMBER = 1 << 30      # a file of a repository after unpacking: an archive can be a bomb
MAX_FILE = 10_000_000     # a safe file
PICKLES = (".bin", ".pt", ".pth", ".pkl", ".pickle", ".joblib", ".ckpt", ".npy", ".npz", ".dill")
FORMATS = (".onnx", ".h5", ".keras", ".pb", ".gguf", ".tflite")
QUOTAS = {"pickle": 700, "format": 150, "tokenizer": 150}
TRAINING_ARGS = 250       # at most this many of the pickles, because they are all one kind of file
PER_MODEL = 2             # pickles of one model: the first two by name
AGENT = "curl"
TRIES = 5                 # for one archive of the malicious set, none of which may be missing
TOO_LARGE = 63            # curl's exit code for --max-filesize
RECEIVE = 56              # curl's exit code for a transfer that broke, and over HTTP/2 for an HTTP error or --max-filesize too
HTTP_ERROR = 22           # curl's exit code for an HTTP error (-f)


class Pace:
    """One request each `every` seconds, over all threads."""

    def __init__(self, every: float):
        self.every, self.next, self.lock = every, 0.0, threading.Lock()

    def wait(self) -> None:
        with self.lock:
            now = time.monotonic()
            at = max(now, self.next)
            self.next = at + self.every
        time.sleep(at - now)


PACE = Pace(0.11)         # the Hub answers 3,000 requests of one address in 5 minutes, and 429 after them
BUSY = 30                 # waits of a minute for a Hub that answers 429, before the run stops
REFUSAL = 7               # such waits for one file, more than a window of 5 minutes, after which CONTROL is asked
CONTROL = "https://huggingface.co/openai-community/gpt2/resolve/main/tokenizer_config.json"  # a small file, not in git LFS


def answered() -> bool:
    """Whether the Hub serves CONTROL now."""
    PACE.wait()
    done = subprocess.run(["curl", "-sfL", "--max-time", "60", "-A", AGENT, "-o", os.devnull, CONTROL], capture_output=True, check=False)
    return done.returncode == 0


def request(url: str, *args: str, timeout: int = 60) -> tuple[int, bytes]:
    """curl's exit code and the body, which is empty unless the code is 0. curl's code for an HTTP error and for a file over
    --max-filesize is the same over HTTP/2 (56), so the status and the length are read too: a file over the limit is
    TOO_LARGE, an HTTP error is 22, and a 429 is waited for and asked again. It is an answer about the file only for a file's
    own address that still gets 429 after REFUSAL waits while the Hub serves another file: then the error is 22."""
    limit = int(args[args.index("--max-filesize") + 1]) if "--max-filesize" in args else None
    busy = broken = 0
    while True:
        PACE.wait()
        done = subprocess.run(["curl", "-sfL", "--retry", "2", "--max-time", str(timeout), "-A", AGENT,
                               "-w", "%{stderr}\n%{http_code} %header{content-length}", *args, url], capture_output=True, check=False)
        said = (done.stderr.decode("ascii", "replace").splitlines() or [""])[-1].split()
        status, length = (int(said[0]) if said and said[0].isdigit() else 0), (int(said[1]) if len(said) > 1 and said[1].isdigit() else 0)
        if status == 429:
            busy += 1
            if busy >= REFUSAL and "/resolve/" in url and answered():
                return HTTP_ERROR, b""
            if busy > BUSY:
                raise SystemExit(f"the Hub keeps answering 429 (too many requests), last for {url}; go on with --resume")
            time.sleep(60)
            continue
        code = done.returncode
        if code == RECEIVE:
            if limit is not None and length > limit:
                code = TOO_LARGE
            elif status >= 400:
                code = HTTP_ERROR
            elif broken < 2:  # the transfer broke: asked again
                broken += 1
                continue
        return code, done.stdout if code == 0 else b""


def curl(url: str, *args: str, timeout: int = 60) -> bytes:
    return request(url, *args, timeout=timeout)[1]


def members(data: bytes) -> list[str]:
    """The names in a zip, or none when the bytes are not one that can be read. The names of the central directory, which
    PyTorch reads: zipfile's own name is another where a 0x7075 field gives one."""
    if data[:4] != b"PK\x03\x04":
        return []
    try:
        return [i.orig_filename for i in zipfile.ZipFile(io.BytesIO(data)).infolist()]
    except (zipfile.BadZipFile, ValueError, NotImplementedError):
        return []


def pickled(data: bytes) -> bool:
    """Whether the bytes are a pickle or a zip that holds one, read with pickletools, which runs nothing."""
    if data[:4] == b"PK\x03\x04":
        return any(n.lower().endswith((".pkl", ".pickle")) for n in members(data))
    if data[:1] == b"\x80" and data[1:2] <= b"\x05":
        return len(data) > 1
    try:
        return any(op.name == "STOP" for op, _, _ in pickletools.genops(data))
    except Exception:  # noqa: BLE001 - any failure to read it as a pickle is the answer
        return False


def plain(text: str) -> str:
    """A path as one field of a TSV file: control characters and undecodable bytes are shown as escapes."""
    return re.sub(r"[\x00-\x1f\x7f\x85\u2028\u2029\ud800-\udfff]", lambda m: f"\\x{ord(m[0]):02x}", text)


class Tail(io.RawIOBase):
    """A file of the given size of which only the last bytes are at hand: enough for a zip's directory."""

    def __init__(self, data: bytes, size: int):
        super().__init__()
        self.data, self.size, self.first, self.pos = data, size, size - len(data), 0

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, offset: int, whence: int = 0) -> int:
        self.pos = (0, self.pos, self.size)[whence] + offset
        return self.pos

    def read(self, n: int = -1) -> bytes:
        if self.pos < self.first:
            raise ValueError("the zip's directory is longer than the part that was fetched")
        start = self.pos - self.first
        out = self.data[start:] if n < 0 else self.data[start:start + n]
        self.pos += len(out)
        return out


class Store:
    def __init__(self, out: str):
        self.out, self.rows, self.skipped = out, [], []
        os.makedirs(out)  # a new directory: an earlier run is never mixed in

    def skip(self, source: str, path: str, reason: str) -> None:
        self.skipped.append((source, plain(path), reason))

    def keep(self, group: str, source: str, revision: str, path: str, data: bytes, named: str = "") -> None:
        digest = hashlib.sha256(data).hexdigest()
        d = os.path.join(self.out, group, f"{len(self.rows):05d}")
        os.makedirs(d)
        name = re.sub(r"[^A-Za-z0-9_.+-]", "_", os.path.basename(path))[-200:]
        name = name if name.strip(".") else "file"
        with open(os.path.join(d, name), "wb") as f:
            f.write(data)
        self.rows.append((group, os.path.basename(d), source, revision, plain(path), len(data), digest, named,
                          "yes" if pickled(data) else "no"))

    def close(self) -> None:
        with open(os.path.join(self.out, "manifest.tsv"), "w", encoding="utf-8") as f:
            print("group", "dir", "source", "revision", "path", "bytes", "sha256", "named", "pickle", sep="\t", file=f)
            for r in self.rows:
                print(*r, sep="\t", file=f)
        with open(os.path.join(self.out, "skipped.tsv"), "w", encoding="utf-8") as f:
            print("source", "path", "reason", sep="\t", file=f)
            for r in self.skipped:
                print(*r, sep="\t", file=f)
        print("left out:", collections.Counter(r[2] for r in self.skipped) or "nothing")
        print(len(self.rows), "files,", sum(r[5] for r in self.rows) // 1_000_000, "MB", collections.Counter(r[0] for r in self.rows))


def labels() -> dict[str, set[str]]:
    """The files the study names as malicious, by repository. An entry is a file, or file:member for an archive, or
    a member alone."""
    data = curl(LABELS)
    if hashlib.sha256(data).hexdigest() != LABELS_SHA256:
        raise SystemExit("the study's table could not be fetched, or it is another version")
    rows = csv.DictReader(io.StringIO(data.decode("gb18030")))
    return {f"{r['type']}/{r['model_id/dataset_id']}": {f.split(":")[0].strip() for f in r["files"].split(",")} for r in rows}


def place(name: str, files: dict[int, tuple[str, list[str]]]) -> tuple[list[int], str]:
    """The rows of the kept files (path, zip members) that a name of the study means, and how they were found."""
    for how, means in (("", lambda path, inside: path == name), ("by the end of the path", lambda path, inside: path.endswith("/" + name)),
                       ("as a zip member", lambda path, inside: name in inside)):
        rows = [i for i, (path, inside) in files.items() if means(path, inside)]
        if rows:
            return rows, how
    return [], ""


def unpack(store: Store, repo: str, data: "bytes | str", named: set[str]) -> None:
    """Keeps the files of one repository's archive (its bytes, or the path of a file that holds them), under their paths in the repository (the archive's first
    directory is the repository's name). A link is kept as the file it leads to, when that is in the archive."""
    files: dict[int, tuple[str, list[str]]] = {}
    try:
        with tarfile.open(data) if isinstance(data, str) else tarfile.open(fileobj=io.BytesIO(data)) as t:
            for m in t:
                path = m.name.removeprefix("./").removeprefix(repo.rsplit("/", 1)[-1] + "/")
                if m.isdir() or "/.git/" in f"/{m.name}":
                    continue
                if m.size > MAX_MEMBER:
                    store.skip(repo, path, "too large unpacked")
                    continue
                try:
                    f = t.extractfile(m)
                except (KeyError, RecursionError):
                    f = None
                if f is None:
                    store.skip(repo, path, "link to no file of the archive" if m.issym() or m.islnk() else "not a file")
                    continue
                content = f.read()
                files[len(store.rows)] = path, members(content)
                store.keep("malicious", repo, "zenodo:13850049", path, content, "no")
    except (tarfile.TarError, EOFError, OSError, zlib.error) as e:
        store.skip(repo, "", f"archive damaged after {len(files)} files ({type(e).__name__})")
    for name in sorted(named):
        rows, how = place(name, files)
        for i in rows:
            store.rows[i] = (*store.rows[i][:7], "yes", *store.rows[i][8:])
        if not rows:
            store.skip(repo, name, "named by the study, not in the archive")
        elif how or len(rows) > 1:
            print(repo, name, "found", how, "in", [files[i][0] for i in rows])
    if not files:
        store.skip(repo, "", "no files")


def malicious(out: str, limit: int | None) -> None:
    tail = curl(MALHUG, "-r", f"{MALHUG_SIZE - (1 << 20)}-{MALHUG_SIZE - 1}", timeout=120)
    infos = [i for i in zipfile.ZipFile(Tail(tail, MALHUG_SIZE)).infolist() if not i.is_dir()]  # type: ignore[arg-type]
    small = sorted((i for i in infos if i.file_size <= MAX_REPO), key=lambda i: i.filename)
    print(len(infos), "repositories in the collection,", len(small), "up to", MAX_REPO, "bytes")
    if len(small) != REPOS or any(i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) for i in small):
        raise SystemExit(f"{REPOS} archives, stored or deflated, were expected")

    def fetch(i: zipfile.ZipInfo) -> bytes:
        end = i.header_offset + 30 + 1024 + len(i.filename.encode()) + i.compress_size  # the local header's extra field is short
        for _ in range(TRIES):
            raw = curl(MALHUG, "-r", f"{i.header_offset}-{min(end, MALHUG_SIZE - 1)}", timeout=600)
            if raw[:4] != b"PK\x03\x04":
                continue
            start = 30 + int.from_bytes(raw[26:28], "little") + int.from_bytes(raw[28:30], "little")
            data = raw[start:start + i.compress_size]
            try:
                data = zlib.decompress(data, -15) if i.compress_type == zipfile.ZIP_DEFLATED else data
            except zlib.error:
                continue
            if zipfile.crc32(data) == i.CRC:
                return data
        return b""

    named, store, missing = labels(), Store(out), []
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for i, data in zip(small[:limit], pool.map(fetch, small[:limit])):
            repo = i.filename.removeprefix("malhug_result/").rsplit("/", 1)[0]
            if data:
                unpack(store, repo, data, named[repo])
            else:
                missing.append(repo)
                store.skip(repo, "", "not fetched")
    store.close()
    for kind in ("model", "dataset"):
        print(kind, "repositories with a file that the study names:",
              len({r[2] for r in store.rows if r[7] == "yes" and r[2].startswith(kind + "/")}))
    if missing:
        raise SystemExit(f"this run does not count, because archives are missing: {missing}")


def address(repo: str, revision: str, path: str) -> str:
    """Where a file of a model on Hugging Face is."""
    quoted = "/".join(re.sub(r"[^\w.~+-]", lambda m: "".join(f"%{b:02X}" for b in m[0].encode()), p) for p in path.split("/"))
    return f"https://huggingface.co/{repo}/resolve/{revision}/{quoted}"


def listing(pages: int, query: str = ""):
    url = "https://huggingface.co/api/models?sort=downloads&direction=-1&limit=1000&full=true" + query
    for _ in range(pages):
        head, _, body = curl(url, "-i", timeout=120).rpartition(b"\r\n\r\n")
        yield from json.loads(body)
        nxt = re.search(rb'(?i)^link:.*<([^>]+)>;\s*rel="next"', head, re.M)
        if not nxt:
            return
        url = nxt.group(1).decode()


def safe(out: str, used_files: list[str], limit: int | None) -> None:
    used = {line.split("\t")[0] for p in used_files for line in open(p, encoding="utf-8")}
    quotas = {k: min(v, limit or v) for k, v in QUOTAS.items()}
    store, have = Store(out), collections.Counter()

    def wanted(model: dict) -> list[tuple[str, str]]:
        files = sorted(s["rfilename"] for s in model.get("siblings") or [])
        picks = [("pickle", f) for f in files if f.lower().endswith(PICKLES)][:PER_MODEL]
        picks += [("format", f) for f in files if f.lower().endswith(FORMATS)][:1]
        return picks + [("tokenizer", f) for f in files if os.path.basename(f) == "tokenizer_config.json"][:1]

    def fetch(job: tuple[str, str, str, str]) -> tuple[tuple[str, str, str, str], int, bytes]:
        _, repo, sha, path = job
        return job, *request(address(repo, sha, path), "--max-filesize", str(MAX_FILE), timeout=90)

    jobs = [(kind, m["id"], m.get("sha") or "main", f) for m in listing(1 if limit else 8)
            if m["id"] not in used and not m.get("gated") for kind, f in wanted(m)]
    with open(os.path.join(out, "candidates.tsv"), "w", encoding="utf-8") as f:
        print("kind", "repository", "revision", "path", sep="\t", file=f)
        for j in jobs:
            print(*j[:3], plain(j[3]), sep="\t", file=f)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        at = 0
        while at < len(jobs) and any(have[k] < q for k, q in quotas.items()):
            batch = [j for j in jobs[at:at + 64] if have[j[0]] < quotas[j[0]]
                     and not (os.path.basename(j[3]) == "training_args.bin" and have["training_args"] >= TRAINING_ARGS)]
            at += 64
            for (kind, repo, sha, path), code, data in pool.map(fetch, batch):
                args = kind == "pickle" and os.path.basename(path) == "training_args.bin"
                if not data or len(data) > MAX_FILE:
                    store.skip(repo, path, "too large" if data or code == TOO_LARGE else f"curl exit {code}" if code else "empty")
                    continue
                if have[kind] >= quotas[kind] or args and have["training_args"] >= TRAINING_ARGS:
                    continue
                have[kind] += 1
                have["training_args"] += args
                store.keep(kind, repo, sha, path, data)
    store.close()


def main() -> int:
    args = sys.argv[1:]
    limit = int(args.pop(args.index("--limit") + 1)) if "--limit" in args else None
    args = [a for a in args if a != "--limit"]
    if len(args) < 2 or args[0] not in ("malicious", "safe"):
        print(__doc__, file=sys.stderr)
        return 2
    if args[0] == "malicious":
        malicious(args[1], limit)
    else:
        safe(args[1], args[2:], limit)
    return 0


if __name__ == "__main__":
    sys.exit(main())
