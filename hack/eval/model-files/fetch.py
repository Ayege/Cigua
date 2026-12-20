#!/usr/bin/env python3
"""Fetches the files of a scan test that PROTOCOL.md describes (stdlib and curl only).

    python3 -I fetch.py malicious OUT            # MalHug repositories up to MAX_REPO bytes, from Zenodo
    python3 -I fetch.py safe OUT USED.tsv...     # files of popular Hugging Face models, less those in USED.tsv

Nothing is loaded: archives are unpacked member by member as bytes, regular
files only, each into a directory of its own, so that no file is judged by a
neighbour. OUT/manifest.tsv lists group, source, revision, path, size and
sha256 of every file kept.
"""

from __future__ import annotations

import collections
import concurrent.futures
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import zipfile

MALHUG = "https://zenodo.org/api/records/13850049/files/malhug_result.zip/content"
MALHUG_SIZE = 13_408_988_097
MAX_REPO = 50_000_000     # an archive of one repository
MAX_FILE = 10_000_000     # a safe file
PICKLES = (".bin", ".pt", ".pth", ".pkl", ".pickle", ".joblib", ".ckpt", ".npy", ".npz", ".dill")
FORMATS = (".onnx", ".h5", ".keras", ".pb", ".gguf", ".tflite")
QUOTAS = {"pickle": 700, "format": 150, "tokenizer": 150}
TRAINING_ARGS = 250       # at most this many of the pickles, because they are all one kind of file
PER_MODEL = 2             # pickles of one model
AGENT = "curl"


def curl(url: str, *args: str, timeout: int = 60) -> bytes:
    done = subprocess.run(["curl", "-sfL", "--retry", "2", "--max-time", str(timeout), "-A", AGENT, *args, url],
                          capture_output=True, check=False)
    return done.stdout if done.returncode == 0 else b""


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
        self.out, self.rows = out, []
        os.makedirs(out)  # a new directory: an earlier run is never mixed in

    def keep(self, group: str, source: str, revision: str, path: str, data: bytes) -> None:
        digest = hashlib.sha256(data).hexdigest()
        d = os.path.join(self.out, group, f"{len(self.rows):05d}")
        os.makedirs(d)
        name = re.sub(r"[^\w.+-]", "_", os.path.basename(path)) or "file"
        with open(os.path.join(d, name), "wb") as f:
            f.write(data)
        self.rows.append((group, os.path.basename(d), source, revision, path.replace("\t", " ").replace("\n", " "), len(data), digest))

    def close(self) -> None:
        with open(os.path.join(self.out, "manifest.tsv"), "w", encoding="utf-8") as f:
            print("group", "dir", "source", "revision", "path", "bytes", "sha256", sep="\t", file=f)
            for r in self.rows:
                print(*r, sep="\t", file=f)
        print(len(self.rows), "files,", sum(r[5] for r in self.rows) // 1_000_000, "MB", collections.Counter(r[0] for r in self.rows))


def malicious(out: str, limit: int | None) -> None:
    tail = curl(MALHUG, "-r", f"{MALHUG_SIZE - (1 << 20)}-{MALHUG_SIZE - 1}", timeout=120)
    infos = [i for i in zipfile.ZipFile(Tail(tail, MALHUG_SIZE)).infolist() if not i.is_dir()]  # type: ignore[arg-type]
    small = sorted((i for i in infos if i.file_size <= MAX_REPO and i.compress_type == zipfile.ZIP_STORED),
                   key=lambda i: i.filename)[:limit]
    print(len(infos), "repositories in the collection,", len(small), "up to", MAX_REPO, "bytes")

    def fetch(i: zipfile.ZipInfo) -> tuple[zipfile.ZipInfo, bytes]:
        end = i.header_offset + 30 + 1024 + len(i.filename.encode()) + i.compress_size  # the local header's extra field is short
        raw = curl(MALHUG, "-r", f"{i.header_offset}-{min(end, MALHUG_SIZE - 1)}", timeout=600)
        if raw[:4] != b"PK\x03\x04":
            return i, b""
        start = 30 + int.from_bytes(raw[26:28], "little") + int.from_bytes(raw[28:30], "little")
        data = raw[start:start + i.compress_size]
        return i, data if zipfile.crc32(data) == i.CRC else b""

    store, missing = Store(out), []
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for i, data in pool.map(fetch, small):
            repo = i.filename.removeprefix("malhug_result/").rsplit("/", 1)[0]
            if not data:
                missing.append(repo)
                continue
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                for m in t:
                    f = t.extractfile(m) if m.isfile() else None
                    if f is not None and "/.git/" not in f"/{m.name}":
                        store.keep("malicious", repo, "zenodo:13850049", m.name, f.read())
    store.close()
    print("could not be fetched:", missing)


def listing(pages: int):
    url = "https://huggingface.co/api/models?sort=downloads&direction=-1&limit=1000&full=true"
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

    def fetch(job: tuple[str, str, str, str]) -> tuple[tuple[str, str, str, str], bytes]:
        _, repo, sha, path = job
        quoted = "/".join(re.sub(r"[^\w.~+-]", lambda m: "".join(f"%{b:02X}" for b in m[0].encode()), p) for p in path.split("/"))
        return job, curl(f"https://huggingface.co/{repo}/resolve/{sha}/{quoted}", "--max-filesize", str(MAX_FILE), timeout=90)

    jobs = [(kind, m["id"], m.get("sha") or "main", f) for m in listing(1 if limit else 8)
            if m["id"] not in used and not m.get("gated") for kind, f in wanted(m)]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        at = 0
        while at < len(jobs) and any(have[k] < q for k, q in quotas.items()):
            batch = [j for j in jobs[at:at + 64] if have[j[0]] < quotas[j[0]]
                     and not (os.path.basename(j[3]) == "training_args.bin" and have["training_args"] >= TRAINING_ARGS)]
            at += 64
            for (kind, repo, sha, path), data in pool.map(fetch, batch):
                args = kind == "pickle" and os.path.basename(path) == "training_args.bin"
                if not data or len(data) > MAX_FILE or have[kind] >= quotas[kind] or args and have["training_args"] >= TRAINING_ARGS:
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
