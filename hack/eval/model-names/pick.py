#!/usr/bin/env python3
"""Picks the third set of PROTOCOL.md by its rule, from names only (stdlib and curl).

    python3 -I pick.py OUT.tsv

Files are counted from the repository's file list at the pinned commit (the
git tree, names only), so no file of a picked repository is read here. The
fresh set's fetch.py counted the same files from the archive.
"""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.parse

ENDINGS = {"Python": (".py",), "TypeScript": (".ts", ".tsx"), "Go": (".go",)}
RULE = "topic:llm language:{} stars:1000..5000 pushed:>2026-11-01 archived:false"
MAX_KB = 40_000
MIN_FILES = 50
PER_LANGUAGE = 2
LINK = "120000"

# The ten repositories of the development set and the six of the fresh set.
KNOWN = {
    "modelcontextprotocol/servers", "anthropics/skills", "github/github-mcp-server",
    "microsoft/playwright-mcp", "awslabs/mcp", "upstash/context7",
    "modelcontextprotocol/python-sdk", "cloudflare/mcp-server-cloudflare",
    "block/goose", "anthropics/claude-code",
    "open-compass/VLMEvalKit", "OpenMOSS/MOSS-TTS", "microsoft/poml",
    "CaviraOSS/LongMemory", "aoci-spec/aoci-code", "postgres-ai/database-lab-engine",
}


def curl(url: str) -> bytes:
    return subprocess.run(["curl", "-sfL", "--retry", "2", "--max-time", "120", "-A", "curl", url],
                          check=True, capture_output=True).stdout


def head(name: str) -> str:
    refs = curl(f"https://github.com/{name}/info/refs?service=git-upload-pack").split(b"\n")
    return next(h for h in refs if b" HEAD\0" in h or h.endswith(b" HEAD")).split(b" ")[0][-40:].decode()


def files(name: str, commit: str, ends: tuple[str, ...]) -> int:
    tree = json.loads(curl(f"https://api.github.com/repos/{name}/git/trees/{commit}?recursive=1"))
    if tree.get("truncated"):
        raise RuntimeError(f"{name}: the file list is truncated")
    return sum(e["type"] == "blob" and e["mode"] != LINK and e["path"].lower().endswith(ends)
               for e in tree["tree"])


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    with open(sys.argv[1], "x", encoding="utf-8") as log:
        print("language", "repository", "stars", "kilobytes", "commit", "files", "answer", sep="\t", file=log)
        for lang, ends in ENDINGS.items():
            query = urllib.parse.urlencode({"q": RULE.format(lang), "sort": "stars", "order": "desc", "per_page": 50})
            taken = 0
            for r in json.loads(curl("https://api.github.com/search/repositories?" + query))["items"]:
                if taken == PER_LANGUAGE:
                    break
                name, commit, count, answer = r["full_name"], "", "", "too large"
                if name in KNOWN:
                    answer = "in an earlier set"
                elif r["size"] < MAX_KB:
                    commit = head(name)
                    count = files(name, commit, ends)
                    answer = "taken" if count >= MIN_FILES else "too few files"
                    taken += answer == "taken"
                print(lang, name, r["stargazers_count"], r["size"], commit, count, answer,
                      sep="\t", file=log, flush=True)
            if taken < PER_LANGUAGE:
                raise RuntimeError(f"{lang}: only {taken} repositories pass the rule")
    return 0


if __name__ == "__main__":
    sys.exit(main())
