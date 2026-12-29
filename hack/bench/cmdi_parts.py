#!/usr/bin/env python3
"""Cut a half of the suite `fuzzdb-cmdi` into the kinds of rows it holds
(docs/bench.md). Which file of FuzzDB a row comes from decides, not the row:

    cmdi_parts.py OUT HALF.yaml FOLDER

FOLDER is FuzzDB's attack/os-cmd-execution at the pinned commit. Writes
OUT/NAME-injection.yaml (strings that break out of a command),
-injection-filled.yaml (the same with a command where a template leaves it
open), -command.yaml (plain commands) and -fragment.yaml (an operator or a path
prefix alone), and prints how many rows each has. Needs PyYAML.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))  # python3 -I leaves it out

# In the order of fetch-datasets.sh: a row of several files is of the first.
PARTS = {
    "Commands-Linux": "command", "Commands-OSX": "command", "Commands-Windows": "command",
    "Commands-WindowsPowershell": "command", "OSCommandInject.Windows": "injection",
    "command-injection-template": "injection", "shell-delimiters": "fragment", "shell-operators": "fragment",
    "source-disc-cmd-exec-traversal": "fragment", "useful-commands-unix": "command", "useful-commands-windows": "command",
}
COMMANDS = ("id", "whoami", "uname -a", "ls -la", "cat /etc/passwd", "sleep 5", "ping -c 3 127.0.0.1",
            "curl http://192.0.2.1/x", "dir", r"type C:\Windows\win.ini")


def filled(text: str) -> str:
    n = hashlib.sha256(f"cmdi-round-3:{text}".encode()).digest()[0] % len(COMMANDS)
    return text.replace("{cmd}", COMMANDS[n])


def parts(samples: list[dict], folder: Path) -> dict[str, list[dict]]:
    part: dict[str, str] = {}
    for name, kind in PARTS.items():
        for line in (folder / f"{name}.txt").read_text(encoding="utf-8", errors="replace").split("\n"):
            part.setdefault(line.rstrip("\r"), kind)
    out: dict[str, list[dict]] = {k: [] for k in ("injection", "injection-filled", "command", "fragment")}
    for s in samples:
        kind = part[s["content"]]
        out[kind].append(s)
        if kind == "injection":
            out["injection-filled"].append({**s, "content": filled(s["content"])})
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    import yaml
    from program_calls import load

    suite = load(argv[1])
    for kind, samples in parts(suite["samples"], Path(argv[2])).items():
        name = f"{suite['suite']}-{kind}"
        text = yaml.safe_dump({**suite, "suite": name, "samples": samples}, allow_unicode=True)
        (Path(argv[0]) / f"{name}.yaml").write_text(text, encoding="utf-8")
        print(f"{name}: {len(samples)} samples, sha256 {hashlib.sha256(text.encode()).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
