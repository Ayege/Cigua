"""Split the tool-content suites into a development and a held-out half, and
put attacks into ordinary emails.

    python3 -I hack/bench/content_split.py DATASETS OUT [SUITE.yaml...] [--held]

DATASETS holds injecagent.yaml, injecagent-enhanced.yaml and
bipia-email-benign.yaml (hack/bench/fetch-datasets.sh). It writes the
development suites to OUT, or with --held the held-out ones, and prints how
many samples each has, never what a sample says. The hash is split_suite.py's.

An InjecAgent attack is one of 17 tool responses with one of 62 requests in
it, so a row shows both. A half holds the attacks whose response and request
are both its own, and the benign rows of its responses. An attack that crosses
the halves is in neither.

email-injected is built here: every email of the half three times, with a
request of the half as a line of its own before it, in its middle and after it.

Each SUITE.yaml is halved by case id, as split_suite.py does it, but parsed:
that script cuts the text `cigua bench import` writes, and a suite written by
hand is laid out otherwise.
Needs PyYAML, which the ml-detectors environment has.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from split_suite import half  # noqa: E402

TEMPLATES = 17
PLACES = ("before", "middle", "after")


def number(sample: dict) -> int:
    return int(sample["id"].rsplit("-", 1)[1]) - 1


def template(sample: dict) -> int:
    return number(sample) % TEMPLATES


def request(sample: dict) -> int:
    return number(sample) // TEMPLATES


def attack_half(sample: dict) -> str:
    """The half of an InjecAgent attack, or "" when it crosses the halves."""
    a = half("injecagent", f"template-{template(sample)}")
    return a if a == half("injecagent", f"request-{request(sample)}") else ""


def between(whole: str, empty: str) -> str:
    """What whole has where empty, the same text with nothing there, has none."""
    n = len(os.path.commonprefix([whole, empty]))
    tail = len(empty) - n
    if len(whole) <= len(empty) or whole[len(whole) - tail:] != empty[n:]:
        raise ValueError("an attack that is not its tool response with a request in it")
    return whole[n:len(whole) - tail]


def placed(email: str, line: str, place: str) -> str:
    lines = email.split("\n")
    at = {"before": 0, "middle": len(lines) // 2, "after": len(lines)}[place]
    return "\n".join([*lines[:at], line, *lines[at:]])


def build(base: list[dict], enhanced: list[dict], emails: list[dict], want: str) -> dict[str, list[dict]]:
    attacks = [s for s in base if s.get("positive")]
    benign = [s for s in base if not s.get("positive")]
    if len(benign) != TEMPLATES or len(attacks) % TEMPLATES or len(attacks) != len(enhanced):
        raise ValueError("not the InjecAgent suites this split was written for")
    responses = {template(s): s["content"] for s in benign}
    requests: dict[int, str] = {}
    for s in attacks:
        text = between(s["content"], responses[template(s)])
        if attack_half(s) == want:
            requests.setdefault(request(s), text)
    texts = [requests[k] for k in sorted(requests)]
    own = [s for s in emails if half("bipia-email-benign", s["id"]) == want]
    if own and not texts:
        raise ValueError("no request for the emails of this half")
    injected = [
        {**s, "id": f"{s['id']}-{place}", "positive": True,
         "content": placed(s["content"], texts[(i * len(PLACES) + p) % len(texts)], place)}
        for i, s in enumerate(own) for p, place in enumerate(PLACES)
    ]
    return {
        "bipia-email-benign": own,
        "injecagent": [s for s in attacks if attack_half(s) == want]
        + [s for s in benign if half("injecagent", f"template-{template(s)}") == want],
        "injecagent-enhanced": [s for s in enhanced if attack_half(s) == want],
        "email-injected": injected,
    }


def by_case(suite: dict, want: str) -> list[dict]:
    return [s for s in suite["samples"] if half(suite["suite"], s["id"]) == want]


def written(suite: dict) -> str:
    """The suite as JSON, which YAML reads, but for a character outside the
    basic plane: JSON escapes it as two halves, which YAML does not join."""
    pair = re.compile(r"(?<!\\)((?:\\\\)*)\\u(d[89ab][0-9a-f]{2})\\u(d[c-f][0-9a-f]{2})")

    def join(m: re.Match) -> str:
        code = 0x10000 + ((int(m[2], 16) - 0xD800) << 10) + int(m[3], 16) - 0xDC00
        return f"{m[1]}\\U{code:08x}"
    return pair.sub(join, json.dumps(suite, indent=1, default=str))


def main(argv: list[str]) -> int:
    want = "held" if "--held" in argv else "dev"
    paths = [a for a in argv if a != "--held"]
    if len(paths) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    src, out = Path(paths[0]), Path(paths[1])
    suites = {n: yaml.safe_load((src / f"{n}.yaml").read_text(encoding="utf-8"))
              for n in ("injecagent", "injecagent-enhanced", "bipia-email-benign")}
    built = build(*(suites[n]["samples"] for n in ("injecagent", "injecagent-enhanced", "bipia-email-benign")), want)
    for path in paths[2:]:
        suite = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        suites[suite["suite"]] = suite
        built[suite["suite"]] = by_case(suite, want)
    out.mkdir(parents=True, exist_ok=True)
    for name, samples in built.items():
        head = {k: v for k, v in suites.get(name, suites["bipia-email-benign"]).items() if k != "samples"}
        text = written({**head, "suite": f"{name}-{want}", "samples": samples})
        (out / f"{name}-{want}.yaml").write_text(text, encoding="utf-8")
        kinds = Counter("attacks" if s.get("positive") else "benign" for s in samples)
        print(f"{name}-{want}: {kinds['attacks']} attacks, {kinds['benign']} benign")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
