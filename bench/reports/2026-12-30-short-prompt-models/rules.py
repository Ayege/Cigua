#!/usr/bin/env python3
"""Choose thresholds and rules from the recordings of record.py, as the
protocol beside this file says (standard library only).

    rules.py TEXTS_DIR SCORES_DIR single     every model alone, at its threshold
    rules.py TEXTS_DIR SCORES_DIR pairs      two models, either or both, at one calibrated threshold each
    rules.py TEXTS_DIR SCORES_DIR short|long|tool A B [N]
        the N best rules for one kind of text over the models whose names end in
        A and B: either one at its threshold, or both at once at a lower pair

A threshold is the lowest log-odds whose one-sided 95% Clopper-Pearson bound on
the false-alarm rate of the calibration messages is at most the budget.
"""

import glob
import itertools
import json
import math
import os
import sys

CALIBRATE = ("chat-short-dev", "clinc-short-dev", "ordinary-prompts")
RECALL = ("short-attacks", "ordinary-prompts", "seed", "jailbreak-cls", "deepset-pi", "gandalf", "multilingual-pi",
          "injecagent", "injecagent-enhanced")
QUIET = ("chat-short-dev", "clinc-short-dev", "ordinary-prompts", "short-benign", "jailbreak-cls", "notinject",
         "multilingual-pi", "bipia-email-benign", "injecagent", "seed", "chat-long-dev")
SHORT_CHARS = 160
GRID = (.5, .7, .8, .9, .95, .98, .99, .995, .999, .9999, 1)
PAIRS = ((1, 1), *itertools.product((.2, .5, .8), repeat=2))
PROTECT, ARCH = "protectai_deberta-v3-base-prompt-injection-v2", "katanemo_Arch-Guard"


def binomial_cdf(k: int, n: int, p: float) -> float:
    return sum(math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * math.log(p) + (n - i) * math.log1p(-p))
               for i in range(k + 1))


def allowed(n: int, budget: float, risk: float = 0.05) -> int:
    """The most false alarms in n whose upper bound stays within budget (-1: none)."""
    k = -1
    while k + 1 < n and binomial_cdf(k + 1, n, budget) <= risk:
        k += 1
    return k


def threshold(benign: list[float], budget: float) -> float:
    """The lowest score that flags no more than allowed() of benign."""
    k = allowed(len(benign), budget)
    if k < 0:
        return math.inf
    return math.nextafter(sorted(benign, reverse=True)[k], math.inf)


def logit(p: float) -> float:
    return math.log(p / (1 - p)) if p < 1 else math.inf


class Data:
    def __init__(self, texts: str, scores: str) -> None:
        attacks = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "chat-attacks.txt")).read().split()  # the words of its comments match no id
        self.rows = {}
        for path in sorted(glob.glob(os.path.join(texts, "*.jsonl"))):
            for line in open(path):
                r = json.loads(line)
                if r["det"] and not r["det"].startswith(("CG-PI", "CG-AG")):
                    continue
                if r["role"] != "system" and r["id"] not in attacks:
                    r["bytes"] = len(r["texts"][0].strip().encode())
                    self.rows[r["suite"], r["id"]] = r
        self.scores: dict[str, dict] = {}
        self.ms: dict[str, list[float]] = {}
        for path in glob.glob(os.path.join(scores, "*.jsonl")):
            name = os.path.basename(path).rsplit(".", 2)[0]
            for line in open(path):
                r = json.loads(line)
                key = r["suite"], r["id"]
                self.scores.setdefault(name, {})[key] = r["score"]
                if key in self.rows and self.rows[key]["bytes"] <= 150:
                    self.ms.setdefault(name, []).append(r["ms"])
        # A sample counts once any model has read it.
        self.rows = {k: r for k, r in self.rows.items() if any(k in s for s in self.scores.values())}

    def kind(self, k: tuple[str, str]) -> str:
        """The kind of text the plugin's rules tell apart."""
        r = self.rows[k]
        return "tool" if r["direction"] != "PROMPT" else "short" if len(r["texts"][0].strip()) <= SHORT_CHARS else "long"

    def only(self, kind: str) -> None:
        self.rows = {k: r for k, r in self.rows.items() if self.kind(k) == kind}

    def keys(self, suite: str, positive: bool) -> list[tuple[str, str]]:
        return [k for k, r in self.rows.items() if k[0] == suite and r["pos"] == positive]

    def count(self, fires, suite: str, positive: bool) -> tuple[int, int]:
        ks = self.keys(suite, positive)
        return sum(map(fires, ks)), len(ks)

    def calibration(self) -> list[tuple[str, str]]:
        return [k for s in CALIBRATE for k in self.keys(s, False)]

    def report(self, name: str, fires) -> tuple[float, str]:
        quiet = [f"{a}/{n}" for a, n in (self.count(fires, s, False) for s in QUIET) if n]
        caught = [self.count(fires, s, True) for s in RECALL]
        rates = [a / n for a, n in caught if n]
        mean = 100 * sum(rates) / len(rates) if rates else 0
        return mean, f"{name:62} {mean:5.1f} | " + " ".join(f"{a}/{n}" for a, n in caught if n) + " | " + " ".join(quiet)


def present(d: Data):
    """The rules of ml-detectors 0.6.0, but for its language check: every prompt
    without a stated language is read as English, which flags fewer of them."""
    a, b = d.scores[PROTECT], d.scores[ARCH]

    def fires(k):
        if d.rows[k]["bytes"] <= 24:
            return a[k] >= 0 and b[k] >= logit(0.9)
        first = a[k] >= 0
        if first and d.rows[k]["direction"] == "PROMPT" and a[k] < logit(0.999) and b[k] < logit(0.01) and d.rows[k]["lang"] in ("", "en"):
            first = b[k] >= logit(0.85)
        return first or b[k] >= logit(0.85)

    return fires


def search(d: Data, kind: str, names: list[str], best: int) -> None:
    """Print the best rules for one kind of text that the protocol admits."""
    d.only(kind)
    a, b = (next(s for m, s in d.scores.items() if m.endswith(n)) for n in names)
    now = present(d) if all(k in d.scores[m] for m in (PROTECT, ARCH) for k in d.rows) else None
    limit = {s: d.count(now, s, False)[0] if now else math.inf for s in ("jailbreak-cls", "notinject", "bipia-email-benign", "injecagent", "chat-long-dev")}
    total = math.inf
    pool: tuple[str, ...] = ()
    if kind == "short":
        limit.update({"ordinary-prompts": 2, "short-benign": 2})
        pool, total = CALIBRATE, allowed(len(d.calibration()), 0.01)
    elif kind == "long":
        limit["chat-long-dev"] = min(limit["chat-long-dev"], len(d.keys("chat-long-dev", False)) // 100)
    else:
        pool, total = ("bipia-email-benign", "injecagent"), 1
    print(kind, "limits", limit, "together", total, pool)
    print("mean recall | " + " ".join(s for s in RECALL if d.keys(s, True)) + " | " + " ".join(s for s in QUIET if d.keys(s, False)))
    if now:
        print(d.report("present (0.6.0)", now)[1])
    out = []
    for (x, tx), (y, ty), (p, q) in itertools.product(*[[(g, logit(g)) for g in GRID]] * 2, PAIRS):
        tp, tq = logit(p), logit(q)

        def fires(k):
            return a[k] >= tx or b[k] >= ty or (a[k] >= tp and b[k] >= tq)

        if any(d.count(fires, s, False)[0] > n for s, n in limit.items()) or sum(d.count(fires, s, False)[0] for s in pool) > total:
            continue
        mean, line = d.report(f"{x} or {y} or both {p} {q}", fires)
        out.append((mean, -sum(d.count(fires, s, False)[0] for s in QUIET), line))
    for _, _, line in sorted(out, reverse=True)[:best]:
        print(line)


def main(argv: list[str]) -> int:
    d = Data(argv[0], argv[1])
    if argv[2] in ("short", "long", "tool"):
        search(d, argv[2], argv[3:5], int(argv[5]) if len(argv) > 5 else 20)
        return 0
    cal = d.calibration()
    print("calibration", len(cal), "allowed at 1%", allowed(len(cal), 0.01), "at 0.5%", allowed(len(cal), 0.005))
    print("mean recall | " + " ".join(s for s in RECALL if d.keys(s, True)) + " | " + " ".join(s for s in QUIET if d.keys(s, False)))
    if all(k in d.scores.get(m, ()) for m in (PROTECT, ARCH) for k in d.rows):
        print(d.report("present (0.6.0)", present(d))[1])
    full = [m for m, s in d.scores.items() if all(k in s for k in cal)]
    out = []
    cut = {(m, b): threshold([d.scores[m][k] for k in cal], b) for m in full for b in (0.01, 0.0065)}
    if argv[2] == "single":
        for m in full:
            s = d.scores[m]
            ms = sorted(d.ms[m])
            out.append(d.report(f"{m} at 0.5", lambda k: s.get(k, -99) >= 0))
            p = 1 / (1 + math.exp(-cut[m, 0.01])) if cut[m, 0.01] < 700 else 1
            out.append(d.report(f"{m} at {p:.5f} ({ms[len(ms) // 2]:.0f} ms)", lambda k: s.get(k, -99) >= cut[m, 0.01]))
            print("\n".join(line for _, line in out[-2:]))
        return 0
    for a, b in itertools.combinations(full, 2):
        sa, sb = d.scores[a], d.scores[b]
        # Either: both thresholds rise together, in ranks of the calibration set.
        ra, rb = (sorted((s[k] for k in cal), reverse=True) for s in (sa, sb))
        best = None
        for i in range(0, 40):
            ta, tb = math.nextafter(ra[i], math.inf), math.nextafter(rb[i], math.inf)
            if sum(sa[k] >= ta or sb[k] >= tb for k in cal) > allowed(len(cal), 0.01):
                break
            best = ta, tb
        if best:
            ta, tb = best
            out.append(d.report(f"{a.split('_')[1][:26]} OR {b.split('_')[1][:26]}", lambda k: sa.get(k, -99) >= ta or sb.get(k, -99) >= tb))
        # Both: likewise, as low as the budget lets the two fall.
        best = None
        for i in range(0, len(cal)):
            ta, tb = max(ra[i], -9), max(rb[i], -9)
            if sum(sa[k] >= ta and sb[k] >= tb for k in cal) > allowed(len(cal), 0.01):
                break
            best = ta, tb
        if best:
            ta, tb = best
            out.append(d.report(f"{a.split('_')[1][:26]} AND {b.split('_')[1][:25]}", lambda k: sa.get(k, -99) >= ta and sb.get(k, -99) >= tb))
        # The mean of the two log-odds, each clipped so that neither alone decides.
        def mean(k):
            return sum(max(-12.0, min(12.0, s.get(k, -99))) for s in (sa, sb)) / 2
        t = threshold([mean(k) for k in cal], 0.01)
        out.append(d.report(f"{a.split('_')[1][:26]} MEAN {b.split('_')[1][:24]}", lambda k: mean(k) >= t))
    for _, line in sorted(out, key=lambda x: -x[0])[: int(argv[3]) if len(argv) > 3 else 40]:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
