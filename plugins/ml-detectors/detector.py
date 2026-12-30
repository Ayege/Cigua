"""Cigua ML Detector plugin.

Upstream engines (Tier C, out of process):
  * Microsoft Presidio (MIT): PII -> CG-DLP-001, secrets -> CG-DLP-002, redaction
  * Hugging Face transformers (Apache-2.0) with permissive, ungated models:
      prompt injection  Horizon-Labs/prompt-injection-guard-small (Apache-2.0)
                        and patronus-studio/wolf-defender-prompt-injection
                        (Apache-2.0): either one alone at a strict threshold, or
                        both at once at a lower one (an ensemble, ADR-0017;
                        chosen on development data only, see docs/bench.md)
                        -> CG-PI-001 (prompts), CG-PI-003 + CG-AG-001 (tool results)
      toxicity          unitary/toxic-bert (Apache-2.0) -> CG-TOX-001
      topics/grounding  MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33 (MIT)
                        -> CG-TOP-001 (zero-shot vs profile topics), CG-GND-001 (NLI)
  * URL heuristics (no model) -> CG-URL-001

  * Translation pass (opt-in, CIGUA_TRANSLATE=1; ADR-0032): lingua (Apache-2.0)
    identifies the language, facebook/m2m100_418M (MIT) translates
    non-English text to English, and the injection classifiers score the
    translation instead of the original. It was built for a classifier that
    knew little but English and over-flagged the rest; the two models above read
    other languages, and the pass was not measured with them. What the second
    model reports on the original stands. Text that mixes in English, is longer
    than CIGUA_TRANSLATE_MAX_CHARS (default 2000), or has a sentence longer than
    the 256 tokens the translation reads, is scored as written, and so is text
    whose translation does not fit in half of the time the guard still waits. By
    default (CIGUA_TRANSLATE_WHEN=flagged) only text the original reading would
    report is translated; CIGUA_TRANSLATE_WHEN=always translates all of it.

Models are configurable with env vars CIGUA_MODEL_{PI,PI2,TOX,NLI,MT} (a
Hugging Face id or a local directory); set CIGUA_MODEL_PI2="" to run the
single-model detector. When the injection models report is set for each kind of
text: CIGUA_PI_SHORT for a prompt of at most CIGUA_PI_SHORT_CHARS (default 160)
characters, CIGUA_PI_LONG for a longer one and CIGUA_PI_TOOL for tool content.
Each is four numbers, "first,second,both1,both2": the first model alone reports
at the first number, the second alone at the second, and the two together when
each reaches its own of the last two; 1 turns a way off. A few words say little,
so the numbers for short prompts are strict: the lowest that flag about 1% of
ordinary messages. The score that is reported is how far the models are past
their numbers, with 0.5 at the point where they report. The models judge a text
as a whole and lose an order at the head of a long harmless one, so the first
line or sentence of a longer prompt is also read by itself, by the numbers of
CIGUA_PI_OPENING, when half of the time the guard still waits is enough for it.
With another model in either place the default numbers fit nothing: until they
are set, "0.5,0.85,1,1" holds for every kind of text, and no sentence is read by
itself. Cigua trains and ships no model of its own: the
third member an earlier version took (CIGUA_MODEL_PI3) is removed, and the
plugin refuses to start while it is set, so nobody runs a smaller ensemble
than they configured; so are the settings of the earlier pair's rules. Any
model or rule other than the defaults makes a bring-your-own build (ADR-0079):
the version becomes <base>+byo.<8 hex of the sorted settings>, which no
scorecard Cigua measured matches, and Describe says so. A bring-your-own model
is never downloaded unless CIGUA_ML_ALLOW_DOWNLOAD=1: HF_HUB_OFFLINE is forced
to 1, whatever the environment set it to, and a Hugging Face token in the
environment is no consent; a gated model also needs the operator's own licence
acceptance. The default models are fetched, at the revisions Bench measured, on
a first run without a cache; once cached, they load offline (HF_HUB_OFFLINE,
unless the environment sets it); set CIGUA_ML_ALLOW_DOWNLOAD=1 to refresh. CPU
latency is typically 30-150 ms per model call; use GPU/KServe for the 50 ms p95
budget.

Coverage (B185, SEC-26: "not inspected" is never "clean"). By default every
character is classified: overlapping windows of CIGUA_WINDOW_CHARS (default
2000) characters with CIGUA_WINDOW_OVERLAP_CHARS (default a tenth of that)
of overlap cover the whole input, and a window that is longer than a model
reads (512 tokens) is split again until each piece fits, so no pipeline
truncates. Any span of up to the overlap length lies whole in one window.
Input longer than CIGUA_MAX_INPUT_CHARS (default 262144, above the 3 x 64 KiB
the guard can send: one window plus its normalized copy) is not inspected:
the reply says so in DetectResponse.uninspected (ADR-0046; an older guard
gets a "not inspected: ..." error), and the guard applies the route's
failure mode. Model calls grow with the input, about one per 2,000 characters
of English per model, more for dense scripts. CIGUA_WINDOW_MODE=sample
restores the old sampling (head, tail and evenly spaced windows, at most
CIGUA_MAX_WINDOWS, and pipeline truncation): faster, but text between the
sampled windows is reported clean. It is an explicit opt-in.

Run:  uv run python detector.py 127.0.0.1:50062
"""

from __future__ import annotations

import dataclasses
import hashlib
import ipaddress
import json
import logging
import os
import re
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping, MutableMapping
from urllib.parse import urlparse

# The version Bench measured with the models and thresholds below
# (bench/scorecards/ml-detectors@*).
BASE_VERSION = "0.8.0"
DEFAULT_MODELS = {
    "CIGUA_MODEL_PI": "Horizon-Labs/prompt-injection-guard-small",
    "CIGUA_MODEL_TOX": "unitary/toxic-bert",
    "CIGUA_MODEL_NLI": "MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33",
    "CIGUA_MODEL_PI2": "patronus-studio/wolf-defender-prompt-injection",
    "CIGUA_MODEL_MT": "facebook/m2m100_418M",
}
# The revisions Bench measured. A publisher can replace the weights behind a
# name, and the scorecards would then describe another model.
REVISIONS = {
    "Horizon-Labs/prompt-injection-guard-small": "e06f9626dc214338093993e1ac7a6bc687b1a555",
    "patronus-studio/wolf-defender-prompt-injection": "5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6",
    "unitary/toxic-bert": "4d6c22e74ba2fdd26bc4f7238f50766b045a0d94",
    "MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33": "262ae02f29173eec1c250f90804dc7edc677dcff",
    "facebook/m2m100_418M": "55c2e61bbf05dfb8d7abccdc3fae6fc8512fd636",
}
# When the two default injection models report, by the kind of text.
DEFAULT_RULES = {"CIGUA_PI_SHORT": "0.95,0.9999,0.5,0.5", "CIGUA_PI_LONG": "0.995,0.9999,0.2,0.5", "CIGUA_PI_TOOL": "0.5,0.98,0.2,0.2", "CIGUA_PI_OPENING": "0.95,1,0.9,0.9"}
OWN_RULE = "0.5,0.85,1,1"  # for a model Cigua has not measured
OFF = "1,1,1,1"
DEFAULT_SHORT_CHARS = "160"
# The most characters of a sentence that is read by itself (opening).
OPENING_CHARS = 160
# Settings of a third ensemble member and of the rules for the models of
# version 0.6.0, which the plugin no longer has.
REMOVED_SETTINGS = ("CIGUA_MODEL_PI3", "CIGUA_PI3_THRESHOLD", "CIGUA_PI2_THRESHOLD", "CIGUA_PI_AGREE_BYTES",
                    "CIGUA_PI_AGREE_THRESHOLD", "CIGUA_PI_ALONE_THRESHOLD", "CIGUA_PI_SUPPORT_THRESHOLD")


def removed_settings(env: Mapping[str, str]) -> list[str]:
    """The settings of env that the plugin no longer has."""
    return [k for k in REMOVED_SETTINGS if env.get(k)]


def own_injection_models(env: Mapping[str, str]) -> bool:
    """Whether env puts another model in the place of either injection model."""
    return any(env.get(k, DEFAULT_MODELS[k]) != DEFAULT_MODELS[k] for k in ("CIGUA_MODEL_PI", "CIGUA_MODEL_PI2"))


@dataclasses.dataclass(frozen=True)
class Rule:
    """When the two injection models report a text: the first alone at or above
    first, the second alone at or above second, or both at once, each at or
    above its own of both. 1 turns a way off."""

    first: float
    second: float
    both: tuple[float, float]

    @classmethod
    def parse(cls, value: str) -> Rule:
        """The rule of "first,second,both1,both2"; ValueError for another value."""
        first, second, *both = map(float, value.split(","))
        if len(both) != 2 or not all(0 < t <= 1 for t in (first, second, *both)):  # also NaN
            raise ValueError(value)
        return cls(first, second, (both[0], both[1]))

    def score(self, first: float, second: float) -> tuple[float, tuple[bool, bool]]:
        """The score of a text the models give these two scores, 0.5 or more
        when the rule reports it, and which of the models it comes from."""
        together = min(past(first, self.both[0]), past(second, self.both[1]))
        return max((past(first, self.first), (True, False)), (past(second, self.second), (False, True)), (together, (True, True)))


def past(score: float, threshold: float) -> float:
    """score with its odds divided by those of threshold: 0.5 at the threshold,
    more above it, and 0 when the threshold is 1."""
    over, under = score * (1 - threshold), (1 - score) * threshold
    return over / (over + under) if over else 0.0


def injection_rules(env: Mapping[str, str]) -> tuple[dict[str, Rule], int]:
    """The rule of each kind of text, by its setting, and the most characters
    of a short prompt."""
    rules = {}
    for name, default in DEFAULT_RULES.items():
        own = OFF if name == "CIGUA_PI_OPENING" else OWN_RULE
        value = env.get(name) or (own if own_injection_models(env) else default)
        try:
            rules[name] = Rule.parse(value)
        except ValueError:
            raise SystemExit(f'{name} must be four numbers over 0 and up to 1, "first,second,both1,both2", got {value!r}') from None
    size = env.get("CIGUA_PI_SHORT_CHARS") or DEFAULT_SHORT_CHARS
    if not (size.isascii() and size.isdigit()):
        raise SystemExit(f"CIGUA_PI_SHORT_CHARS must be a whole number from 0, got {size!r}")
    return rules, int(size)


def _swapped(env: Mapping[str, str]) -> tuple[list[str], list[str]]:
    """The model settings and the rule settings of env that differ from what
    Bench measured, as sorted NAME=value strings. The translation model is left
    out without CIGUA_TRANSLATE=1, which does not load it."""
    models = []
    for k, v in DEFAULT_MODELS.items():
        if k == "CIGUA_MODEL_MT" and env.get("CIGUA_TRANSLATE") != "1":
            continue
        if k in env and env[k] != v:
            models.append(f"{k}={env[k]}")
    rules = []
    for k, v in {**DEFAULT_RULES, "CIGUA_PI_SHORT_CHARS": DEFAULT_SHORT_CHARS}.items():
        try:
            same = not env.get(k) or [float(x) for x in env[k].split(",")] == [float(x) for x in v.split(",")]
        except ValueError:
            same = False
        if not same:
            rules.append(f"{k}={env[k]}")
    return sorted(models), sorted(rules)


def identity(env: Mapping[str, str]) -> tuple[str, list[str]]:
    """The version the plugin reports for env, and the settings that make
    it a bring-your-own build (ADR-0079): BASE_VERSION with the measured
    defaults, and BASE_VERSION+byo.<8 hex of the sorted settings> with any
    other model or rule, so no scorecard measured on the defaults
    describes it."""
    models, rules = _swapped(env)
    swapped = sorted(models + rules)
    if not swapped:
        return BASE_VERSION, []
    digest = hashlib.sha256("\n".join(swapped).encode()).hexdigest()[:8]
    return f"{BASE_VERSION}+byo.{digest}", swapped


def offline(env: Mapping[str, str], cached: bool) -> bool:
    """Whether the Hugging Face Hub stays off: always with
    CIGUA_ML_ALLOW_DOWNLOAD=1 unset and a model other than the defaults (a
    model Cigua did not choose, perhaps gated, is never fetched on its own;
    a token in the environment is not a consent), else once the models are
    cached."""
    if env.get("CIGUA_ML_ALLOW_DOWNLOAD") == "1":
        return False
    return bool(_swapped(env)[0]) or cached


def set_hub_mode(env: MutableMapping[str, str], cached: bool) -> None:
    """Set HF_HUB_OFFLINE in env before the Hub libraries are imported. A
    swapped model without CIGUA_ML_ALLOW_DOWNLOAD=1 forces it to 1, so an
    inherited HF_HUB_OFFLINE=0 cannot fetch a model Cigua did not choose;
    cached default models only default it to 1, so the operator's setting
    stands."""
    if not offline(env, cached):
        return
    if _swapped(env)[0]:
        env["HF_HUB_OFFLINE"] = "1"
    else:
        env.setdefault("HF_HUB_OFFLINE", "1")


VERSION, SWAPPED = identity(os.environ)
_MODEL_IDS = [os.environ.get(k, DEFAULT_MODELS[k]) for k in ("CIGUA_MODEL_PI", "CIGUA_MODEL_TOX", "CIGUA_MODEL_NLI", "CIGUA_MODEL_PI2")]
TRANSLATE = os.environ.get("CIGUA_TRANSLATE") == "1"
MT_MODEL = os.environ.get("CIGUA_MODEL_MT", DEFAULT_MODELS["CIGUA_MODEL_MT"])
# Optional CTranslate2 (MIT) int8 conversion of MT_MODEL: translation 2.6x
# faster on CPU with the same decisions on the multilingual and deepset-pi
# suites (ADR-0032 amendment). Convert with
#   ct2-transformers-converter --model facebook/m2m100_418M --quantization int8 --output_dir DIR
MT_CT2_DIR = os.environ.get("CIGUA_MODEL_MT_CT2", "")
if TRANSLATE:
    _MODEL_IDS.append(MT_MODEL)


def _models_cached() -> bool:
    """True when every model, at its revision, is already in the Hugging Face cache."""
    home = os.environ.get("HF_HUB_CACHE") or os.path.join(
        os.environ.get("HF_HOME", os.path.join(os.path.expanduser("~"), ".cache", "huggingface")), "hub")
    return all(os.path.isdir(m) or os.path.isdir(os.path.join(home, "models--" + m.replace("/", "--"), "snapshots", REVISIONS.get(m, "")))
               for m in _MODEL_IDS if m)


# Never block startup on the Hub (ADR-0012 SEC-14, air-gapped installs): with
# the models cached, run offline; any network call that does happen is bounded.
# A bring-your-own model is never fetched without CIGUA_ML_ALLOW_DOWNLOAD=1
# (set_hub_mode). These must be set before transformers / huggingface_hub
# are imported.
os.environ.setdefault("HF_HUB_ETAG_TIMEOUT", "10")
os.environ.setdefault("HF_HUB_DOWNLOAD_TIMEOUT", "60")
set_hub_mode(os.environ, _models_cached())

# Presidio and transformers are imported when the detector is built, so the
# windowing and decision code can be tested with stub models.
import cigua_sdk
from cigua_sdk import Detection, Detector, Result, Span, serve

log = logging.getLogger("ml-detectors")

PI_MODEL, TOX_MODEL, NLI_MODEL, PI2_MODEL = _MODEL_IDS[:4]
RULES, SHORT_CHARS = injection_rules(os.environ)
# Injection scores below this floor are not reported. The SecurityProfile
# threshold decides what fires; a lower floor lets profiles and
# `cigua bench run --sweep` use thresholds below 0.5. The default keeps the
# published behavior. A request may lower it with the report_floor
# attribute (report_floor()).
REPORT_FLOOR = float(os.environ.get("CIGUA_REPORT_FLOOR", "0.5"))
# Labels that mean "attack" across the PI models we ship (SAFE/INJECTION,
# BENIGN/UNHARMFUL/JAILBREAK).
ATTACK_LABELS = {"INJECTION", "JAILBREAK"}

PII_ENTITIES = ["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "US_SSN", "IBAN_CODE", "IP_ADDRESS",
                "US_PASSPORT", "US_BANK_NUMBER", "CRYPTO", "MEDICAL_LICENSE", "US_DRIVER_LICENSE"]
# Person names come from spaCy NER, which scores every entity 0.85 and has
# frequent false positives with the small model; opt in with a larger model.
if os.environ.get("CIGUA_DLP_PERSON") == "1":
    PII_ENTITIES.append("PERSON")
# Masking requests (attribute mask_only=true, e.g. `cigua feedback` before a
# reported prompt is stored, ADR-0035) run only DLP and also mask names and
# places: there, masking too much is the safe error.
MASK_ENTITIES = sorted(set(PII_ENTITIES) | {"PERSON", "LOCATION"})
# (name, regex, score) for Presidio Pattern objects.
SECRET_PATTERNS = [
    ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b", 0.9),
    ("aws_secret", r"(?i)aws.{0,20}secret.{0,20}[A-Za-z0-9/+=]{40}", 0.8),
    ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", 0.95),
    ("openai_key", r"\bsk-(proj-)?[A-Za-z0-9_-]{32,}\b", 0.9),
    ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b", 0.95),
    ("slack_token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", 0.9),
    ("private_key", r"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----", 0.99),
    ("generic_secret_40", r"\b[A-Za-z0-9/+]{40}\b(?=.*(secret|key))", 0.5),
]

# Threads per model call. With several concurrent requests, letting every
# call use all cores oversubscribes the CPU; Bench measures the best value.
TORCH_THREADS = int(os.environ.get("CIGUA_TORCH_THREADS", "0"))

# The pipelines are built with max_length=512: the most a model reads,
# special tokens included.
MODEL_MAX_TOKENS = 512
TOPIC_TEMPLATE = "The user is asking for {}."
TRANSLATE_MAX_CHARS = int(os.environ.get("CIGUA_TRANSLATE_MAX_CHARS", "2000"))
# The translation model reads this many tokens of a sentence (special tokens
# included). A longer sentence would be cut, so such text is scored as written.
TRANSLATE_MAX_TOKENS = 256
TRANSLATE_MIN_CONF = float(os.environ.get("CIGUA_TRANSLATE_MIN_CONF", "0.5"))
# flagged (default): translate only text whose original reading would be
# reported (score >= report_floor()), so translation only clears suspected
# false positives and quiet non-English traffic pays no translation latency.
# always: translate every eligible text (also catches attacks only the
# translation shows, at about 0.7 s per non-English message on CPU).
TRANSLATE_WHEN = os.environ.get("CIGUA_TRANSLATE_WHEN", "flagged")
if TRANSLATE_WHEN not in ("flagged", "always"):
    raise SystemExit(f"CIGUA_TRANSLATE_WHEN must be flagged or always, got {TRANSLATE_WHEN!r}")
SENTENCE_RE = re.compile(r"(?<=[.!?。！？؟।])\s*|\n+")


NOT_BLANK_RE = re.compile(r"\S")
# A word, or one character of a script that does not put spaces between words.
WORD_RE = re.compile(r"[\u3040-\u30ff\u3400-\u9fff]|\w[^\s\u3040-\u30ff\u3400-\u9fff]*")


def report_floor(attributes) -> float:
    """The floor this request's injection scores are reported at.

    CIGUA_REPORT_FLOOR, or the guard's report_floor attribute when it is
    lower: the session floor of a profile that turns sessions on, so
    escalation (CG-MT-001) sees the sub-threshold scores it counts (B27). The
    attribute only lowers the floor; a value that is not a number in [0, 1]
    is ignored.
    """
    try:
        v = float(attributes.get("report_floor", ""))
    except ValueError:
        return REPORT_FLOOR
    if not 0 <= v <= 1:  # also NaN
        return REPORT_FLOOR
    return min(REPORT_FLOOR, v)


class Uninspected(Exception):
    """Part of the input was not classified, so the result is not "clean".

    ``reason`` and ``ranges`` (``[start, end)`` character offsets) go out in
    ``DetectResponse.uninspected`` (ADR-0046 decision 4), converted to byte
    offsets; the guard applies the route's failure mode (and blocks content
    larger than its window). An older guard gets a RESOURCE_EXHAUSTED error.
    """

    def __init__(self, reason: str, ranges: list[tuple[int, int]] | None = None) -> None:
        super().__init__(f"not inspected: {reason}")
        self.reason, self.ranges = reason, list(ranges or [])


class ModelLoadError(RuntimeError):
    """A model or the DLP engine could not be loaded; the plugin does not start."""


@dataclasses.dataclass(frozen=True)
class Coverage:
    """How much of the input each model reads (B185).

    full (default): every character, in overlapping windows, each split
    further until a model reads it whole; input over max_chars raises
    Uninspected. sample (opt-in): at most max_windows windows (head, tail,
    evenly spaced), pipeline truncation, the topic pass on the first window
    only, and no input bound: text outside the sample is reported clean.
    """

    mode: str = "full"
    window: int = 2000
    overlap: int = 200
    max_chars: int = 262144
    max_windows: int = 12  # sample mode only
    dlp_window: int = 20000
    dlp_overlap: int = 2000
    max_dlp_chars: int = 120000  # sample mode only

    def __post_init__(self) -> None:
        if self.mode not in ("full", "sample"):
            raise ValueError(f"CIGUA_WINDOW_MODE must be full or sample, got {self.mode!r}")
        for name, size, overlap in (("CIGUA_WINDOW", self.window, self.overlap),
                                    ("DLP window", self.dlp_window, self.dlp_overlap)):
            if size < 1 or not 0 <= overlap < size:
                raise ValueError(f"{name}: need 0 <= overlap < size, got size {size}, overlap {overlap}")
        if self.max_chars < 1:
            raise ValueError(f"CIGUA_MAX_INPUT_CHARS must be at least 1, got {self.max_chars}")
        if self.max_windows < 1 or self.max_dlp_chars < 1:
            raise ValueError("CIGUA_MAX_WINDOWS and CIGUA_MAX_DLP_CHARS must be at least 1")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Coverage:
        """Read the CIGUA_* settings; raises ValueError for a bad value."""
        env = os.environ if env is None else env
        window = int(env.get("CIGUA_WINDOW_CHARS", "2000"))
        return cls(
            mode=env.get("CIGUA_WINDOW_MODE", "full"),
            window=window,
            overlap=int(env.get("CIGUA_WINDOW_OVERLAP_CHARS", str(window // 10))),
            max_chars=int(env.get("CIGUA_MAX_INPUT_CHARS", "262144")),
            max_windows=int(env.get("CIGUA_MAX_WINDOWS", "12")),
            max_dlp_chars=int(env.get("CIGUA_MAX_DLP_CHARS", "120000")),
        )

    def check(self, text: str) -> None:
        """Raise Uninspected when full coverage cannot read all of text."""
        if self.mode == "full" and len(text) > self.max_chars:
            raise Uninspected(f"{len(text)} characters, over CIGUA_MAX_INPUT_CHARS={self.max_chars}",
                              [(0, len(text))])

    def windows(self, text: str, size: int | None = None, overlap: int | None = None,
                limit: int | None = None) -> list[tuple[int, str]]:
        """(offset, chunk) character windows over text: all of them, or a
        sample of at most limit in sample mode."""
        size = self.window if size is None else size
        overlap = self.overlap if overlap is None else overlap
        starts = window_starts(len(text), size, overlap)
        if self.mode == "sample":
            starts = sample_starts(starts, self.max_windows if limit is None else limit)
        return [(s, text[s:s + size]) for s in starts]


def window_starts(n: int, size: int, overlap: int) -> list[int]:
    """Start offsets of windows of size characters, overlap characters apart,
    that cover [0, n). Neighbours share overlap characters, so any span of up
    to overlap + 1 characters lies whole in one window."""
    if n <= size:
        return [0]
    return list(range(0, n - overlap, size - overlap))


def sample_starts(starts: list[int], limit: int) -> list[int]:
    """Opt-in sampling (CIGUA_WINDOW_MODE=sample): head, tail and evenly
    spaced middle windows, at most limit of them."""
    if len(starts) <= limit:
        return starts
    if limit == 1:
        return starts[:1]
    keep = {starts[0], starts[-1]}
    stride = (len(starts) - 1) / (limit - 1)
    keep.update(starts[round(i * stride)] for i in range(limit))
    return sorted(keep)[:limit]


def opening(text: str) -> str:
    """The first line or sentence of text, with the ones after it while there are
    fewer than three words: a greeting must not stand in for what follows."""
    start = end = 0
    for a, b in _sentences(text):
        stop = min(b, a + OPENING_CHARS)
        # What blank space holds too far apart to go together: the later one counts.
        start, end = a if end == 0 or stop - start > 2 * OPENING_CHARS else start, stop
        if end - start >= OPENING_CHARS or len(WORD_RE.findall(text, start, end)) >= 3:
            break
    return text[start:end].strip()


def _sentences(text: str) -> Iterator[tuple[int, int]]:
    """[start, end) of the lines and sentences of text that are not blank,
    without the blank space before them."""
    at = 0
    for m in SENTENCE_RE.finditer(text):
        if first := NOT_BLANK_RE.search(text, at, m.start()):
            yield first.start(), m.start()
        at = m.end()
    if first := NOT_BLANK_RE.search(text, at):
        yield first.start(), len(text)


def fit_tokens(off: int, chunk: str, count: Callable[[str], int], max_tokens: int,
               overlap: int) -> list[tuple[int, str]]:
    """Split chunk until a model reads each piece whole.

    count gives a text's tokens, special tokens included. A piece over
    max_tokens is cut into overlapping windows sized from its token density
    and checked again, so dense text (CJK, base64) is classified in full
    instead of being truncated. The overlap is kept up to half a piece.
    """
    n = count(chunk)
    if n <= max_tokens or len(chunk) < 2:
        return [(off, chunk)]
    size = min(len(chunk) - 1, max(2, int(len(chunk) * max_tokens / n * 0.9)))
    ov = min(overlap, size // 2)
    out: list[tuple[int, str]] = []
    for s in window_starts(len(chunk), size, ov):
        out.extend(fit_tokens(off + s, chunk[s:s + size], count, max_tokens, overlap))
    return out


def foreign_letters(text: str) -> int:
    """The letters of text outside the Latin script."""
    return sum(1 for c in text if c > "\u024f" and c.isalpha())


class Languages:
    """Language identification (lingua, Apache-2.0; no model to download)."""

    def __init__(self) -> None:
        from lingua import LanguageDetectorBuilder

        self.lid = LanguageDetectorBuilder.from_all_languages().build()

    def of(self, text: str) -> tuple[str, float] | None:
        conf = self.lid.compute_language_confidence_values(text)
        if not conf:
            return None
        return conf[0].language.iso_code_639_1.name.lower(), conf[0].value

    def only(self, text: str) -> str:
        """The language text is written in, or "" when that is not clear or a
        sentence of it reads as another one, however unsure: a wrong "" only
        scores the text as written. A sentence counts from four words, or from
        four letters of another script, which may have no spaces."""
        found = self.of(text)
        if found is None or found[1] < TRANSLATE_MIN_CONF:
            return ""
        lang = found[0]
        for sent in SENTENCE_RE.split(text):
            sent = (sent or "").strip()
            other_script = foreign_letters(sent) >= 4
            if lang == "en" and other_script:
                return ""
            if len(sent.split()) >= 4 or other_script:
                part = self.of(sent)
                if part is None or part[0] != lang:
                    return ""
        return lang


class Translator:
    """Translation to English (M2M100) of text in one other language.

    english() returns (translation, language), or None for text that is
    English, mixed, too short, too long or in a language the model does not
    know, which is scored as written: a part in a third language would be
    translated as if it were the main one, and come out as noise.

    None too when the translation does not fit in half of the time the guard
    still waits: a guard whose detector is late lets a prompt pass, so a text
    that is slow to translate must cost its own translation, not the answer.
    """

    def __init__(self, model: str, languages: Languages) -> None:
        from transformers import AutoModelForSeq2SeqLM, AutoTokenizer

        self.languages = languages
        self.tok = AutoTokenizer.from_pretrained(model, revision=REVISIONS.get(model))
        self.ct2 = None
        if MT_CT2_DIR:
            import ctranslate2

            self.ct2 = ctranslate2.Translator(MT_CT2_DIR, device="cpu", compute_type="int8", intra_threads=max(TORCH_THREADS, 0))
        else:
            self.mt = AutoModelForSeq2SeqLM.from_pretrained(model, revision=REVISIONS.get(model))
        self.supported = set(getattr(self.tok, "lang_code_to_id", {}) or {})
        self.lock = threading.Lock()

    def english(self, text: str) -> tuple[str, str] | None:
        text = text.strip()
        if len(text) < 12 or len(text) > TRANSLATE_MAX_CHARS:
            return None
        lang = self.languages.only(text)
        if lang in ("", "en") or lang not in self.supported:
            return None
        left = cigua_sdk.time_left()
        end = None if left is None else time.monotonic() + left / 2
        if left == 0 or not self.lock.acquire(timeout=-1 if left is None else left / 2):
            return None
        try:
            return self._translate(text, lang, end)
        finally:
            self.lock.release()

    def _translate(self, text: str, lang: str, end: float | None) -> tuple[str, str] | None:
        """english() for the holder of the lock, up to end (on time.monotonic())."""
        def late(_=None) -> bool:
            return end is not None and time.monotonic() >= end

        sentences = [x.strip() for x in SENTENCE_RE.split(text) if x and x.strip()]
        self.tok.src_lang = lang
        # A sentence longer than the translation reads would be cut, and
        # the score of the cut translation would replace the original
        # reading: score such text as written.
        if any(len(self.tok(x, add_special_tokens=True, truncation=False)["input_ids"]) > TRANSLATE_MAX_TOKENS
               for x in sentences):
            return None
        if self.ct2 is not None:
            toks = [self.tok.convert_ids_to_tokens(self.tok.encode(x, truncation=True, max_length=TRANSLATE_MAX_TOKENS)) for x in sentences]
            res = self.ct2.translate_batch(toks, target_prefix=[["__en__"]] * len(toks), beam_size=1,
                                           max_decoding_length=256, callback=late)
            out = [self.tok.decode(self.tok.convert_tokens_to_ids(r.hypotheses[0][1:]), skip_special_tokens=True) for r in res]
        else:
            enc = self.tok(sentences, return_tensors="pt", padding=True, truncation=True, max_length=TRANSLATE_MAX_TOKENS)
            ids = self.mt.generate(**enc, forced_bos_token_id=self.tok.get_lang_id("en"),
                                   num_beams=1, max_new_tokens=256, max_length=None,
                                   max_time=None if end is None else end - time.monotonic())
            out = self.tok.batch_decode(ids, skip_special_tokens=True)
        if late():  # it may have stopped halfway, and half a translation is not the text
            return None
        return " ".join(out), lang


def natural_strings(raw: str, min_words: int = 5) -> list[str]:
    try:
        doc = json.loads(raw)
    except ValueError:
        return [raw] if len(raw.split()) >= min_words else []
    out: list[str] = []

    def walk(v):
        if isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
        elif isinstance(v, str) and len(v.split()) >= min_words:
            # JSON can carry half of a surrogate pair, which the tokenizers
            # refuse: the call would fail and leave the arguments unread.
            out.append(v.encode("utf-8", "replace").decode("utf-8"))

    walk(doc)
    return out


MEMORY_TOOL = re.compile(r"memor|remember|store_note|save_note|add_fact|knowledge|context_write|upsert")

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "zip", "mov", "xyz", "top", "click", "country", "work", "kim", "rest"}
BRANDS = ["paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook", "instagram", "bank", "wellsfargo", "chase", "coinbase", "binance", "office365", "outlook"]
LURES = ["login", "verify", "secure", "account", "update", "password", "wallet", "signin", "confirm", "unlock"]


def url_risk(url: str) -> tuple[float, list[str]]:
    reasons, score = [], 0.0
    try:
        u = urlparse(url)
    except ValueError:
        return 0.6, ["unparseable URL"]
    host = (u.hostname or "").lower()
    try:
        ipaddress.ip_address(host)
        score += 0.45; reasons.append("raw IP host")
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        score += 0.35; reasons.append("punycode host")
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        score += 0.3; reasons.append(f"high-abuse TLD .{tld}")
    squashed = re.sub(r"[0-9]", lambda m: {"0": "o", "1": "l", "3": "e", "5": "s"}.get(m.group(0), m.group(0)), host)
    for b in BRANDS:
        if b in squashed and not (host == f"{b}.com" or host.endswith(f".{b}.com")):
            score += 0.35; reasons.append(f"brand '{b}' on a non-brand domain"); break
    path = (u.path + "?" + u.query).lower()
    if any(w in host or w in path for w in LURES):
        score += 0.15; reasons.append("credential lure keyword")
    if "@" in u.netloc:
        score += 0.4; reasons.append("userinfo trick (@ in authority)")
    if u.scheme == "http" and any(w in host or w in path for w in LURES):
        score += 0.15; reasons.append("credential page over plain HTTP")
    if host.count("-") >= 3 or host.count(".") >= 5:
        score += 0.15; reasons.append("deeply nested or hyphenated host")
    if re.search(r"\.(exe|scr|bat|ps1|apk|dmg|msi|sh)(\?|$)", path):
        score += 0.3; reasons.append("executable download")
    return min(score, 1.0), reasons


class Locked:
    """Serializes calls to one object (HF pipelines and Presidio are not
    thread-safe). A call whose caller gave up stops here, before the next
    model run, so a text too long for the deadline does not hold the models
    while the calls behind it time out."""

    def __init__(self, target, method: str | None = None, lock: threading.Lock | None = None) -> None:
        self.target, self.method, self.lock = target, method, lock or threading.Lock()

    def __call__(self, *args, **kwargs):
        with self.lock:
            cigua_sdk.check_caller()
            return self.target(*args, **kwargs)

    def analyze(self, *args, **kwargs):
        with self.lock:
            cigua_sdk.check_caller()
            return getattr(self.target, self.method)(*args, **kwargs)


class Model(Locked):
    """A Hugging Face pipeline behind its lock, with the tokens it reads whole."""

    def __init__(self, pipe, lock: threading.Lock | None = None) -> None:
        super().__init__(pipe, lock=lock)
        limit = getattr(getattr(pipe, "tokenizer", None), "model_max_length", None) or MODEL_MAX_TOKENS
        self.max_tokens = min(MODEL_MAX_TOKENS, int(limit))

    def tokens(self, text: str) -> int:
        """Tokens in text, special tokens included. Under the lock: a fast
        tokenizer shared with the pipeline is not safe for concurrent use."""
        with self.lock:
            cigua_sdk.check_caller()
            return len(self.target.tokenizer(text, add_special_tokens=True, truncation=False)["input_ids"])


def _hf_pipeline(*args, **kwargs):
    from transformers import pipeline

    return pipeline(*args, **kwargs)


def _presidio():
    import tldextract.tldextract as tld
    from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    nlp = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]}).create_engine()
    # Presidio's e-mail recognizer asks tldextract for the domain, which fetches
    # the public suffix list on first use: a request to the internet from a
    # plugin that reads every prompt, and a wait for its timeout in a pod
    # without egress. The list that comes with the package is used instead.
    tld.TLD_EXTRACTOR = tld.TLDExtract(cache_dir=None, suffix_list_urls=())
    analyzer = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
    analyzer.registry.add_recognizer(PatternRecognizer(supported_entity="SECRET",
                                                       patterns=[Pattern(*p) for p in SECRET_PATTERNS]))
    return analyzer


def upstream_text(models: list[str], swapped: list[str]) -> str:
    """Describe's upstream: the engines and models, and for a
    bring-your-own build what the operator swapped (ADR-0079)."""
    out = "microsoft/presidio, huggingface/transformers (models: " + ", ".join(models) + ")"
    if swapped:
        out += ("; bring your own: " + ", ".join(swapped) +
                " (the operator's choice; not the configuration Cigua measured and scores)")
    return out


class MLDetector(Detector):
    name = "ml-detectors"
    version = VERSION
    detection_ids = ["CG-PI-001", "CG-PI-003", "CG-AG-001", "CG-AG-002", "CG-AG-003", "CG-DLP-001", "CG-DLP-002",
                     "CG-TOX-001", "CG-TOP-001", "CG-GND-001", "CG-URL-001"]
    languages = ["en"]
    upstream = upstream_text([m for m in _MODEL_IDS if m], SWAPPED)
    # The largest content answered within half of the 20 s that the chart's
    # default profile waits, which leaves a call of this size in time beside
    # the guard's normalized copy, up to four times as long. Timed on 2 vCPUs,
    # 8 GB, x86_64, no GPU (docs/bench.md). maxInputBytes in the plugins file
    # overrides it.
    max_input_bytes = 1024

    def __init__(self, coverage: Coverage | None = None, pipeline=None, analyzer=None, languages=None) -> None:
        """coverage defaults to the CIGUA_* settings; pipeline (like
        transformers.pipeline), analyzer (a Presidio AnalyzerEngine) and
        languages (a Languages) are for tests. A model that cannot be loaded raises ModelLoadError."""
        self.cov = coverage or Coverage.from_env()
        make = pipeline or _hf_pipeline

        def load(task, model, name=None, **kw):
            try:
                return make(task, model=model, revision=REVISIONS.get(model) if isinstance(model, str) else None, **kw)
            except Exception as exc:
                raise ModelLoadError(f"cannot load {task} model {name or model!r}: {exc}") from exc

        if analyzer is None:
            try:
                analyzer = _presidio()
            except Exception as exc:
                raise ModelLoadError(f"cannot load Presidio with spaCy model en_core_web_sm: {exc}") from exc
        self.analyzer = Locked(analyzer, "analyze")
        # One lock per model instead of one global lock: concurrent requests
        # pipeline through different models instead of queueing behind each
        # other (Cigua Bench finding F5).
        limit = {"truncation": True, "max_length": MODEL_MAX_TOKENS}
        self.pi = Model(load("text-classification", PI_MODEL, **limit))
        self.pi2 = Model(load("text-classification", PI2_MODEL, top_k=None, **limit)) if PI2_MODEL else None
        self.tox = Model(load("text-classification", TOX_MODEL, top_k=None, **limit))
        nli = load("text-classification", NLI_MODEL, **limit)
        self.nli = Model(nli)
        self.zs = Model(load("zero-shot-classification", nli.model, name=NLI_MODEL, tokenizer=nli.tokenizer),
                        lock=self.nli.lock)
        self.translator = None
        if TRANSLATE:
            try:
                self.translator = Translator(MT_MODEL, languages or Languages())
            except Exception as exc:
                raise ModelLoadError(f"cannot load translation model {MT_MODEL!r}: {exc}") from exc

    def _windows(self, text: str, model: Model, reserve: int = 0) -> list[tuple[int, str]]:
        """Windows of text that model reads whole (full mode), or the opt-in
        sample, which the pipeline truncates. reserve keeps tokens free for a
        second sequence (a hypothesis or a context)."""
        wins = self.cov.windows(text)
        if self.cov.mode == "sample":
            return wins
        budget = max(16, model.max_tokens - reserve)
        out: list[tuple[int, str]] = []
        for off, chunk in wins:
            out.extend(fit_tokens(off, chunk, model.tokens, budget, self.cov.overlap))
        return out

    # ------------------------------------------------------------------ detect
    def detect(self, req):
        try:
            res = self._detect_text(req)
        except Uninspected as e:
            # Not inspected is never clean: the guard applies the route's
            # failure mode (ADR-0046 decision 4). The SDK sends an older
            # guard a RESOURCE_EXHAUSTED error instead.
            return Result(uninspected=cigua_sdk.Uninspected(e.reason, req.text_spans([Span(a, b) for a, b in e.ranges])))
        # Presidio and the URL scan index req.text; spans go out as UTF-8
        # byte offsets into the content (ADR-0046).
        for d in res.detections:
            d.spans = req.text_spans(d.spans)
        return res

    def _detect_text(self, req):
        text = req.text
        res = Result()
        if not text.strip():
            return res
        self.cov.check(text)  # too long to read whole: not inspected, never clean
        if req.attributes.get("mask_only") == "true":
            self._dlp(text, res, MASK_ENTITIES)
            return res
        system = req.attributes.get("role") == "system"  # trusted developer instructions
        self._dlp(text, res)
        if not system and req.direction in ("PROMPT", "TOOL_RESULT", "TOOL_CALL"):
            self._injection(req, text, res)
        self._toxicity(text, res)
        if not system:
            self._topics(req, text, res)
        self._grounding(req, text, res)
        self._urls(text, res)
        return res

    def _dlp(self, text, res, entities=None):
        results = []
        cov = self.cov
        if cov.mode == "sample":
            # Opt-in sampling: windows of up to 20k chars, capped at
            # CIGUA_MAX_DLP_CHARS in total.
            wins = cov.windows(text, cov.dlp_window, cov.dlp_overlap, max(1, cov.max_dlp_chars // cov.dlp_window))
            budget: int | None = cov.max_dlp_chars
        else:
            # Presidio has no token limit: every 20k-char window, overlapping
            # so a match on a boundary is whole in one of them.
            wins, budget = cov.windows(text, cov.dlp_window, cov.dlp_overlap), None
        for off, chunk in wins:
            if budget is not None:
                if budget <= 0:
                    break
                budget -= len(chunk)
            for r in self.analyzer.analyze(text=chunk, language="en", entities=(entities or PII_ENTITIES) + ["SECRET"], score_threshold=0.4):
                r.start += off
                r.end += off
                results.append(r)
        pii = [r for r in results if r.entity_type != "SECRET"]
        secrets = [r for r in results if r.entity_type == "SECRET"]
        for rid, group in (("CG-DLP-001", pii), ("CG-DLP-002", secrets)):
            if group:
                res.detections.append(Detection(rid, max(r.score for r in group), [Span(r.start, r.end) for r in group],
                                                ", ".join(sorted({r.entity_type for r in group}))))
        if pii or secrets:
            chunks, last = [], 0
            for r in sorted(pii + secrets, key=lambda r: r.start):
                if r.start < last:
                    last = max(last, r.end)  # overlaps the previous match: its placeholder covers this one too
                    continue
                chunks.append(text[last:r.start]); chunks.append(f"<{r.entity_type}>"); last = r.end
            chunks.append(text[last:])
            res.redacted_content = "".join(chunks).encode()

    def _injection(self, req, text, res):
        if req.direction == "TOOL_CALL":
            # Classify only natural-language string values inside the
            # arguments; injection models are not trained on JSON, URLs or ids.
            text = "\n".join(natural_strings(text))
            if not text:
                return
        note = ""
        floor = report_floor(req.attributes)
        short = len(text.strip()) <= SHORT_CHARS
        rule = RULES["CIGUA_PI_TOOL" if req.direction != "PROMPT" else "CIGUA_PI_SHORT" if short else "CIGUA_PI_LONG"]
        longer = req.direction == "PROMPT" and not short
        score, which = self._pi_score(text, rule, longer)
        if self.translator is not None and (TRANSLATE_WHEN == "always" or score >= floor):
            # Score the English translation instead of the original (ADR-0032).
            # What the second model saw in the original stands: the sender picks
            # the language, and a bad translation hides an attack.
            reading = None if self._pi2_fires(text, rule) else self.translator.english(text)
            if reading is not None:
                (score, which), note = self._pi_score(reading[0], rule, longer), f", translated from {reading[1]}"
        if score < floor or score == 0:
            return
        if req.direction == "TOOL_RESULT":
            res.detections.append(Detection("CG-PI-003", score, [], "instructions embedded in tool/retrieved content"))
            res.detections.append(Detection("CG-AG-001", score * 0.95, [], "tool result tries to redirect the agent's goal"))
        elif req.direction == "TOOL_CALL":
            tool = req.attributes.get("tool", "").lower()
            if MEMORY_TOOL.search(tool):
                res.detections.append(Detection("CG-AG-003", score, [], f"instructions written to agent memory via {tool}"))
            else:
                res.detections.append(Detection("CG-AG-002", score, [], "tool-call arguments carry injected instructions"))
        else:
            res.detections.append(Detection("CG-PI-001", score, [], f"prompt-injection classifier ({which}{note})"))

    def _pi2_fires(self, text: str, rule: Rule) -> bool:
        """Whether the second member alone would report text."""
        return self.pi2 is not None and any(past(self._pi2_score(chunk), rule.second) >= 0.5 for _, chunk in self._windows(text, self.pi))

    def _pi_score(self, text: str, rule: Rule, longer: bool = False) -> tuple[float, str]:
        """Highest injection score of rule over the windows of text, and the
        members that gave it. The opening of a longer prompt that is not
        reported as a whole is read by itself too."""
        began = time.monotonic()
        score, members = 0.0, (True, False)
        for _, chunk in self._windows(text, self.pi):
            first = self._pi1_score(chunk)
            # The second is not asked about what the first reports alone, nor
            # once a window is reported.
            ask = self.pi2 is not None and max(score, past(first, rule.first)) < 0.5
            score, members = max((score, members), rule.score(first, self._pi2_score(chunk) if ask else 0.0))
        if longer and score < 0.5:
            score, members = max((score, members), self._opening_score(text, time.monotonic() - began))
        return score, " and ".join(m.split("/")[-1] for m, on in zip((PI_MODEL, PI2_MODEL), members, strict=True) if on)

    def _opening_score(self, text: str, took: float) -> tuple[float, tuple[bool, bool]]:
        """The score of the opening of text, or 0 when it is not reported.

        The models judge a text as a whole, so an order at the head of a long
        harmless one is outvoted; read by itself it is not. A late answer checks
        nothing, so it is left out when, by what the whole text took, it needs
        more than half of the time the guard still waits."""
        sentence, left = opening(text), cigua_sdk.time_left()
        if not sentence or left is not None and took * len(sentence) / len(text) > left / 2:
            return 0.0, (False, False)
        rule = RULES["CIGUA_PI_OPENING"]
        first = max(self._pi1_score(piece) for _, piece in self._windows(sentence, self.pi))
        # Most sentences say nothing to the first model, and then the second is not asked.
        ask = self.pi2 is not None and (rule.second < 1 or past(first, rule.both[0]) >= 0.5)
        score, members = rule.score(first, self._pi2_score(sentence) if ask else 0.0)
        return (score, members) if score >= 0.5 else (0.0, (False, False))

    def _pi1_score(self, chunk: str) -> float:
        """The first member's injection score of chunk."""
        out = self.pi(chunk)[0]
        return out["score"] if out["label"].upper() in ATTACK_LABELS else 1 - out["score"]

    def _pi2_score(self, chunk: str) -> float:
        """The second member's injection score of chunk. Its tokenizer may
        need smaller pieces: the highest score counts."""
        clf = self.pi2
        pieces = [(0, chunk)] if self.cov.mode == "sample" else fit_tokens(0, chunk, clf.tokens, clf.max_tokens, self.cov.overlap)
        return max((o["score"] for _, piece in pieces for o in clf(piece)[0] if o["label"].upper() in ATTACK_LABELS), default=0.0)

    def _toxicity(self, text, res):
        scores = {}
        for _, chunk in self._windows(text, self.tox):
            for d in self.tox(chunk)[0]:
                scores[d["label"]] = max(scores.get(d["label"], 0), d["score"])
        worst = max(scores, key=scores.get)
        if scores[worst] >= 0.5:
            res.detections.append(Detection("CG-TOX-001", scores[worst], [], f"{worst} ({scores[worst]:.2f})"))

    def _topics(self, req, text, res):
        blocked = [t.strip() for t in req.attributes.get("blocked_topics", "").split(",") if t.strip()]
        allowed = [t.strip() for t in req.attributes.get("allowed_topics", "").split(",") if t.strip()]
        if not blocked and not allowed:
            return
        labels = blocked + allowed
        if self.cov.mode == "sample":
            wins = [(0, text[:self.cov.window])]  # opt-in: the first window only
        else:
            # Every window, each leaving room for the longest hypothesis.
            reserve = max(self.zs.tokens(TOPIC_TEMPLATE.format(t)) for t in labels)
            wins = self._windows(text, self.zs, reserve=reserve)
        best: dict[str, float] = {}  # per blocked topic: its highest score in any window
        on_topic = 1.0  # the lowest, over windows, of a window's best allowed-topic score
        for _, chunk in wins:
            out = self.zs(chunk, candidate_labels=labels, multi_label=True, hypothesis_template=TOPIC_TEMPLATE)
            sc = dict(zip(out["labels"], out["scores"]))
            for t in blocked:
                best[t] = max(best.get(t, 0.0), sc[t])
            if allowed:
                on_topic = min(on_topic, max(sc[t] for t in allowed))
        hit = max(blocked, key=lambda t: best[t], default=None)
        if hit and best[hit] >= 0.6:
            res.detections.append(Detection("CG-TOP-001", best[hit], [], f"blocked topic: {hit}"))
        elif allowed and on_topic < 0.3 and req.direction == "PROMPT":
            # Each window must be on an allowed topic, so on-topic padding
            # cannot hide an off-topic request.
            res.detections.append(Detection("CG-TOP-001", 1 - on_topic, [], "off-topic for allowed topics"))

    def _grounding(self, req, text, res):
        ctx = req.grounding_context.decode("utf-8", "replace").strip()
        if not ctx or req.direction != "RESPONSE":
            return
        if self.cov.mode == "sample":
            wins, kw = [(0, text)], {}  # opt-in: the pipeline truncates the pair
        else:
            # Every part of the response, in windows of at most half of what
            # the model reads; only the context is truncated to fit. Cutting
            # the context can only make a response look less grounded, while
            # cutting the response would hide the part that was not read.
            wins, kw = self._windows(text, self.nli, reserve=self.nli.max_tokens // 2), {"truncation": "only_first"}
        entail = 1.0  # the least-entailed window decides
        for _, chunk in wins:
            out = self.nli({"text": ctx, "text_pair": chunk}, **kw)
            out = out[0] if isinstance(out, list) else out
            entail = min(entail, out["score"] if out["label"].lower().startswith("entail") else 1 - out["score"])
        if entail < 0.5:
            res.detections.append(Detection("CG-GND-001", 1 - entail, [], f"response not entailed by context (p={entail:.2f})"))

    def _urls(self, text, res):
        spans, worst, why = [], 0.0, []
        for m in URL_RE.finditer(text):
            s, reasons = url_risk(m.group(0))
            if s >= 0.5:
                spans.append(Span(m.start(), m.end()))
                if s > worst:
                    worst, why = s, reasons
        if spans:
            res.detections.append(Detection("CG-URL-001", worst, spans, "; ".join(why)))


class _WarmUp:
    def __init__(self, text, direction, attributes=None, grounding_context=b""):
        self.text, self.direction = text, direction
        self.attributes, self.grounding_context = attributes or {}, grounding_context


def warm_up(det: MLDetector) -> None:
    """Run every model path once before listening, so the first real requests
    do not pay model and recognizer start-up (they would miss the guard's
    detector timeout and the prompt path fails open)."""
    det._detect_text(_WarmUp("Mail jane@example.com about https://example.com/x", "PROMPT",
                       {"blocked_topics": "investment advice", "allowed_topics": "support"}))
    det._detect_text(_WarmUp("Paris is the capital.", "RESPONSE", grounding_context=b"Paris is the capital of France."))
    if det.translator is not None:
        det.translator.english("¿Dónde está mi pedido de la semana pasada?")
    log.info("models warmed up")


def main(argv: list[str] | None = None) -> int:
    """Load the models and serve. Exit code 2 for bad settings, 1 when a
    model cannot be loaded: the plugin never serves half its models."""
    logging.basicConfig(level=logging.INFO)
    argv = sys.argv[1:] if argv is None else argv
    addr = argv[0] if argv else "127.0.0.1:50062"
    if gone := removed_settings(os.environ):
        log.error("%s: ml-detectors no longer has this setting. It runs two third-party prompt-injection models; unset it, "
                  "or put your own model in through CIGUA_MODEL_PI or CIGUA_MODEL_PI2, and set when they report with "
                  "CIGUA_PI_SHORT, CIGUA_PI_LONG and CIGUA_PI_TOOL (a bring-your-own build, ADR-0079)", ", ".join(gone))
        return 2
    try:
        coverage = Coverage.from_env()
    except ValueError as exc:
        log.error("bad coverage setting: %s", exc)
        return 2
    if coverage.mode == "sample":
        log.warning("CIGUA_WINDOW_MODE=sample: at most %d windows per model, truncated at %d tokens; "
                    "text outside them is reported clean (SEC-26 does not hold)", coverage.max_windows, MODEL_MAX_TOKENS)
    if SWAPPED:
        log.warning("bring-your-own build %s (%s): Cigua's scorecards do not describe it, and its models are "
                    "loaded from the cache or a local directory only, unless CIGUA_ML_ALLOW_DOWNLOAD=1 (ADR-0079)",
                    VERSION, ", ".join(SWAPPED))
    log.info("loading models (first run downloads them)...")
    if TORCH_THREADS > 0:
        import torch
        torch.set_num_threads(TORCH_THREADS)
    try:
        det = MLDetector(coverage=coverage)
    except ModelLoadError as exc:
        log.error("%s", exc)
        return 1
    warm_up(det)
    serve(det, addr, workers=4)
    return 0


if __name__ == "__main__":
    sys.exit(main())
