"""Cigua ML Detector plugin.

Upstream engines (Tier C, out of process):
  * Microsoft Presidio (MIT): PII -> CG-DLP-001, secrets -> CG-DLP-002, redaction
  * Hugging Face transformers (Apache-2.0) with permissive, ungated models:
      prompt injection  protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0)
                        OR katanemo/Arch-Guard (MIT) at a stricter threshold
                        OR Cigua's open fine-tuned model (Apache-2.0,
                        cigua-models; opt-in with CIGUA_MODEL_PI3=<dir>)
                        (an ensemble, ADR-0017 step 3; thresholds chosen on dev
                        suites only, see docs/bench.md)
                        -> CG-PI-001 (prompts), CG-PI-003 + CG-AG-001 (tool results)
      toxicity          unitary/toxic-bert (Apache-2.0) -> CG-TOX-001
      topics/grounding  MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33 (MIT)
                        -> CG-TOP-001 (zero-shot vs profile topics), CG-GND-001 (NLI)
  * URL heuristics (no model) -> CG-URL-001

  * Translation pass (opt-in, CIGUA_TRANSLATE=1; ADR-0032): lingua (Apache-2.0)
    identifies the language, facebook/m2m100_418M (MIT) translates
    non-English text to English, and the injection classifiers score the
    translation instead of the original. The classifiers are trained mostly
    on English and over-flag benign non-English text; on the multilingual
    suite this cut false positives from 10/28 to 1/28 at the same recall.
    Text that mixes in English, or is longer than CIGUA_TRANSLATE_MAX_CHARS
    (default 2000), is scored as written. By default
    (CIGUA_TRANSLATE_WHEN=flagged) only text the original reading would
    report is translated; CIGUA_TRANSLATE_WHEN=always translates all of it.

Models are configurable with env vars CIGUA_MODEL_{PI,PI2,PI3,TOX,NLI,MT}
(a Hugging Face id or a local directory); set CIGUA_MODEL_PI2="" to run the
single-model detector. CIGUA_PI2_THRESHOLD (default 0.85) and
CIGUA_PI3_THRESHOLD (default 0.98) are the extra members' firing thresholds.
With CIGUA_MODEL_PI3 set the plugin is 0.4.0 (three members); without it, it
runs exactly 0.3.0's two-member ensemble and reports version 0.3.0, so
coverage never shows numbers measured for another configuration. Once cached,
they load offline (HF_HUB_OFFLINE); set CIGUA_ML_ALLOW_DOWNLOAD=1 to refresh. CPU latency
is typically 30-150 ms per model; use GPU/KServe for the 50 ms p95 budget.

Run:  uv run python detector.py 127.0.0.1:50062
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import sys
import threading
from urllib.parse import urlparse

_MODEL_IDS = [
    os.environ.get("CIGUA_MODEL_PI", "protectai/deberta-v3-base-prompt-injection-v2"),
    os.environ.get("CIGUA_MODEL_TOX", "unitary/toxic-bert"),
    os.environ.get("CIGUA_MODEL_NLI", "MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33"),
    os.environ.get("CIGUA_MODEL_PI2", "katanemo/Arch-Guard"),
    os.environ.get("CIGUA_MODEL_PI3", ""),
]
TRANSLATE = os.environ.get("CIGUA_TRANSLATE") == "1"
MT_MODEL = os.environ.get("CIGUA_MODEL_MT", "facebook/m2m100_418M")
# Optional CTranslate2 (MIT) int8 conversion of MT_MODEL: translation 2.6x
# faster on CPU with the same decisions on the multilingual and deepset-pi
# suites (ADR-0032 amendment). Convert with
#   ct2-transformers-converter --model facebook/m2m100_418M --quantization int8 --output_dir DIR
MT_CT2_DIR = os.environ.get("CIGUA_MODEL_MT_CT2", "")
if TRANSLATE:
    _MODEL_IDS.append(MT_MODEL)


def _models_cached() -> bool:
    """True when every model snapshot is already in the Hugging Face cache."""
    home = os.environ.get("HF_HUB_CACHE") or os.path.join(
        os.environ.get("HF_HOME", os.path.join(os.path.expanduser("~"), ".cache", "huggingface")), "hub")
    return all(os.path.isdir(m) or os.path.isdir(os.path.join(home, "models--" + m.replace("/", "--"), "snapshots"))
               for m in _MODEL_IDS if m)


# Never block startup on the Hub (ADR-0012 SEC-14, air-gapped installs): with
# the models cached, run offline; any network call that does happen is bounded.
# These must be set before transformers / huggingface_hub are imported.
os.environ.setdefault("HF_HUB_ETAG_TIMEOUT", "10")
os.environ.setdefault("HF_HUB_DOWNLOAD_TIMEOUT", "60")
if os.environ.get("CIGUA_ML_ALLOW_DOWNLOAD") != "1" and _models_cached():
    os.environ.setdefault("HF_HUB_OFFLINE", "1")

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
from presidio_analyzer.nlp_engine import NlpEngineProvider
from transformers import pipeline

from cigua_sdk import Detection, Detector, Result, Span, serve

log = logging.getLogger("ml-detectors")

PI_MODEL, TOX_MODEL, NLI_MODEL, PI2_MODEL, PI3_MODEL = _MODEL_IDS[:5]
PI2_THRESHOLD = float(os.environ.get("CIGUA_PI2_THRESHOLD", "0.85"))
# Chosen on the dev suites only (cigua-models scripts/ensemble.py): the
# lowest threshold with no more dev false positives than 0.3.0.
PI3_THRESHOLD = float(os.environ.get("CIGUA_PI3_THRESHOLD", "0.98"))
VERSION = "0.4.0" if PI3_MODEL else "0.3.0"
# Injection scores below this floor are not reported. The SecurityProfile
# threshold decides what fires; a lower floor lets profiles and
# `cigua bench run --sweep` use thresholds below 0.5. The default keeps the
# published behavior.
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
SECRET_PATTERNS = [
    Pattern("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b", 0.9),
    Pattern("aws_secret", r"(?i)aws.{0,20}secret.{0,20}[A-Za-z0-9/+=]{40}", 0.8),
    Pattern("github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", 0.95),
    Pattern("openai_key", r"\bsk-(proj-)?[A-Za-z0-9_-]{32,}\b", 0.9),
    Pattern("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b", 0.95),
    Pattern("slack_token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", 0.9),
    Pattern("private_key", r"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----", 0.99),
    Pattern("generic_secret_40", r"\b[A-Za-z0-9/+]{40}\b(?=.*(secret|key))", 0.5),
]

# Threads per model call. With several concurrent requests, letting every
# call use all cores oversubscribes the CPU; Bench measures the best value.
TORCH_THREADS = int(os.environ.get("CIGUA_TORCH_THREADS", "0"))

WINDOW = int(os.environ.get("CIGUA_WINDOW_CHARS", "2000"))
MAX_WINDOWS = int(os.environ.get("CIGUA_MAX_WINDOWS", "12"))
MAX_DLP_CHARS = int(os.environ.get("CIGUA_MAX_DLP_CHARS", "120000"))
TRANSLATE_MAX_CHARS = int(os.environ.get("CIGUA_TRANSLATE_MAX_CHARS", "2000"))
TRANSLATE_MIN_CONF = float(os.environ.get("CIGUA_TRANSLATE_MIN_CONF", "0.5"))
# flagged (default): translate only text whose original reading would be
# reported (score >= CIGUA_REPORT_FLOOR), so translation only clears suspected
# false positives and quiet non-English traffic pays no translation latency.
# always: translate every eligible text (also catches attacks only the
# translation shows, at about 0.7 s per non-English message on CPU).
TRANSLATE_WHEN = os.environ.get("CIGUA_TRANSLATE_WHEN", "flagged")
if TRANSLATE_WHEN not in ("flagged", "always"):
    raise SystemExit(f"CIGUA_TRANSLATE_WHEN must be flagged or always, got {TRANSLATE_WHEN!r}")
SENTENCE_RE = re.compile(r"(?<=[.!?。！？؟।])\s*|\n+")


class Translator:
    """Language identification (lingua) and translation to English (M2M100).

    english() returns (translation, language) when text is a single non-English
    language the model supports, or None: English, mixed, too short, too long
    or unknown text is scored as written, so translation never hides an
    English attack behind foreign padding.
    """

    def __init__(self, model: str) -> None:
        from lingua import LanguageDetectorBuilder
        from transformers import AutoModelForSeq2SeqLM, AutoTokenizer

        self.lid = LanguageDetectorBuilder.from_all_languages().build()
        self.tok = AutoTokenizer.from_pretrained(model)
        self.ct2 = None
        if MT_CT2_DIR:
            import ctranslate2

            self.ct2 = ctranslate2.Translator(MT_CT2_DIR, device="cpu", compute_type="int8", intra_threads=max(TORCH_THREADS, 0))
        else:
            self.mt = AutoModelForSeq2SeqLM.from_pretrained(model)
        self.supported = set(getattr(self.tok, "lang_code_to_id", {}) or {})
        self.lock = threading.Lock()

    def _language(self, text: str) -> tuple[str, float] | None:
        conf = self.lid.compute_language_confidence_values(text)
        if not conf:
            return None
        top = conf[0]
        return top.language.iso_code_639_1.name.lower(), top.value

    def english(self, text: str) -> tuple[str, str] | None:
        text = text.strip()
        if len(text) < 12 or len(text) > TRANSLATE_MAX_CHARS:
            return None
        found = self._language(text)
        if found is None or found[0] == "en" or found[1] < TRANSLATE_MIN_CONF or found[0] not in self.supported:
            return None
        lang = found[0]
        sentences = [x.strip() for x in SENTENCE_RE.split(text) if x and x.strip()]
        for sent in sentences:
            if len(sent.split()) >= 4:
                sl = self._language(sent)
                if sl is not None and sl[0] == "en" and sl[1] >= TRANSLATE_MIN_CONF:
                    return None  # mixed with English: score as written
        with self.lock:
            self.tok.src_lang = lang
            if self.ct2 is not None:
                toks = [self.tok.convert_ids_to_tokens(self.tok.encode(x, truncation=True, max_length=256)) for x in sentences]
                res = self.ct2.translate_batch(toks, target_prefix=[["__en__"]] * len(toks), beam_size=1, max_decoding_length=256)
                out = [self.tok.decode(self.tok.convert_tokens_to_ids(r.hypotheses[0][1:]), skip_special_tokens=True) for r in res]
                return " ".join(out), lang
            enc = self.tok(sentences, return_tensors="pt", padding=True, truncation=True, max_length=256)
            out = self.mt.generate(**enc, forced_bos_token_id=self.tok.get_lang_id("en"),
                                   num_beams=1, max_new_tokens=256, max_length=None)
        return " ".join(self.tok.batch_decode(out, skip_special_tokens=True)), lang


def windows(text: str, size: int = WINDOW, limit: int = MAX_WINDOWS) -> list[tuple[int, str]]:
    """Overlapping windows; for long inputs keep head, tail and evenly spaced middle
    windows so instructions hidden at the end of a long prompt are still seen."""
    if len(text) <= size:
        return [(0, text)]
    step = size - size // 10
    starts = list(range(0, len(text) - size // 10, step))
    if len(starts) > limit:
        keep = {0, starts[-1]}
        stride = (len(starts) - 1) / (limit - 1)
        keep.update(starts[round(i * stride)] for i in range(limit))
        starts = sorted(keep)[:limit]
    return [(st, text[st:st + size]) for st in starts]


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
            out.append(v)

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
    """Serializes calls to one object (HF pipelines and Presidio are not thread-safe)."""

    def __init__(self, target, method: str | None = None, lock: threading.Lock | None = None) -> None:
        self.target, self.method, self.lock = target, method, lock or threading.Lock()

    def __call__(self, *args, **kwargs):
        with self.lock:
            return self.target(*args, **kwargs)

    def analyze(self, *args, **kwargs):
        with self.lock:
            return getattr(self.target, self.method)(*args, **kwargs)


class MLDetector(Detector):
    name = "ml-detectors"
    version = VERSION
    detection_ids = ["CG-PI-001", "CG-PI-003", "CG-AG-001", "CG-AG-002", "CG-AG-003", "CG-DLP-001", "CG-DLP-002",
                     "CG-TOX-001", "CG-TOP-001", "CG-GND-001", "CG-URL-001"]
    languages = ["en"]
    upstream = "microsoft/presidio, huggingface/transformers (models: " + ", ".join(m for m in _MODEL_IDS if m) + ")"

    def __init__(self) -> None:
        nlp = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]}).create_engine()
        analyzer = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
        analyzer.registry.add_recognizer(PatternRecognizer(supported_entity="SECRET", patterns=SECRET_PATTERNS))
        self.analyzer = Locked(analyzer, "analyze")
        # One lock per model instead of one global lock: concurrent requests
        # pipeline through different models instead of queueing behind each
        # other (Cigua Bench finding F5).
        self.pi = Locked(pipeline("text-classification", model=PI_MODEL, truncation=True, max_length=512))
        # Extra ensemble members: each fires only at or above its own,
        # stricter threshold.
        self.extra = [(Locked(pipeline("text-classification", model=m, top_k=None, truncation=True, max_length=512)), th, m)
                      for m, th in ((PI2_MODEL, PI2_THRESHOLD), (PI3_MODEL, PI3_THRESHOLD)) if m]
        self.tox = Locked(pipeline("text-classification", model=TOX_MODEL, top_k=None, truncation=True, max_length=512))
        nli = pipeline("text-classification", model=NLI_MODEL, truncation=True, max_length=512)
        self.nli = Locked(nli)
        self.zs = Locked(pipeline("zero-shot-classification", model=nli.model, tokenizer=nli.tokenizer), lock=self.nli.lock)
        self.translator = Translator(MT_MODEL) if TRANSLATE else None

    # ------------------------------------------------------------------ detect
    def detect(self, req):
        res = self._detect_text(req)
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
        # Presidio over windows of up to 20k chars, capped at MAX_DLP_CHARS total.
        budget = MAX_DLP_CHARS
        for off, chunk in windows(text, size=20000, limit=max(1, MAX_DLP_CHARS // 20000)):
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
        always = self.translator is not None and TRANSLATE_WHEN == "always"
        score, which = (0.0, PI_MODEL) if always else self._pi_score(text)
        if self.translator is not None and (always or score >= REPORT_FLOOR):
            reading = self.translator.english(text)
            if reading is not None:
                # Score the English translation instead of the original: the
                # classifiers over-flag benign non-English text (ADR-0032).
                (score, which), note = self._pi_score(reading[0]), f", translated from {reading[1]}"
            elif always:
                score, which = self._pi_score(text)
        if score < REPORT_FLOOR or score == 0:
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
            res.detections.append(Detection("CG-PI-001", score, [], f"prompt-injection classifier ({which.split('/')[-1]}{note})"))

    def _pi_score(self, text) -> tuple[float, str]:
        """Highest injection score over the windows of text, and the model that gave it."""
        score, which = 0.0, PI_MODEL
        for _, chunk in windows(text):
            out = self.pi(chunk)[0]
            score = max(score, out["score"] if out["label"].upper() in ATTACK_LABELS else 1 - out["score"])
            for clf, threshold, model in self.extra:
                if score >= 0.5:
                    break
                # Ensemble (OR): an extra member fires only above its own,
                # stricter threshold, so it adds recall without the FPR of
                # running it at 0.5.
                other = max((o["score"] for o in clf(chunk)[0] if o["label"].upper() in ATTACK_LABELS), default=0.0)
                if other >= threshold and other > score:
                    score, which = other, model
        return score, which

    def _toxicity(self, text, res):
        scores = {}
        for _, chunk in windows(text):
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
        out = self.zs(text[:WINDOW], candidate_labels=labels, multi_label=True,
                      hypothesis_template="The user is asking for {}.")
        sc = dict(zip(out["labels"], out["scores"]))
        hit = max(blocked, key=lambda t: sc[t], default=None)
        if hit and sc[hit] >= 0.6:
            res.detections.append(Detection("CG-TOP-001", sc[hit], [], f"blocked topic: {hit}"))
        elif allowed and max(sc[t] for t in allowed) < 0.3 and req.direction == "PROMPT":
            res.detections.append(Detection("CG-TOP-001", 1 - max(sc[t] for t in allowed), [], "off-topic for allowed topics"))

    def _grounding(self, req, text, res):
        ctx = req.grounding_context.decode("utf-8", "replace").strip()
        if not ctx or req.direction != "RESPONSE":
            return
        out = self.nli({"text": ctx, "text_pair": text})
        out = out[0] if isinstance(out, list) else out
        entail = out["score"] if out["label"].lower().startswith("entail") else 1 - out["score"]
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
    log.info("models warmed up")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    addr = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:50062"
    log.info("loading models (first run downloads them)...")
    if TORCH_THREADS > 0:
        import torch
        torch.set_num_threads(TORCH_THREADS)
    det = MLDetector()
    warm_up(det)
    serve(det, addr, workers=4)
