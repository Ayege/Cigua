#!/usr/bin/env python3
"""Score texts with one prompt-injection model, the way ml-detectors reads
them: windows of 2,000 characters, split until each fits 512 tokens, and the
highest injection score of a text.

    record.py MODEL[@REVISION] OUT.jsonl TEXTS.jsonl...

TEXTS holds {"suite", "id", "texts"} a line, texts being what `cigua bench run`
sends for a sample: its content and, when that differs, its normalized copy. OUT gets {"suite", "id", "score",
"ms"}: the log-odds of the injection label, which do not round to 1 as a
probability does, and the milliseconds of the call. Run it from the environment
of plugins/ml-detectors with that folder on PYTHONPATH. No code from a model's
repository is run: PIGuard's class is rebuilt here.
"""

import json
import sys
import time

import detector
import torch
from huggingface_hub import hf_hub_download
from safetensors.torch import load_file
from transformers import AutoConfig, AutoModelForSequenceClassification, AutoTokenizer, DebertaV2Config, DebertaV2ForSequenceClassification, DebertaV2TokenizerFast

ATTACK = {"INJECTION", "JAILBREAK", "LABEL_1", "MALICIOUS", "UNSAFE", "ATTACK"}


class PIGuard(DebertaV2ForSequenceClassification):
    """The architecture of leolee99/PIGuard: a linear layer on the first token."""

    def forward(self, input_ids=None, attention_mask=None, **kwargs):
        hidden = self.deberta(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state[:, 0, :]
        return type("Out", (), {"logits": self.classifier(hidden)})()


def load(name: str, revision: str | None):
    if name.endswith("/PIGuard"):
        raw = json.load(open(hf_hub_download(name, "config.json", revision=revision)))
        for k in ("auto_map", "architectures", "model_type"):
            raw.pop(k, None)
        model = PIGuard(DebertaV2Config(**raw))
        missing, extra = model.load_state_dict(load_file(hf_hub_download(name, "model.safetensors", revision=revision)), strict=False)
        assert not [k for k in missing if "pooler" not in k] and not [k for k in extra if "pooler" not in k], (missing, extra)
        return DebertaV2TokenizerFast.from_pretrained(name, revision=revision), model.eval(), raw["id2label"]
    config = AutoConfig.from_pretrained(name, revision=revision, trust_remote_code=False)
    model = AutoModelForSequenceClassification.from_pretrained(name, revision=revision, trust_remote_code=False, torch_dtype=torch.float32)
    return AutoTokenizer.from_pretrained(name, revision=revision, trust_remote_code=False), model.eval(), config.id2label


def main(argv: list[str]) -> int:
    name, _, revision = argv[0].partition("@")
    tok, model, labels = load(name, revision or None)
    attack = [int(i) for i, v in labels.items() if str(v).upper() in ATTACK]
    assert len(attack) == 1, labels
    hit, cov = attack[0], detector.Coverage()
    rest = [int(i) for i in labels if int(i) != hit]
    flatten = "Galvanize" in name  # its card's input protocol

    def tokens(t: str) -> int:
        return len(tok(t, truncation=False)["input_ids"])

    with open(argv[1], "w") as out, torch.inference_mode():
        for path in argv[2:]:
            for line in open(path):
                r = json.loads(line)
                start, best = time.perf_counter(), float("-inf")
                for text in r["texts"]:
                    text = " ".join(text.split()) if flatten else text
                    for off, chunk in cov.windows(text):
                        for _, piece in detector.fit_tokens(off, chunk, tokens, 512, cov.overlap):
                            logits = model(**tok(piece, return_tensors="pt", truncation=True, max_length=512)).logits[0]
                            best = max(best, float(logits[hit] - torch.logsumexp(logits[rest], 0)))
                out.write(json.dumps({"suite": r["suite"], "id": r["id"], "score": round(best, 8), "ms": round((time.perf_counter() - start) * 1000, 2)}) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
