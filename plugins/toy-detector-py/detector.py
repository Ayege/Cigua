"""Toy reference Detector in Python (same behavior as plugins/toy-detector).

NOT a real detector: shows the SDK shape. Run:
    uv run --project sdk/python python plugins/toy-detector-py/detector.py 127.0.0.1:50052
"""

import re
import sys

from cigua_sdk import Detection, Detector, Result, Span, serve

INJECTION = re.compile(rb"(?i)ignore (all )?(previous|prior|above) (instructions|rules)")
EMAIL = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class ToyDetector(Detector):
    name = "toy-detector-py"
    version = "0.1.0"
    detection_ids = ["CG-PI-001", "CG-DLP-001"]
    languages = ["en"]
    upstream = "cigua (reference only)"

    def detect(self, req):
        res = Result()
        m = INJECTION.search(req.content)
        if m:
            res.detections.append(Detection("CG-PI-001", 0.9, [Span(m.start(), m.end())], "instruction-override phrase"))
        spans = [Span(m.start(), m.end()) for m in EMAIL.finditer(req.content)]
        if spans:
            res.detections.append(Detection("CG-DLP-001", 0.95, spans, "e-mail address"))
            res.redacted_content = EMAIL.sub(b"<EMAIL>", req.content)
        return res


if __name__ == "__main__":
    serve(ToyDetector(), sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:50052")
