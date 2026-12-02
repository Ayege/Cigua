# catalog

`detections.yaml` is the detection taxonomy: id, title, category, default severity, OCSF class, OWASP LLM Top 10 2025, OWASP Agentic Top 10, MITRE ATLAS. Every verdict, red-team probe, scan rule, posture rule and report refers to these ids. `catalog.go` embeds and validates it; `thureon catalog` prints it.

Id prefixes: `TH-PI` prompt injection, `TH-DLP` sensitive data, `TH-URL`, `TH-TOX`, `TH-CODE`, `TH-SQL`, `TH-GND` grounding, `TH-TOP` topics, `TH-SPL` system-prompt leakage, `TH-AG` agent security, `TH-SC` supply chain, `TH-POS` posture.
