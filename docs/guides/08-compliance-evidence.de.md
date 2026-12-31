<!-- translated from docs/guides/08-compliance-evidence.md at 964debc799a5253c098e804ecc8b9774c7186d75 -->
# Compliance-Nachweise erzeugen

Auditoren und Risikoteams fragen, was Ihre KI-Systeme schützt und woher Sie das
wissen. In dieser Anleitung machen Sie aus dem, was Cigua bereits aufzeichnet,
einen signierten Nachweisbericht zum EU AI Act: Richtlinien,
Detektor-Scorecards, eine AI-BOM, ein Register der KI-Systeme und ein
manipulationsevidentes Audit-Log. Sie prüfen die Signatur, lassen
Cigua einen CI-Job scheitern, wenn eine Kontrolle eine Lücke hat, schreiben
System Cards und sehen, wie eine Manipulation erkannt wird.

> **Note:** Ein Cigua-Bericht führt **Nachweise und benannte Lücken** auf. Er
> ist keine Zertifizierung, kein Prüfungsurteil und keine
> Konformitätserklärung. Ein qualifizierter Prüfer bewertet die Nachweise und
> ihren Geltungsbereich. Cigua sagt nie „compliant“.

> **Status:** Preview. Aus dem Quellcode gebaut und nicht Teil von v0.1; v0.1 umfasst den Scanner und das CI-Gate.
>
> **Dauer:** 15 Minuten
>
> **Sie benötigen:** einen Klon des Repositorys und einmal ausgeführtes `make build`. Kein Netzwerk, kein Docker, kein Cluster
>
> **Sie lernen:**
> - wie Sie einen signierten OSCAL-Nachweisbericht schreiben und verifizieren
> - wie Sie eine Lücke schließen und die CI anhand von Lücken absichern
> - wie das Audit-Log Manipulationen erkennt

Alle Befehle werden im Wurzelverzeichnis des Repositorys ausgeführt. Sie
schreiben in ein Arbeitsverzeichnis, also setzen Sie es einmal in Ihrer Shell:

```sh
export D=/tmp/cigua-evidence
mkdir -p $D
```

## 1. Die Frameworks auflisten

```sh
./bin/cigua compliance frameworks
```

Sie sollten Folgendes sehen:

```
owasp-llm-2025  OWASP Top 10 for LLM Applications                   2025                                                      10 controls
owasp-llm-2026  OWASP Top 10 for LLM Applications                   2026                                                      10 controls
owasp-agentic   OWASP Top 10 for Agentic Applications               2026                                                      8 controls
mitre-atlas     MITRE ATLAS                                         2026.11 (techniques referenced by the detection catalog)  27 controls
nist-ai-rmf     NIST AI Risk Management Framework                   AI RMF 1.0 (AI 100-1)                                     9 controls
nist-ai-600-1   NIST AI RMF Generative AI Profile                   NIST AI 600-1                                             5 controls
iso-42001       ISO/IEC 42001 AI management system (Annex A)        2023                                                      6 controls
eu-ai-act       EU Artificial Intelligence Act                      Regulation (EU) 2024/1689                                 11 controls
soc2            SOC 2 Trust Services Criteria (AI-relevant subset)  2017 (revised points of focus 2022)                       6 controls
```

Die erste Spalte ist die ID, die Sie an `--framework` übergeben. Mit
`--controls` sehen Sie jede Kontrolle und wie viele Erkennungen ihr dienen:

```sh
./bin/cigua compliance frameworks --controls
```

```
owasp-llm-2025              OWASP Top 10 for LLM Applications                                                        2025                                                      10 controls
  owasp-llm-01              LLM01:2025 Prompt injection                                                              13 detection(s)
  owasp-llm-02              LLM02:2025 Sensitive information disclosure                                              10 detection(s)
...
```

## 2. Einen Signaturschlüssel erzeugen

Der Bericht und das Audit-Log werden signiert, damit niemand sie unbemerkt
ändern kann. Erzeugen Sie ein ECDSA-P-256-Schlüsselpaar:

```sh
./bin/cigua keygen --out $D/signer
```

Sie sollten Folgendes sehen:

```
wrote /tmp/cigua-evidence/signer.key (keep secret) and /tmp/cigua-evidence/signer.pub
```

Halten Sie `signer.key` geheim. Geben Sie `signer.pub` an alle, die Ihre
Nachweise verifizieren. Der Schlüssel funktioniert auch mit cosign und Kyverno.

## 3. Ein Audit-Log beginnen

Die Aufzeichnungspflicht (EU AI Act Art. 12) verlangt ein Log darüber, wer was
getan hat. In der Produktion schreibt der Guard dieses Log für jede Freigabe,
Berechtigung und Quarantäne (`cigua-guard -audit-log`). Hier fügen Sie zwei
Einträge von Hand hinzu und signieren dann einen Checkpoint darüber:

```sh
./bin/cigua audit append --log $D/audit --actor alice --action approve --subject refund-42 --detail amount=500
./bin/cigua audit append --log $D/audit --actor bob --action quarantine --subject spiffe://acme.dev/ns/support/bot-7 --detail reason=exfil-attempt
./bin/cigua audit checkpoint --log $D/audit --key $D/signer.key
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

Sie sollten Folgendes sehen:

```
appended entry 1 (a98e5eb6b0260677)
appended entry 2 (27be141152bc63c0)
signed checkpoint at entry 2 (27be141152bc63c0)
OK /tmp/cigua-evidence/audit: 2 entries, 1 signed checkpoint(s), signed up to entry 2
```

Ihre Hashes sind andere, weil jeder Eintrag seine Zeit enthält. Jeder Eintrag
hasht den vorhergehenden, sodass das Log eine Kette ist. Der Checkpoint
signiert den Kopf der Kette.

## 4. Den ersten Nachweisbericht schreiben

Richten Sie Cigua auf die Nachweise, die Sie haben, und fragen Sie den EU AI
Act an:

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

Sie sollten Folgendes sehen:

```
eu-ai-act: 3 evidence, 5 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

Was jede Eingabe belegt:

| Flag | Nachweis |
|---|---|
| `--register` | Ihr Register der KI-Systeme: Verantwortlicher, Zweck, Risikostufe, Freigabe und Kontrollen je System |
| `--config` | SecurityProfiles und AgentPolicies: die Regeln, die der Guard durchsetzt, einschließlich menschlicher Freigaben |
| `--plugins` | Welche Detektoren das Deployment ausführt |
| `--bench` | Bench-Scorecards: wie gut diese Detektoren gemessen sind |
| `--audit`, `--audit-key` | Das verifizierte Audit-Log aus Schritt 3 |
| `--key` | Signiert den Bericht |

Das Ausgabeverzeichnis enthält drei Dateien:

| Datei | Für |
|---|---|
| `assessment-results.json` | Maschinen: OSCAL 1.1.3, vor dem Schreiben gegen das NIST-Schema geprüft |
| `assessment-results.intoto.json` | Verifizierer: eine DSSE-signierte in-toto-Aussage über die OSCAL-Datei |
| `report.md` | Menschen: dieselben Ergebnisse als Tabelle |

Öffnen Sie `$D/eu-ai-act/report.md`. Jede Kontrolle ist **evidence**, **gap**
oder **not-applicable**, und jede Lücke sagt genau, was fehlt:

```
| eu-ai-act-art-9 | Art. 9 Risk management system | gap | posture: CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness [examples/compliance/register.yaml]; no redteam evidence |
| eu-ai-act-art-10 | Art. 10 Data and data governance | gap | no detection evidence for CG-DLP-003 |
| eu-ai-act-art-11 | Art. 11 Technical documentation | gap | no aibom evidence |
| eu-ai-act-art-12 | Art. 12 Record-keeping (automatic event logs) | evidence | 1 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | gap | no aibom evidence |
| eu-ai-act-art-14 | Art. 14 Human oversight | evidence | 2 evidence item(s) |
...
```

Die Lücke bei Art. 9 ist echt und beabsichtigt: Das Beispielregister stuft
`support-bot` als hochriskant ein, lässt aber die Kontrolle
`accuracy_robustness` weg, die diese Stufe verlangt. Beheben Sie solche Lücken
in Ihrem Register oder Ihrem Deployment, niemals indem Sie sie verbergen.

## 5. Eine Lücke mit einer AI-BOM schließen

Art. 11 und Art. 13 benötigen ein Inventar der KI-Komponenten. Schreiben Sie
eine CycloneDX-AI-BOM und fügen Sie sie dem Bericht hinzu. Hier steht das
Beispiel-Agenten-Repository stellvertretend für Ihr System:

```sh
./bin/cigua bom --path examples/clean-agent-repo > $D/aibom.json
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

Sie sollten zwei weitere Kontrollen mit Nachweis sehen:

```
eu-ai-act: 5 evidence, 3 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

```
| eu-ai-act-art-11 | Art. 11 Technical documentation | evidence | 2 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | evidence | 2 evidence item(s) |
```

Die übrigen Eingaben funktionieren genauso: `--redteam` nimmt einen Bericht von
`cigua redteam run --out` entgegen
([Anleitung zum Red Teaming](05-red-team.de.md)), und `--signed-model` ein mit
`cigua sign` signiertes Modell.

## 6. Den Bericht verifizieren

Wer den Bericht erhält, prüft ihn mit Ihrem öffentlichen Schlüssel:

```sh
./bin/cigua compliance verify $D/eu-ai-act --key $D/signer.pub
```

Sie sollten Folgendes sehen:

```
OK /tmp/cigua-evidence/eu-ai-act: signature, digest and OSCAL 1.1.3 schema verified (framework eu-ai-act: 5 evidence, 3 gap, 3 not applicable)
```

![Terminal: Der Nachweisbericht wird geschrieben, signiert und verifiziert, und die drei verbleibenden Lücken werden aufgelistet](../assets/guides/08-report.png)

Sehen Sie nun, was passiert, wenn jemand aus einer Lücke ein Bestehen macht.
Bearbeiten Sie eine Kopie des Berichts:

```sh
cp -r $D/eu-ai-act $D/tampered
sed -i.bak 's/"not-satisfied"/"satisfied"/' $D/tampered/assessment-results.json
./bin/cigua compliance verify $D/tampered --key $D/signer.pub
```

Sie sollten Folgendes sehen:

```
FAIL /tmp/cigua-evidence/tampered: assessment-results.json was modified after signing (digest mismatch)
```

Der Befehl endet mit Code 1.

## 7. Einen CI-Job scheitern lassen, wenn eine Kontrolle eine Lücke hat

Mit `--fail-on-gap` wird der Bericht zum Gate. Ohne `-o` geht der
Markdown-Bericht auf die Standardausgabe:

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --fail-on-gap > $D/ci-report.md
echo "exit code: $?"
```

Sie sollten Folgendes sehen:

```
exit code: 1
```

`$D/ci-report.md` beginnt mit dem Haftungshinweis und den Zählungen:

```
# Evidence report: EU Artificial Intelligence Act (Regulation (EU) 2024/1689)

> This report lists evidence collected by Cigua and the gaps it found. It is not a certification, an audit opinion or a statement of conformity with any framework or law. A qualified assessor must review the evidence and the scope.
...
| evidence | 5 |
| gap | 3 |
| not-applicable | 3 |
```

Veröffentlichen Sie die Datei als CI-Artefakt, damit Reviewer sehen, welche
Lücke den Job scheitern ließ.

## 8. System Cards schreiben

Eine System Card beschreibt ein KI-System für die Personen, die es
verantworten, freigeben oder nutzen. Schreiben Sie eine je System im Register:

```sh
./bin/cigua compliance cards --register examples/compliance/register.yaml \
  --bom $D/aibom.json --bench bench/scorecards -o $D/cards
```

Sie sollten Folgendes sehen:

```
2 system card(s) written to /tmp/cigua-evidence/cards
```

`$D/cards` enthält eine Markdown- und eine JSON-Card für `support-bot` und für
`code-review-agent`. Jede Card enthält die Registerfelder, die
AI-BOM-Komponenten, die Bench-Ergebnisse, die Red-Team-Kampagnen, die offenen
Befunde zur Sicherheitslage und die Dokumentationslücken. Das Ende von
`support-bot.md`:

```
## Red teaming

No campaign.

## Open posture findings

- CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness

## Documentation gaps

- no red-team campaign
```

## 9. Einen manipulierten Audit-Eintrag erkennen

Ändern Sie Alices Freigabe von 500 auf 5000, wie es jemand tun könnte, der
seine Spuren verwischt:

```sh
sed -i.bak 's/"amount":"500"/"amount":"5000"/' $D/audit/entries.jsonl
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

Sie sollten Folgendes sehen:

```
FAIL /tmp/cigua-evidence/audit:
  - entry 1 was modified (hash mismatch)
```

`audit verify` erkennt auch eingefügte, umsortierte und gelöschte Einträge, eine
neu geschriebene Kette und einen Checkpoint, der mit einem Schlüssel signiert
ist, dem Sie nicht vertrauen.

> **Warning:** In einer lokalen Datei können Einträge, die nach dem letzten
> Checkpoint hinzugefügt wurden, spurlos abgeschnitten werden. Speichern Sie
> das Log in der Produktion auf S3 Object Lock (`--log s3://...`) oder
> verankern Sie Checkpoints in einem Transparenz-Log (`--rekor`). Siehe
> [Audit-Log](../compliance.md#audit-log).

## Aufräumen

```sh
rm -rf /tmp/cigua-evidence
```

## Fehlerbehebung

| Symptom | Abhilfe |
|---|---|
| `flag provided but not defined: -o` von `cigua bom` | `bom` schreibt auf die Standardausgabe. Leiten Sie sie um: `cigua bom --path DIR > aibom.json` |
| Art. 12 zeigt `no audit evidence` | Übergeben Sie sowohl `--audit` als auch `--audit-key` |
| Art. 12 zeigt `audit log has N entries but no valid signed checkpoint` | Signieren Sie zuerst einen Checkpoint: `cigua audit checkpoint --log DIR --key signer.key`. Ein unsigniertes Log ist kein Nachweis |
| `compliance verify` scheitert mit `digest mismatch` | Die OSCAL-Datei wurde nach dem Signieren geändert. Schreiben Sie den Bericht erneut mit `--key` |
| `compliance verify` scheitert an der Signatur | Sie haben den falschen öffentlichen Schlüssel übergeben. Verwenden Sie die `.pub`, die zu der `.key` passt, mit der signiert wurde |
| Jede Erkennungskontrolle ist eine Lücke | Übergeben Sie `--plugins` mit der Plugin-Datei Ihres Deployments und `--config` mit Ihren Profilen. Erkennungen, die ein Profil deaktiviert, zählen nicht |

## Was Sie gelernt haben

- Ein Cigua-Nachweisbericht ordnet jeder Kontrolle einen Nachweis, eine
  benannte Lücke oder einen Grund für die Nichtanwendbarkeit zu. Er ist
  signiertes, schemagültiges OSCAL, keine Konformitätsbehauptung.
- Lücken schließen Sie, indem Sie echte Nachweise hinzufügen (`--bom`,
  `--redteam`, ein vollständiges Register), und `--fail-on-gap` macht den
  Bericht zu einem CI-Gate.
- Das Audit-Log und der Bericht erkennen beide Manipulationen mit Ihrem
  öffentlichen Schlüssel.

## Nächste Schritte

- Sehen Sie denselben Bericht und dasselbe Audit-Log in der Webkonsole:
  [Die Webkonsole verwenden](07-console.de.md).
- Halten Sie die Bedrohungsdaten hinter Ihren Nachweisen zur Sicherheitslage
  aktuell: [Threat Intelligence aktuell halten](09-keep-threat-intel-current.de.md).
- Referenz: [Governance, Risiko und Compliance](../compliance.md) behandelt
  jede Nachweisart, die Registerfelder, die Stufenregeln und die Speicherung
  des Audit-Logs.
- Entwurf: [ADR-0021](../adr/0021-oscal-compliance-evidence.md).
