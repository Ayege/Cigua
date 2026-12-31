<!-- translated from docs/guides/06-inventory-and-posture.md at 950a7a418d3ce1116505834e81a5043e5aea4293 -->
# Ihre KI-Assets finden und Probleme der Sicherheitslage beheben

Sie listen jedes Modell, jeden MCP-Server, jeden Agent-Skill, jeden Prompt und
jede AGENTS.md-Datei in einem Quellbaum auf, exportieren sie als CycloneDX
AI-BOM und prüfen sie gegen Regeln zur Sicherheitslage und aktuelle Threat
Intelligence. Dann beheben Sie einen Befund und sichern die CI für den Rest ab.
KI-Assets, von denen Sie nichts wissen, können Sie nicht schützen, und die
meisten KI-Vorfälle beginnen mit einer Fehlkonfiguration, nicht mit einem
exotischen Angriff.

> **Status:** Preview. Aus dem Quellcode gebaut und nicht Teil von v0.1; v0.1 umfasst den Scanner und das CI-Gate.
>
> **Dauer:** 10 Minuten (plus etwa eine Minute für den Download der Threat
> Intelligence)
>
> **Sie benötigen:** ein gebautes Repository (`make build`); Netzwerkzugriff für
> Schritt 6
>
> **Sie lernen:**
> - wie Sie KI-Assets inventarisieren und eine AI-BOM schreiben
> - wie Sie Befunde zur Sicherheitslage lesen, beheben und als Gate nutzen
> - wie Sie verwundbare und bösartige KI-Pakete aufspüren

Alle Befehle werden im Wurzelverzeichnis des Repositorys gegen die
Beispiel-Repositorys in [`examples/`](../../examples/) ausgeführt. Richten Sie
`--path` auf Ihr eigenes Repository, wenn Sie so weit sind.

## 1. Ein Repository inventarisieren

```sh
./bin/cigua inventory examples/vulnerable-agent-repo
```

Das Verzeichnis kann auch als `--path DIR` angegeben werden, einmal je
Verzeichnis. Ein nicht vorhandenes Verzeichnis ist ein Fehler, keine leere
Liste.

Sie sollten Folgendes sehen:

![Ausgabe von cigua inventory: eine Tabelle mit acht KI-Assets mit Art, Name, Ort, Quelle und wichtigen Eigenschaften](../assets/guides/06-inventory.png)

```
KIND        NAME            LOCATION                SOURCE      KEY PROPERTIES
agents_md   AGENTS.md       AGENTS.md               filesystem  []
mcp_server  remote-crm      .mcp.json#remote-crm    filesystem  [transport=http]
mcp_server  filesystem      .mcp.json#filesystem    filesystem  [transport=stdio]
mcp_server  installer       .mcp.json#installer     filesystem  [transport=stdio]
mcp_server  github          .mcp.json#github        filesystem  [secrets_in_config=true transport=stdio]
model       classifier.pkl  models/classifier.pkl   filesystem  []
prompt      support.prompt  prompts/support.prompt  filesystem  []
skill       pdf-helper      skills/pdf-helper       filesystem  [trust=unknown]
8 assets
```

Cigua liest MCP-Client-Konfigurationen (Claude, Cursor, VS Code),
Modelldateien, Datensätze, Skills, AGENTS.md und Prompts sowie die Modelle, die
Code, Konfiguration und Skripte nennen (dieses Repository nennt keine). Eine
Anmerkung unter der Tabelle zählt die Dateien, deren Modelle nicht aufgeführt
sind, etwa Tests. Schon die wichtigen Eigenschaften deuten auf Probleme hin:
ein Geheimnis in einer MCP-Konfiguration, ein MCP-Server über unverschlüsseltes
HTTP, ein Skill, den niemand geprüft hat.

## 2. Das Inventar als JSON abrufen

Verwenden Sie JSON, wenn ein Skript oder ein anderes Tool das Inventar
verarbeitet.

```sh
./bin/cigua inventory --format json --path examples/vulnerable-agent-repo \
  | grep -A9 '"Kind": "model"'
```

Sie sollten Folgendes sehen:

```
    "Kind": "model",
    "Name": "classifier.pkl",
    "Location": "models/classifier.pkl",
    "Digest": "sha256:d85f11d3b14c58d436e648dc17066b3f50bb66e9e7a11295a2942ec19a29d5ea",
    "Source": "filesystem",
    "Properties": {
      "format": "pkl",
      "signed": "false"
    },
    "Discovered": "2026-12-02T18:11:28.147874-04:00"
```

Jedes Datei-Asset trägt einen SHA-256-Digest, sodass Sie erkennen, wenn sich
ein Modell oder AGENTS.md ändert.

## 3. Eine AI-BOM schreiben

Eine AI-BOM ist eine Stückliste für KI-Komponenten. Cigua schreibt CycloneDX
1.7, das Format, das SBOM-Tools und Auditoren bereits lesen.

```sh
mkdir -p /tmp/cigua-guide
./bin/cigua bom --path examples/vulnerable-agent-repo > /tmp/cigua-guide/ai-bom.json
grep -E '"(specVersion|type)"' /tmp/cigua-guide/ai-bom.json | sort | uniq -c
```

Sie sollten Folgendes sehen:

```
   1           "type": "application",
   5       "type": "application"
   3       "type": "file"
   1       "type": "machine-learning-model"
   1   "specVersion": "1.7",
```

MCP-Server sind Komponenten vom Typ `application`, das Modell ist ein
`machine-learning-model`, und Skills, Prompts und AGENTS.md sind Komponenten
vom Typ `file`. Der zusätzliche Eintrag `application` ist Cigua selbst, als das
Tool aufgeführt, das die BOM erzeugt hat. Wurden Dateien nicht gelesen oder ist
eine Quelle ausgefallen, sagt die BOM auch das: Ihr Eintrag `compositions` ist
`unknown`, weil diese Dateien ein Modell nennen können oder auch nicht, und die
Metadaten-Eigenschaft `cigua:not_read` benennt sie. Hängen Sie diese Datei an
ein Release an oder übergeben Sie sie Ihren SBOM-Werkzeugen.

## 4. Die Sicherheitslage bewerten

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo
```

Sie sollten Folgendes sehen:

```
SEVERITY  DETECTION   LOCATION               SOURCE   MESSAGE
high      CG-POS-003  .mcp.json#github       posture  mcp_server github has plaintext secrets in its configuration
medium    CG-POS-002  .mcp.json#remote-crm   posture  MCP server remote-crm uses plaintext HTTP
medium    CG-POS-005  models/classifier.pkl  posture  model classifier.pkl has no verified signature
medium    CG-POS-007  skills/pdf-helper      posture  agent skill pdf-helper is not trusted (state "unknown")

8 assets, 4 posture findings
note: no threat-intel cache; run `cigua intel sync` to check AI packages and MCP servers for known vulnerabilities
```

Jeder Befund nennt eine Regel (`CG-POS-*`), das Asset und was nicht stimmt. Die
Regeln sind in Rego geschrieben, dasselbe Richtlinien-Bundle, das der Cluster
verwendet. Die vollständige Liste steht in der
[Referenz zu Inventar und Sicherheitslage](../inventory-posture.md#posture-rules-rego-ciguaposture).
Die `note` verschwindet, sobald Sie in Schritt 6 Threat Intelligence
synchronisieren.

## 5. Einen Befund beheben: einem geprüften Skill vertrauen

Das saubere Beispiel-Repository hat einen Befund: Sein Skill wurde nie
bewertet.

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

Sie sollten Folgendes sehen:

```
SEVERITY  DETECTION   LOCATION              SOURCE   MESSAGE
medium    CG-POS-007  skills/release-notes  posture  agent skill release-notes is not trusted (state "unknown")

6 assets, 1 posture findings
...
```

Scannen Sie den Skill. Besteht der Scan, vermerkt Cigua ihn als
vertrauenswürdig, gebunden an den Digest seines Inhalts:

```sh
./bin/cigua skill evaluate --store /tmp/cigua-guide/trust.json \
  examples/clean-agent-repo/skills/release-notes
```

Sie sollten Folgendes sehen:

```
No findings.

skill release-notes sha256:409305b01c86: trusted (scan passed)
```

Cigua gibt außerdem eine `note:` aus, dass im Cache kein Feed mit
Skill-Indikatoren vorhanden ist: Ein Feed
[bekannter bösartiger Skills](../threat-intel.md#known-malicious-skills) wird
noch nicht veröffentlicht.

Führen Sie die Bewertung der Sicherheitslage mit demselben Trust Store erneut
aus:

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

Sie sollten Folgendes sehen:

```
No findings.

6 assets, 0 posture findings
...
```

Weil das Vertrauen an den Digest gebunden ist, macht jede Änderung am Skill ihn
wieder nicht vertrauenswürdig, bis jemand ihn erneut bewertet. Ein Skill, der
den Scan nicht besteht, wird stattdessen als `revoked` vermerkt: Probieren Sie
es mit `examples/vulnerable-agent-repo/skills/pdf-helper`, das mit Code `1` und
`revoked (scan failed: 3 finding(s))` endet.

> **Note:** Ohne `--store` und `--trust-store` verwenden beide Befehle
> `.cigua/trust.json` im aktuellen Verzeichnis. Das ist es, was Sie in Ihrem
> eigenen Repository wollen, in dem Sie den Trust Store committen.

## 6. KI-Pakete gegen Threat Intelligence prüfen

Die Bewertung der Sicherheitslage kann KI-Pakete und MCP-Server mit bekannten
Schwachstellen oder Malware-Meldungen markieren. Laden Sie zuerst aktuelle
Advisories von [OSV.dev](https://osv.dev) in einen lokalen Cache:

```sh
./bin/cigua intel sync --path examples/vulnerable-agent-repo
```

Sie sollten Folgendes sehen (die Zahlen ändern sich, wenn Advisories
veröffentlicht werden):

```
66 packages checked; 1913 advisories cached in /Users/you/Library/Caches/cigua/intel (1913 new, 0 updated)

ID                   SEVERITY  KIND           PACKAGES                                                   SUMMARY
GHSA-26p8-2jq9-3vq9  critical  vulnerability  PyPI:mlflow                                                MLflow vulnerable to remote code execution on unauthenticated servers ...
...
```

Die Synchronisierung sendet nur Paketnamen, Ökosysteme und Versionen an OSV.
Danach arbeiten `inventory`, `posture` und `bom` offline aus dem Cache.

Legen Sie nun eine kleine Anwendung an, die zwei KI-Pakete festschreibt:

```sh
mkdir -p /tmp/cigua-guide/app
printf 'litellm==1.82.7\ntransformers==4.30.0\nrequests==2.32.3\n' \
  > /tmp/cigua-guide/app/requirements.txt
./bin/cigua posture --path /tmp/cigua-guide/app
```

Sie sollten Folgendes sehen:

![cigua posture markiert transformers und litellm als bekannt verwundbar und litellm 1.82.7 als bösartig](../assets/guides/06-posture.png)

```
SEVERITY  DETECTION   LOCATION                       SOURCE   MESSAGE
critical  CG-POS-012  requirements.txt#transformers  posture  PyPI transformers 4.30.0 has 29 known vulnerabilities (GHSA-29pf-2h5f-8g72, GHSA-37mw-44qp-f5jm, ...
critical  CG-POS-012  requirements.txt#litellm       posture  PyPI litellm 1.82.7 has 20 known vulnerabilities (GHSA-3cv6-jpf6-8222, GHSA-4g5m-c9r5-49xf, GHSA-...
critical  CG-POS-013  requirements.txt#litellm       posture  PyPI package litellm is reported malicious (MAL-2026-2144)

2 assets, 3 posture findings
```

`CG-POS-012` steht für bekannte Schwachstellen. `CG-POS-013` steht für eine
Malware-Meldung: litellm 1.82.7 war ein kompromittiertes Release. `requests`
ist kein KI-Paket, daher überlässt Cigua es allgemeinen Scannern wie
osv-scanner.

So sehen Sie, was der Cache über ein Paket weiß:

```sh
./bin/cigua intel list --package litellm --malicious
```

Sie sollten Folgendes sehen:

```
ID             SEVERITY  KIND       PACKAGES      SUMMARY
MAL-2026-2144  critical  MALICIOUS  PyPI:litellm  Malicious code in litellm (PyPI)

1 of 1913 cached advisories (last sync 2026-12-02T22:00:03Z)
```

> **Warning:** Schreiben Sie Versionen fest. Cigua benötigt die installierte
> Version, um sie mit Schwachstellen und kompromittierten Releases abzugleichen.
> Ein Paket ohne festgeschriebene Version wird nur markiert, wenn jede Version
> bösartig ist.

## 7. Die CI anhand der Sicherheitslage absichern

`--fail-on` legt den niedrigsten Schweregrad fest, bei dem der Befehl
scheitert:

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo --fail-on high
echo "exit code: $?"
```

Sie sollten die vier Befunde aus Schritt 4 sehen, dann:

```
exit code: 1
```

Der Befund zum Klartext-Geheimnis mit Schweregrad `high` lässt das Gate
scheitern. Beginnen Sie mit `--fail-on critical` sanfter und verschärfen Sie,
sobald der Rückstand behoben ist.

## 8. PolicyReports schreiben

Kubernetes-Tools wie der Policy Reporter von Kyverno lesen das
PolicyReport-Format `wgpolicyk8s.io`. Schreiben Sie die Befunde in diesem
Format:

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo \
  --policyreport /tmp/cigua-guide/policyreport.yaml
head -17 /tmp/cigua-guide/policyreport.yaml
```

Sie sollten die Befundtabelle sehen, dann `PolicyReports written to
/tmp/cigua-guide/policyreport.yaml` und dann:

```
apiVersion: wgpolicyk8s.io/v1alpha2
kind: ClusterPolicyReport
metadata:
  labels:
    app.kubernetes.io/managed-by: cigua
  name: cigua-ai-posture
results:
- category: AI posture
  message: mcp_server github has plaintext secrets in its configuration
  policy: CG-POS-003
  properties:
    asset_id: mcp_server-e09e65c89cf7
    asset_kind: mcp_server
    location: .mcp.json#github
    remediation: Move secrets to a secret store and reference them.
  result: fail
  rule: Plaintext secrets in AI workload configuration
```

Jedes Ergebnis enthält eine Abhilfemaßnahme. In einem Cluster hält der
Cigua-Operator diese Berichte für Sie aktuell.

## Weiterführendes: Cluster, Verkehr und Cloud

Wird von dieser Anleitung nicht ausgeführt. Dieselben Befehle `inventory`,
`bom` und `posture` akzeptieren weitere Quellen:

| Flag | Findet |
|---|---|
| `--cluster` | Modellserver, LLM-Gateways, MCP-Server und Agenten im Cluster der aktuellen kubeconfig |
| `--otlp spans.jsonl --gateway-host HOST` | In OpenTelemetry-Spans beobachtete LLM-Aufrufe, einschließlich Aufrufen, die Ihr Gateway umgehen |
| `--custodian DIR` | Ressourcen von SageMaker, Bedrock, Azure OpenAI und Vertex AI aus der Ausgabe von Cloud Custodian |

Was jede Quelle findet, steht in der
[Referenz zu Inventar und Sicherheitslage](../inventory-posture.md). In der CI
führt die Action `actions/scan` die Prüfung gegen Threat Intelligence aus, wenn
Sie `intel: "true"` setzen.

## Fehlerbehebung

| Symptom | Abhilfe |
|---|---|
| `note: no threat-intel cache` | Führen Sie `./bin/cigua intel sync` aus. Richten Sie andere Befehle mit `--intel-dir` auf einen nicht standardmäßigen Cache. |
| `note: models and servers named only in these files ...` | Zu erwarten bei einem Baum, dessen Tests Modelle nennen, oder bei einer Liste mit mehr als 40 Modellen: [was ausgelassen wird](../inventory-posture.md#what-the-filesystem-source-does-not-list). Cisco AI BOM liest Code mit einem Sprachmodell; ergänzen Sie dessen Ausgabe mit `--aibom`. Bei `configuration files too large or not readable` machen Sie die Datei lesbar oder kürzen sie auf unter 5 MiB. |
| `intel sync` läuft in einen Timeout oder schlägt fehl | Der Befehl benötigt `https://api.osv.dev`. Hinter einem Proxy oder offline verwenden Sie `--osv-url` mit einem Mirror, oder kopieren Sie ein synchronisiertes Cache-Verzeichnis und übergeben Sie `--intel-dir`. |
| Kein `CG-POS-012` für ein Paket, von dem Sie wissen, dass es verwundbar ist | Schreiben Sie die exakte Version fest und prüfen Sie, ob das Paket in [`catalog/ai-packages.yaml`](../../catalog/ai-packages.yaml) aufgeführt ist. Allgemeine Abhängigkeiten liegen außerhalb des Umfangs. |
| Ein Skill ist nach `skill evaluate` weiterhin nicht vertrauenswürdig | Übergeben Sie dieselbe Datei an `--store` und `--trust-store`. Prüfen Sie auch, dass Sie den Skill nach der Bewertung nicht geändert haben. |

## Was Sie gelernt haben

- `inventory` listet Ihre KI-Assets auf; `bom` schreibt sie als AI-BOM im
  Format CycloneDX 1.7.
- `posture` wandelt das Inventar in Befunde um, die Sie beheben, mit
  `--fail-on` als Gate nutzen und als PolicyReports exportieren können.
- `intel sync` ergänzt die Sicherheitslage um verwundbare und bösartige
  KI-Pakete und MCP-Server, und spätere Läufe funktionieren offline.

## Nächste Schritte

- Halten Sie die Advisories hinter diesen Befunden aktuell, offline oder nach
  Zeitplan: [Threat Intelligence aktuell halten](09-keep-threat-intel-current.de.md).

- [Die Konsole verwenden](07-console.de.md): Inventar, Sicherheitslage und
  Abdeckung im Browser ansehen.
- [Red Teaming Ihrer LLM-Anwendung](05-red-team.de.md): die gefundenen Endpunkte
  angreifen.
- [Referenz zu Inventar und Sicherheitslage](../inventory-posture.md): jede
  Quelle, Regel und Ausgabe.
