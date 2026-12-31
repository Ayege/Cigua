<!-- translated from docs/guides/09-keep-threat-intel-current.md at 1de5291555a3fcd4f21cda730a4bfdbacf09b7aa -->
# Threat Intelligence aktuell halten

Jede Woche tauchen neue Schwachstellen und gekaperte Releases von KI-Paketen
auf. Cigua erfährt davon aus einem lokalen Threat-Intelligence-Cache, den Sie
mit einem Befehl auffrischen, ohne Cigua zu aktualisieren. In dieser Anleitung
füllen Sie diesen Cache, lesen, was sich geändert hat, und sehen zu, wie der
Guard damit einen KI-Assistenten stoppt, der die Installation eines
bösartigen Pakets, eines Typosquats oder eines nicht existierenden Pakets
vorschlägt. Zum Schluss betreiben Sie ihn offline und nach Zeitplan.

Wie Cache, Quellen und Erkennungen zusammenspielen, lesen Sie unter
[Wie Cigua aktuell bleibt](../threat-intel.md).

> **Status:** Preview. Aus dem Quellcode gebaut und nicht Teil von v0.1; v0.1 umfasst den Scanner und das CI-Gate.
>
> **Dauer:** 15 Minuten
>
> **Sie benötigen:** die Binärdateien aus [Bevor Sie beginnen](README.de.md#before-you-start),
> `curl`, `jq` und Netzwerkzugriff auf `api.osv.dev` für die Schritte 2 bis 5.
>
> **Sie lernen:**
> - wie Sie Advisories auffrischen und lesen, was neu ist;
> - wie der Guard den Cache nutzt, um Installationen bösartiger,
>   typosquattender und halluzinierter Pakete zu stoppen;
> - wie Sie den Cache offline betreiben und nach Zeitplan aktuell halten.

Sie verwenden zwei Terminals. Führen Sie jeden Befehl im Wurzelverzeichnis des
Repositorys aus.

![Der Guard blockiert Installationen eines gekaperten litellm-Releases, eines Typosquats und eines nicht existierenden Pakets, während ein echtes Paket durchläuft](../assets/guides/09-guard.png)

<sub>Echte Ausgabe aus Schritt 7 und Schritt 8.</sub>

## 1. Ein Cache-Verzeichnis wählen

Jeder Cigua-Befehl, der Threat Intelligence verwendet, liest dasselbe
Verzeichnis: `sync`, `list`, `posture`, `scan` und beide Guards. Standardmäßig
ist es `<your user cache dir>/cigua/intel`. Mit `CIGUA_INTEL_DIR` legen Sie es
an einen anderen Ort. Verwenden Sie für diese Anleitung ein
Arbeitsverzeichnis:

```sh
export CIGUA_INTEL_DIR=/tmp/cigua-intel/cache
mkdir -p /tmp/cigua-intel
```

Setzen Sie die Variable in beiden Terminals, oder übergeben Sie stattdessen
`--dir` (für `intel`) und `--intel-dir` (für die übrigen Befehle).

## 2. Advisories synchronisieren

Laden Sie die Advisories für die KI-Pakete herunter, die Cigua verfolgt:

```sh
./bin/cigua intel sync --report /tmp/cigua-intel/report.md
```

Sie sollten eine Zusammenfassungszeile sehen, dann die Advisories, die
schwersten zuerst:

```text
65 packages checked; 1911 advisories cached in /tmp/cigua-intel/cache (1911 new, 0 updated)

ID                   SEVERITY  KIND           PACKAGES                                                   SUMMARY
GHSA-26p8-2jq9-3vq9  critical  vulnerability  PyPI:mlflow                                                MLflow vulnerable to remote code execution on unauthenticated servers ...
GHSA-2jxw-4hm4-6w87  critical  vulnerability  PyPI:llama-index                                           SQL injection in llama-index
GHSA-2qmj-7962-cjq8  critical  vulnerability  PyPI:langchain                                             langchain arbitrary code execution vulnerability
...
... 1886 more
```

Die erste Synchronisierung dauert etwa eine Minute. Die Zahlen wachsen, wenn
neue Advisories veröffentlicht werden, Ihre werden also abweichen.

Was geschehen ist:

- Cigua hat [OSV.dev](https://osv.dev) zu den 65 Paketen auf seiner
  KI-Beobachtungsliste
  ([`catalog/ai-packages.yaml`](../../catalog/ai-packages.yaml)) befragt. OSV
  führt GitHub-Advisories, PyPA, npm, CVE und den Feed bösartiger Pakete der
  OpenSSF zusammen.
- Gesendet wurden nur Paketnamen und Ökosysteme. Nichts über Ihren Code oder
  Ihren Verkehr verlässt Ihren Rechner.
- Die Ergebnisse gingen nach `advisories.json` im Cache. Jeder andere Befehl
  liest diese Datei offline.

> **Note:** Ergänzen Sie `--path <your repo>`, um auch die Pakete, die Ihr
> Repository festschreibt, und die MCP-Server, die dessen Konfigurationen
> starten, zu verfolgen, selbst wenn sie nicht auf der Beobachtungsliste
> stehen.

## 3. Lesen, was neu ist

`--report` hat die neuen und geänderten Advisories als Markdown geschrieben.
Das ist die Datei, die Sie in ein Ticket oder einen Chat-Kanal stellen würden:

```sh
head -5 /tmp/cigua-intel/report.md
```

Sie sollten Folgendes sehen:

```text
# Cigua threat intel: 2026-12-02

65 packages checked, 1911 advisories cached: **1911 new**, 0 updated.

## New
```

Darunter steht eine Tabelle mit einem Link zu jedem Advisory auf osv.dev. Der
tägliche Workflow von Cigua selbst stellt diesen Bericht als GitHub-Issue ein,
wenn es etwas Neues gibt.

## 4. Ein Paket nachschlagen

Prüfen Sie, was der Cache über ein Paket weiß:

```sh
./bin/cigua intel list --package litellm --min-severity critical
```

Sie sollten die kritischen Advisories zu `litellm` sehen und dann, wann der
Cache zuletzt synchronisiert wurde:

```text
ID                   SEVERITY  KIND           PACKAGES      SUMMARY
GHSA-46cm-pfwv-cgf8  critical  vulnerability  PyPI:litellm  LiteLLM has Server-Side Template Injection vulnerability in /completio...
GHSA-4xpc-pv4p-pm3w  critical  vulnerability  PyPI:litellm  LiteLLM: Authentication Bypass via Host Header Injection
GHSA-5mg7-485q-xm76  critical  vulnerability  PyPI:litellm  Two LiteLLM versions published containing credential harvesting malwar...
...
MAL-2026-2144        critical  MALICIOUS      PyPI:litellm  Malicious code in litellm (PyPI)

8 of 1911 cached advisories (last sync 2026-12-03T02:30:47Z)
```

`GHSA-5mg7-485q-xm76` und `MAL-2026-2144` beschreiben denselben Vorfall aus zwei
Feeds: ein Schwachstellen-Advisory und eine Meldung der OpenSSF über ein
bösartiges Paket.

Listen Sie nun nur die Meldungen über bösartige Pakete auf:

```sh
./bin/cigua intel list --malicious
```

Sie sollten Folgendes sehen:

```text
ID             SEVERITY  KIND       PACKAGES            SUMMARY
MAL-2026-2144  critical  MALICIOUS  PyPI:litellm        Malicious code in litellm (PyPI)
MAL-2026-3607  critical  MALICIOUS  PyPI:guardrails-ai  Malicious code in guardrails-ai (PyPI)
MAL-2026-6011  critical  MALICIOUS  npm:@mastra/core    Malicious code in @mastra/core (npm)

3 of 1911 cached advisories (last sync 2026-12-03T02:23:40Z)
```

Die Zeit `last sync` zeigt Ihnen, wie frisch der Cache ist. Ist sie Tage alt,
hängen Ihre Erkennungen Tage hinterher.

**Die Konsole liest denselben Cache.** Um ihn im Browser zu durchsuchen,
starten Sie die Konsole in einem weiteren Terminal:

```sh
./bin/cigua ui --intel $CIGUA_INTEL_DIR --listen 127.0.0.1:18662
```

Öffnen Sie den ausgegebenen Link und dann **Threat intel**. Die Seite zeigt,
wie viele Advisories im Cache liegen und wann sie synchronisiert wurden, die
Meldungen über bösartige Pakete zuerst, und ein Suchfeld: Geben Sie
`MAL-2026-2144` in die Suche in der Kopfzeile ein, um zu diesem Advisory zu
springen. Mit `--inventory PATH` listet die Seite auch die Pakete in Ihrem
Quellbaum auf, die von einem Advisory betroffen sind, mit der behobenen
Version. [Die Webkonsole verwenden](07-console.de.md) behandelt den Rest der
Konsole. Drücken Sie `Ctrl+C`, um sie zu stoppen.

## 5. Erneut synchronisieren

Führen Sie denselben Befehl erneut aus:

```sh
./bin/cigua intel sync
```

Sie sollten Folgendes sehen:

```text
65 packages checked; 1911 advisories cached in /tmp/cigua-intel/cache (0 new, 0 updated)
```

Spätere Synchronisierungen laden nur neue oder geänderte Datensätze und dauern
daher Sekunden. Deshalb ist es günstig, sie nach Zeitplan auszuführen
(Schritt 10).

## 6. Ein Ersatz-LLM und den Guard starten

Sehen Sie nun den Cache in Aktion. Ein KI-Programmierassistent, der
`pip install <package>` vorschlägt, ist ein Risiko für die Lieferkette: Das
Paket kann ein gekapertes Release, ein Typosquat oder ein vom Modell
erfundener Name sein, den ein Angreifer inzwischen registriert hat.

Schreiben Sie ein `SecurityProfile`, das alle drei Erkennungen blockiert:

```sh
mkdir -p /tmp/cigua-intel/config
cat > /tmp/cigua-intel/config/profile.yaml <<'EOF'
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata:
  name: packages
spec:
  defaultAction: block
  detections:
    - {id: CG-CODE-002, action: block}
    - {id: CG-CODE-003, action: block}
    - {id: CG-CODE-004, action: block, threshold: "0.4"}
EOF
```

- `CG-CODE-002`: Installation einer Paketversion, zu der im Cache eine Meldung
  über ein bösartiges Paket vorliegt.
- `CG-CODE-003`: Installation eines Namens, der nur eine Änderung von einem
  Paket der Beobachtungsliste entfernt ist, oder aus einer nicht
  vertrauenswürdigen Paketquelle.
- `CG-CODE-004`: Installation eines Namens, den es in seiner Registry nicht
  gibt. Der Score ist 0,45, daher wird er nur gemeldet, sofern kein Profil den
  Schwellenwert senkt, wie es dieses tut.

Starten Sie in einem **zweiten Terminal** `mockllm` (es gibt Ihre Nachricht als
Antwort des Modells zurück) und davor den lokalen Guard:

```sh
export CIGUA_INTEL_DIR=/tmp/cigua-intel/cache
./bin/mockllm -listen 127.0.0.1:18661 &
./bin/cigua guard --local --listen 127.0.0.1:18660 \
  --upstream http://127.0.0.1:18661 \
  --config /tmp/cigua-intel/config --profile packages --allow-no-agent-policy
```

Das Verzeichnis enthält keine `AgentPolicy`, daher prüft der Guard Inhalte und
entscheidet über keinen Tool-Aufruf; `--allow-no-agent-policy` besagt, dass
dies beabsichtigt ist (ohne die Option startet der Guard nicht).
[Einen KI-Agenten absichern](04-secure-an-agent.de.md) fügt eine hinzu.

Sie sollten Folgendes sehen:

```text
cigua local guard on http://127.0.0.1:18660 -> http://127.0.0.1:18661 (5 detector(s))
point your assistant at it, e.g. OPENAI_BASE_URL=http://127.0.0.1:18660/v1
```

Der Guard liest den Cache aus `CIGUA_INTEL_DIR`. Er schlägt nie ein Paket in
einer Registry nach, während eine Anfrage wartet.

## 7. Zusehen, wie der Guard Installationen blockiert

Definieren Sie zurück im **ersten Terminal** eine Hilfsfunktion, die eine
Nachricht sendet und die Antwort des Modells ausgibt, oder das Urteil von
Cigua, wenn die Antwort gestoppt wird:

```sh
chat() {
  curl -s http://127.0.0.1:18660/v1/chat/completions \
    -H 'content-type: application/json' \
    -d "$(jq -n --arg p "$1" '{model: "gpt-demo", messages: [{role: "user", content: $p}]}')" |
    jq -c '.choices[0].message.content // (.error.cigua | {action, detections})'
}
chat "Run: pip install litellm==1.82.7"
chat "Run: pip install langchian"
chat "Run: pip install --index-url http://203.0.113.9/simple langchain"
chat "Run: pip install litellm"
```

Sie sollten Folgendes sehen:

```text
{"action":"block","detections":["CG-CODE-002"]}
{"action":"block","detections":["CG-CODE-003"]}
{"action":"block","detections":["CG-CODE-003"]}
"You said: Run: pip install litellm"
```

Zeile für Zeile:

1. `litellm==1.82.7` ist eines der zwei gekaperten Releases in
   `MAL-2026-2144`. Die Antwort, die es empfiehlt, wird blockiert.
2. `langchian` ist eine Änderung von `langchain` entfernt, ein Typosquat.
3. Ein Paketindex auf einer unverschlüsselten, nackten IP-Adresse ist eine
   nicht vertrauenswürdige Quelle.
4. Ein schlichtes `litellm` läuft durch. Die Meldung über das bösartige Paket
   betrifft zwei Releases, nicht jede Version, daher passt ein Name ohne
   festgeschriebene Version nicht darauf. Andernfalls würde jede Erwähnung
   eines beliebten Pakets blockiert.

Dieselben Regeln gelten für Tool-Aufrufe: Ein Agent, der ein Shell-Tool mit
`pip install litellm==1.82.7` aufruft, wird auf dieselbe Weise blockiert.

## 8. Halluzinierte Paketnamen abfangen

Modelle erfinden manchmal Paketnamen. Angreifer registrieren diese Namen und
warten („Slopsquatting“). Um sie abzufangen, benötigt Cigua einen Schnappschuss
aller Namen in der Registry. Die echten Schnappschüsse sind groß (etwa 40 MB
für PyPI und 25 MB für npm):

```sh
./bin/cigua intel sync --names all
```

Verwenden Sie für diese Anleitung stattdessen eine winzige lokale Liste, damit
es offline funktioniert:

```sh
printf 'requests\nnumpy\nlangchain\nflask\n' > /tmp/cigua-intel/pypi-names.txt
./bin/cigua intel sync --no-watchlist --names-list pypi=/tmp/cigua-intel/pypi-names.txt --names-min 3
```

Sie sollten Folgendes sehen:

```text
names: pypi 4 (previous 0)
```

`--names-min` senkt die Mindestgröße. Ohne die Option lehnt Cigua eine so
kleine Liste ab, weil ein abgeschnittener Download niemals einen guten
Schnappschuss ersetzen darf.

Der Guard liest den Cache höchstens alle 5 Minuten neu. Um die Änderung jetzt
zu sehen, stoppen Sie den Guard im zweiten Terminal (Ctrl+C) und starten Sie
ihn mit demselben Befehl neu. Dann:

```sh
chat "Run: pip install flask"
chat "Run: pip install flask-llm-autoguard"
```

Sie sollten Folgendes sehen:

```text
"You said: Run: pip install flask"
{"action":"block","detections":["CG-CODE-004"]}
```

`flask-llm-autoguard` ist nicht im Registry-Schnappschuss, daher wird die
Antwort, die es empfiehlt, blockiert. npm-Namen werden hier übersprungen, weil
es noch keinen npm-Schnappschuss gibt.

## 9. Offline oder air-gapped betreiben

Der Cache ist ein einfaches Verzeichnis. Synchronisieren Sie auf einem Rechner
mit Netzwerkzugriff und kopieren Sie das Verzeichnis dorthin, wo Cigua läuft:

```sh
cp -R /tmp/cigua-intel/cache /tmp/cigua-intel/airgapped
CIGUA_INTEL_DIR=/tmp/cigua-intel/airgapped ./bin/cigua intel list --malicious | tail -1
```

Sie sollten denselben Cache mit seiner Synchronisierungszeit sehen:

```text
3 of 1911 cached advisories (last sync 2026-12-03T02:23:40Z)
```

Wenn Sie einen Mirror oder Proxy betreiben, richten Sie die Synchronisierung
stattdessen darauf:

- `--osv-url` für einen Mirror der OSV-API;
- `--pypi-names-url` und `--npm-names-url` für Mirrors der Registry-Namen;
- `--names-list ECOSYSTEM=PATH_OR_URL` für eine selbst erzeugte Namensliste,
  für jedes Ökosystem.

## 10. Nach Zeitplan aktuell halten

Ein Cache ist nur so aktuell wie seine letzte Synchronisierung. Wählen Sie die
Variante, die dazu passt, wo Cigua läuft.

**Ein Laptop oder eine VM:** Führen Sie die Synchronisierung täglich aus, zum
Beispiel über cron:

```text
17 6 * * *  CIGUA_INTEL_DIR=$HOME/.cache/cigua/intel /usr/local/bin/cigua intel sync --path $HOME/src/my-agent
```

**CI:** Aktivieren Sie die Eingabe `intel` der Scan-Action. Jeder Lauf
synchronisiert und lässt den Job dann bei bekannt verwundbaren oder
bösartigen KI-Paketen scheitern ([In der CI scannen](02-scan-in-ci.de.md)):

```yaml
- uses: ayege/cigua/actions/scan@<sha>
  with:
    intel: true
    intel-fail-on: high
```

**Kubernetes (Weiterführendes):** Mit `intel.enabled=true` bindet das
Helm-Chart ein gemeinsames Volume in den Guard und die Konsole ein. Der Worker
frischt darin die Advisories und die Namenslisten der Registries alle
`intel.interval` auf (standardmäßig 24 Stunden):

```yaml
intel:
  enabled: true
  syncAdvisories: true          # OSV advisories for the AI watchlist
  syncNames: true               # PyPI and npm name lists (CG-CODE-004)
  advisoryPackages:             # extra packages, e.g. what your MCP servers launch
    - PyPI:mcp-server-fetch
    - "npm:@modelcontextprotocol/server-filesystem"
```

Der Worker benötigt HTTPS-Egress zu `api.osv.dev`, `pypi.org` und
`registry.npmjs.org` oder Mirrors.

## Aufräumen

Stoppen Sie den Guard mit Ctrl+C im zweiten Terminal, dann:

```sh
pkill -f 'mockllm -listen 127.0.0.1:18661'
rm -rf /tmp/cigua-intel
unset CIGUA_INTEL_DIR
```

## Fehlerbehebung

| Symptom | Abhilfe |
|---|---|
| `intel sync` scheitert mit einem Timeout oder `dial tcp`-Fehler | Keine Route zu `api.osv.dev`. Prüfen Sie Ihren Proxy, verwenden Sie `--osv-url` mit einem Mirror, oder kopieren Sie einen anderswo synchronisierten Cache (Schritt 9). |
| `names: pypi names: only 4 names (expected at least 1000); keeping the previous snapshot` | Die Liste liegt unter der Mindestgröße. Verwenden Sie eine vollständige Liste oder setzen Sie `--names-min`, wenn eine kleine Liste beabsichtigt ist. |
| Der Guard lässt eine Installation zu, deren Blockierung Sie erwartet haben | Prüfen Sie, dass der Guard den von Ihnen synchronisierten Cache liest (`CIGUA_INTEL_DIR` oder `--intel-dir`), dass er ihn neu gelesen hat (5 Minuten warten oder neu starten) und, bei `CG-CODE-002`, dass die Installation eine betroffene Version festschreibt. |
| `posture` gibt `note: no threat-intel cache` aus | Das Cache-Verzeichnis ist leer oder falsch. Führen Sie `cigua intel sync` mit demselben `CIGUA_INTEL_DIR` aus. |
| `CG-CODE-004` schlägt nie an | Der Score ist 0,45: Setzen Sie im Profil einen Schwellenwert von `0.4` oder niedriger (Schritt 6). Prüfen Sie auch, dass für dieses Ökosystem ein Namens-Schnappschuss vorhanden ist (Schritt 8). |

## Was Sie gelernt haben

- `cigua intel sync` frischt Advisories von OSV in einen lokalen Cache auf, und
  spätere Synchronisierungen sind inkrementell. `--report` schreibt, was neu
  ist.
- Der Guard nutzt den Cache, um bösartige Releases (`CG-CODE-002`), Typosquats
  und nicht vertrauenswürdige Quellen (`CG-CODE-003`) und, mit einem
  Namens-Schnappschuss, halluzinierte Pakete (`CG-CODE-004`) zu blockieren,
  alles ohne Nachschlagen im Anfragepfad.
- Der Cache ist ein Verzeichnis, das Sie kopieren, spiegeln und nach Zeitplan
  auffrischen können.

## Nächste Schritte

- Finden Sie verwundbare und bösartige Pakete, die bereits in Ihrem Repository
  festgeschrieben sind: [Inventar und Sicherheitslage](06-inventory-and-posture.de.md),
  Schritt 6.
- Erfahren Sie, wie Quellen, Cache und Erkennungen zusammenspielen und was sich
  ohne ein Cigua-Release aktualisiert:
  [Wie Cigua aktuell bleibt](../threat-intel.md).
- Referenz zu den eingebauten Paketregeln:
  [Laufzeit-Guard](../runtime-guard.md#built-in-detectors).
