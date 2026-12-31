<!-- translated from docs/guides/01-getting-started.md at ea50e4ec06b3ae1a7edda36f83c8a5c992336acf -->
# Erste Schritte mit Cigua

In diesem Tutorial installieren Sie Cigua, prüfen, ob es laufen kann, scannen
zwei kleine Agenten-Repositories, lesen einen Befund und beheben ihn, richten
Cigua in Ihrem eigenen Repository ein und fügen es zu CI hinzu. Ein
Beispiel-Repository ist voller Probleme (eine bösartige Modelldatei, ein
vergiftetes MCP-Tool, ein offengelegter API-Schlüssel). Das andere ist sauber.

Alles läuft auf Ihrem Rechner. Sie benötigen weder Docker noch Kubernetes noch
einen LLM-API-Schlüssel. Die Scans dieser Anleitung führen keinen Netzwerkaufruf
aus.

> **Status:** Teil von v0.1, dem Scanner und dem CI-Gate, veröffentlicht als
> v0.1.1.
>
> **Dauer:** 20 Minuten
>
> **Sie benötigen:** einen Klon dieses Repositorys, Go 1.21 oder neuer und `make`. Python 3.10 oder neuer (`python3`) wird zum Scannen von Modelldateien benötigt (der Pickle-Scanner ist ein Python-Skript; das `python3` des mitgelieferten macOS ist 3.9)
>
> **Sie lernen:**
> - wie Sie Cigua installieren und die Installation mit `cigua doctor` prüfen
> - wie Sie ein Repository scannen, einen Befund lesen und beheben
> - wie das Gate mit Bestanden/Fehlgeschlagen den Exit-Code bestimmt
> - wie Sie Cigua mit `cigua init` zu Ihrem Repository und zu GitHub Actions
>   hinzufügen
> - wie Sie die Befunde akzeptieren, die ein Repository bereits hat

## 1. Cigua installieren

Diese Anleitung scannt die Beispiel-Repositories eines Klons und baut Cigua
daher aus diesem Klon. Das Release v0.1.1 lässt sich ohne Klon installieren
(Liste unten). Im Wurzelverzeichnis des Repositorys:

```sh
make build
./bin/cigua version
```

Sie benötigen Go 1.21 oder neuer (er lädt die Go-1.27-Toolchain, die `go.mod`
festschreibt) und `make`.

Sie sollten die Version sehen und den Commit, aus dem die Binärdatei gebaut
wurde (eine außerhalb eines Git-Checkouts gebaute Binärdatei gibt nur die
Version aus):

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` schreibt `cigua` und seine eingebauten Scanner nach `bin/`. Die
Go-Toolchain lädt die festgeschriebene Go-Version, falls Ihre älter ist.

<details markdown="1">
<summary>Das Release v0.1.1 installieren</summary>

Jeder Weg liefert dasselbe `cigua` mit beiden Referenz-Scannern. Wenn Sie auf
eine dieser Arten installieren, verwenden Sie `cigua`, wo diese Anleitung
`./bin/cigua` sagt.

| Installation | Befehl | Benötigt |
|---|---|---|
| Installationsskript (Linux, macOS) | `CIGUA_VERSION=0.1.1 sh install-cigua.sh`, nachdem Sie es vom Release-Tag heruntergeladen haben | `curl`, `cosign` |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.1 scan .` | Docker |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.1` | Go 1.21 oder neuer (er lädt die Go-1.27-Toolchain, die `go.mod` festschreibt), Python 3.10 oder neuer |
| Homebrew | `brew install Ayege/tap/cigua` | Homebrew |

Die [README](../../README.de.md#start-here-scan-a-repository) enthält die genauen
Befehle für das Installationsskript. Es installiert nichts, wenn der Download
nicht zu den Prüfsummen passt, die der Release-Workflow signiert hat. Das
Docker-Image läuft als Benutzer 65532: Geben Sie unter Linux `docker run` für
`cigua ci`, das `cigua.sarif` in den eingehängten Ordner schreibt, Ihren
Benutzer mit (`--user "$(id -u):$(id -g)"`).

</details>

## 2. Prüfen, ob Cigua laufen kann

```sh
./bin/cigua doctor
```

`cigua doctor` führt jeden Scanner auf einem leeren Ordner aus, lädt das Profil
und versucht, die Dateien zu schreiben, die `cigua ci` schreibt. Es führt keinen
Netzwerkaufruf aus und entfernt, was es angelegt hat; ein `cigua` aus
`go install` schreibt seinen eingebauten Pickle-Scanner in Ihren Cache-Ordner,
so wie es sein erster Scan täte (ADR-0078). Ein gesunder Rechner sieht so aus
(Ihre Pfade und Versionen weichen ab; ein `cigua` aus `go install` hat keine
Scanner-Dateien neben sich und meldet `built into cigua`):

```text
ok    version        cigua 0.0.0-dev (go1.27.5, linux/amd64, commit 1a2b3c4d5e6f)
ok    agent-config   /home/you/Cigua/bin/cigua-agent-config-scanner
ok    pickle         /home/you/Cigua/bin/cigua-pickle-scanner, Python 3.13.1
ok    profile        built-in default loads (profile default, fail on high)
ok    output         can write cigua.sarif in /home/you/Cigua
ok    network        not needed: a scan reads files and calls no service

All checks passed. Next: cigua scan .
```

Wenn etwas nicht stimmt, steht in der Zeile `FAIL`, und die nächste Zeile sagt,
wie es zu beheben ist. Ohne `python3` zum Beispiel (ein `python3` älter als 3.10
ergibt `python3 is Python 3.9.6` und dieselbe Behebung):

```text
FAIL  pickle         /home/you/Cigua/bin/cigua-pickle-scanner: python3 not found
      fix: install Python 3.10 or later (Debian 12 or Ubuntu 22.04 and later: apt install python3; macOS: brew install python; ...)
```

Der Exit-Code ist `0`, wenn nichts zu beheben ist, und sonst `1`.

## 3. Ein verwundbares Repository scannen

[`examples/vulnerable-agent-repo`](../../examples/vulnerable-agent-repo)
sieht aus wie ein typisches KI-Agenten-Projekt: eine MCP-Client-Konfiguration,
ein MCP-Tool-Manifest, ein Agent Skill, eine `AGENTS.md`, ein System-Prompt und
eine Modelldatei. Jedes davon verbirgt ein Problem. Scannen Sie es:

```sh
./bin/cigua scan examples/vulnerable-agent-repo
```

Sie sollten 22 Befunde sehen, nach Schweregrad sortiert, und ein
fehlgeschlagenes Gate:

![Terminalausgabe von cigua scan: eine Tabelle mit 22 Befunden von critical bis low, dann "Gate FAILED (profile default, fail on high)" mit acht Gründen](../assets/guides/01-scan.png)

Jede Zeile ist ein Befund:

| Spalte | Bedeutung |
|---|---|
| `SEVERITY` | `critical`, `high`, `medium` oder `low` |
| `DETECTION` | Die Detection-ID, etwa `CG-SC-001`. Jede Oberfläche von Cigua (CLI, CI, Laufzeit-Guard, Konsole) verwendet dieselben IDs |
| `LOCATION` | Datei und Zeile |
| `SOURCE` | Der Scanner, der ihn gefunden hat: `pickle` für Modelldateien, `agent-config` für MCP-Konfigurationen, Skills, `AGENTS.md` und Prompts |
| `MESSAGE` | Was falsch ist, in schlichten Worten |

Diese Zeile besagt zum Beispiel, dass die Modelldatei einen Shell-Befehl
ausführt, sobald jemand sie lädt:

```text
critical  CG-SC-001  examples/vulnerable-agent-repo/models/classifier.pkl  pickle  pickle imports os.system: arbitrary code execution when loaded
```

## 4. Eine Detection-ID nachschlagen

Die Detection-IDs stammen aus einem Katalog. Schlagen Sie die zwei kritischen
IDs aus dem Scan nach:

```sh
./bin/cigua catalog | grep -E 'CG-SC-001|CG-SC-008'
```

Sie sollten sehen:

```text
CG-SC-001   critical  supply_chain     Unsafe deserialization in model file  [LLM03:2025 LLM04:2025 LLM04:2026 LLM05:2026 ASI04 AML.T0011.000 AML.T0010 AML.T0148]
CG-SC-008   critical  supply_chain     MCP tool poisoning (instructions hidden in tool metadata)  [LLM01:2025 LLM01:2026 ASI04 AML.T0110.000]
```

Die eckigen Klammern ordnen jede Detection öffentlichen Frameworks zu:

- `LLM01:2025`: die OWASP Top 10 for LLM Applications 2025, für bestehende
  Berichte beibehalten
- `LLM01:2026`: dasselbe Risiko in den OWASP Top 10 for LLM Applications 2026
- `ASI04`: die OWASP Top 10 for Agentic Applications
- `AML.T0110.000`: eine MITRE-ATLAS-Technik (AI Agent Tool Poisoning:
  Definition and Instructions)

Verwenden Sie diese IDs, wenn Sie einen Befund an Ihr Sicherheitsteam melden
oder ihn einer Kontrolle zuordnen. Führen Sie `./bin/cigua catalog` ohne `grep`
aus, um alle 77 IDs aufzulisten.

## 5. Das Gate verstehen

Prüfen Sie den Exit-Code des Scans:

```sh
./bin/cigua scan examples/vulnerable-agent-repo > /dev/null 2>&1; echo "exit code: $?"
```

Sie sollten sehen:

```text
exit code: 1
```

Die letzten Zeilen des Scans erklären, warum:

```text
Gate FAILED (profile default, fail on high):
  - critical CG-SC-001 at examples/vulnerable-agent-repo/models/classifier.pkl (pickle)
  ...
```

Ein *Gate* entscheidet, ob ein Scan bestanden wird. Das Standard-
`SecurityProfile` schlägt bei jedem Befund mit Schweregrad `high` oder höher
fehl. Befunde mit medium und low werden gemeldet, lassen den Scan aber nicht
scheitern. Diesen Schwellenwert ändern Sie in
[Ein Repository scannen und CI absichern](02-scan-in-ci.de.md).

Die Exit-Codes sind für jeden Scan-Befehl gleich:

| Exit-Code | Bedeutung |
|---|---|
| `0` | Das Gate wurde bestanden |
| `1` | Das Gate ist fehlgeschlagen |
| `2` | Cigua konnte nicht laufen (falscher Pfad, fehlerhaftes Profil). Ein Scanner, der fehlschlägt, ergibt nicht `2`: Eine nicht gescannte Datei ist keine saubere, also schlägt das Gate fehl (`1`) und nennt den Scanner |

## 6. Ein sauberes Repository scannen

[`examples/clean-agent-repo`](../../examples/clean-agent-repo) enthält dieselben
Arten von Dateien, sicher geschrieben. Scannen Sie es:

```sh
./bin/cigua scan examples/clean-agent-repo; echo "exit code: $?"
```

Sie sollten sehen:

```text
No findings.
note: there is no skill indicator feed in the cache: skills were checked by the rules alone, not against known malicious skills (docs/threat-intel.md)
exit code: 0
```

Der Hinweis ist normal und ändert das Ergebnis nicht: Noch ist kein Feed
[bekannter bösartiger Skills](../threat-intel.md#known-malicious-skills)
veröffentlicht. Cigua gibt ihn einmal je Scan auf stderr aus, und
`--no-indicators` schaltet ihn ab.

## 7. Einen Befund im eigenen Projekt lesen und beheben

Richten Sie Cigua nun auf ein eigenes Repository:

```sh
./bin/cigua scan /path/to/your/project
```

Ein häufiger erster Befund ist eine MCP-Konfiguration, die ein Token enthält und
einen Server ohne Version startet. Um zu sehen, wie das aussieht, legen Sie eine
an:

```sh
mkdir -p /tmp/my-project
cat > /tmp/my-project/.mcp.json <<'EOF'
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"}
    }
  }
}
EOF
./bin/cigua scan /tmp/my-project
```

Sie sollten sehen:

```text
SEVERITY  DETECTION  LOCATION                     SOURCE        MESSAGE
high      CG-SC-005  /tmp/my-project/.mcp.json:6  agent-config  plaintext GitHub token
medium    CG-SC-010  /tmp/my-project/.mcp.json:3  agent-config  MCP server "github": package @modelcontextprotocol/server-github is not pinned to a version (supp...

Gate FAILED (profile default, fail on high):
  - high CG-SC-005 at /tmp/my-project/.mcp.json (agent-config)
```

Zwei Probleme:

- `CG-SC-005`: Jeder, der das Repository lesen kann, kann das Token verwenden.
- `CG-SC-010`: `npx -y` führt die Version des Servers aus, die heute die neueste
  ist. Wird dieses Paket gekapert, führt Ihr Assistent den gekaperten Code aus.

Beheben Sie beides: Lesen Sie das Token aus der Umgebung und schreiben Sie die
Version fest:

```sh
cat > /tmp/my-project/.mcp.json <<'EOF'
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"}
    }
  }
}
EOF
./bin/cigua scan /tmp/my-project
```

Sie sollten sehen:

```text
No findings.
```

Löschen Sie das Beispiel, wenn Sie fertig sind: `rm -rf /tmp/my-project`.

> **Tip:** Haben Sie in Ihrem Projekt etwas gefunden, das Cigua übersehen hat,
> oder einen Befund, der falsch ist?
> [Eröffnen Sie ein Issue](https://github.com/Ayege/Cigua/issues).
> Übersehene Angriffe und False Positives werden zu Bench-Testfällen.

## 8. Cigua in Ihrem Repository einrichten

`cigua init` schreibt die zwei Dateien, die ein Repository benötigt: ein
`SecurityProfile` als Ausgangspunkt und einen GitHub-Actions-Workflow. Führen
Sie es im obersten Verzeichnis des Repositorys aus, das Sie scannen möchten.
Sehen Sie zuerst nach, was es schreiben würde:

```sh
cd /path/to/your/project
cigua init --dry-run
```

Sie sollten das Profil `.cigua/profile.yaml` sehen, das dem Beispielprofil
`default` entspricht (Gate schlägt bei `high` fehl; verwenden Sie
`--profile strict`, um bei `medium` und bei Modelldateien, die kein Scanner
lesen konnte, fehlzuschlagen), sowie den Workflow
`.github/workflows/cigua.yml`:

```text
--- would write .github/workflows/cigua.yml
name: cigua
on:
  pull_request:
  push:
    branches: [main]

# No token permission by default; the job asks for what it needs.
permissions: {}
```

Der Job fordert `contents: read` und `security-events: write` an (um Befunde in
das Code Scanning hochzuladen), checkt aus, ohne das Token zu behalten, und
schreibt beide Actions auf einen vollständigen Commit fest. Ein Release-Build
von Cigua nennt seinen eigenen Release-Commit; übergeben Sie
`--action-ref <40-character SHA>`, um einen anderen zu nennen. Ein Tag oder ein
kurzer SHA wird abgelehnt, weil ein Tag verschoben werden kann. Schreiben Sie
dann die Dateien:

```sh
cigua init
```

`cigua init` überschreibt nie eine Datei: Eine vorhandene wird als `kept`
gemeldet, und `--force` ersetzt sie. Es prüft jeden Ordner, bevor es etwas
schreibt, und schreibt nichts, wenn `.github` oder `.cigua` ein Link aus dem
Repository hinaus oder kein Ordner ist. Es gibt aus, was es geschrieben hat, und
den nächsten Befehl:

```text
wrote .cigua/profile.yaml
wrote .github/workflows/cigua.yml

Next: cigua scan --profile .cigua/profile.yaml .
```

`cigua scan .` allein verwendet das eingebaute Standardprofil, das dieselbe
Datei ist; übergeben Sie `--profile`, um Ihres zu verwenden. Die Action liest
`.cigua/profile.yaml`.
[Ein Repository scannen und CI absichern](02-scan-in-ci.de.md) macht von hier aus
weiter.

## 9. Vorhandene Befunde eines Repositorys akzeptieren

Ein Repository, das seit einem Jahr läuft, hat bereits Befunde, und ein Gate,
das bei allen fehlschlägt, wird abgeschaltet. `cigua baseline` schreibt die
Befunde, die Sie heute haben, in eine Datei, und `cigua ci --baseline` schlägt
dann nur bei Neuem fehl:

```sh
./bin/cigua baseline examples/vulnerable-agent-repo -o /tmp/cigua-baseline.json
./bin/cigua ci examples/vulnerable-agent-repo --baseline /tmp/cigua-baseline.json --sarif ''
```

Der zweite Befehl endet mit:

```text
RESULT: PASS
```

Committen Sie die Baseline-Datei, um sie zu übernehmen. Ausnahmen mit
Verantwortlichem und Ablaufdatum und ein Modus, der einen Pull Request nur wegen
dessen scheitern lässt, was er hinzufügt, stehen in
[Ein Repository scannen und CI absichern](02-scan-in-ci.de.md#10-turn-the-gate-on-in-an-existing-repository).

## 10. Die CI-Variante des Scans ausführen

`cigua ci` führt denselben Scan aus und dazu, was ein CI-Job benötigt: eine
Kopfzeile mit dem Profil, eine SARIF-Datei für das Code Scanning und eine klare
`RESULT`-Zeile.

```sh
./bin/cigua ci examples/clean-agent-repo --sarif /tmp/cigua.sarif
```

Sie sollten sehen:

```text
Cigua 0.0.0-dev | profile default | plugins built-in | fail on high

No findings.
note: there is no skill indicator feed in the cache: skills were checked by the rules alone, not against known malicious skills (docs/threat-intel.md)

RESULT: PASS
```

Der SARIF-Bericht liegt in `/tmp/cigua.sarif`. Ohne `--sarif` schreibt
`cigua ci` `cigua.sarif` in das aktuelle Verzeichnis. In GitHub Actions führt der
Workflow, den `cigua init` geschrieben hat (Schritt 8), diesen Scan bei jedem
Pull Request aus, lädt das SARIF in das Code Scanning hoch und lässt den Check
fehlschlagen, wenn das Gate fehlschlägt.

## 11. Prüfen, was Cigua abdeckt

Ein Scanner, der nichts findet, beruhigt nur, wenn er nach den richtigen Dingen
sucht. `cigua coverage` listet jede Detection-ID auf und sagt, wie sie abgedeckt
ist:

```sh
./bin/cigua coverage
```

Die letzten Zeilen fassen das Ergebnis zusammen:

```text
3 deterministic, 10 covered, 10 below target, 27 not covered. Nothing is shown as protected without evidence (ADR-0018).
```

Ohne Konfiguration sind viele IDs `not-covered`. Die meisten davon sind
Laufzeit-Bedrohungen wie Prompt-Injection, die den Laufzeit-Guard und seine
Policies benötigen. Richten Sie `coverage` auf die Beispielkonfiguration des
Guards, um den Unterschied zu sehen:

```sh
./bin/cigua coverage --config examples/guard/config --plugins examples/guard/plugins.yaml
```

![Terminalausgabe von cigua coverage mit der Beispielkonfiguration des Guards: eine Zeile je Detection-ID mit Status deterministic, covered, below-target oder not-covered und eine Zusammenfassung mit 7 deterministic, 10 covered, 12 below target, 18 not covered](../assets/guides/01-coverage.png)

Hier führt nichts die zwei Plugins dieser Datei aus, ihre IDs gelten daher nur
als konfiguriert:

```text
7 deterministic, 10 covered, 12 below target, 18 not covered. Nothing is shown as protected without evidence (ADR-0018).
3 more are configured only: a plugin that is not known to answer is no coverage (pass --probe to ask the Detector plugins).
```

Jeder Status bedeutet:

| Status | Bedeutung |
|---|---|
| `deterministic` | Eine Regel erzwingt es, etwa eine `AgentPolicy`. Sie hängt nicht von einem Klassifikator ab |
| `covered` | Ein Detektor oder Scanner behandelt es und erreicht sein gemessenes Ziel |
| `below-target` | Ein Detektor existiert, ist aber nicht gemessen oder verfehlt sein Ziel. Die Spalte `NOTE` sagt, welches von beidem |
| `configured` | Ein Plugin aus `--plugins` würde sein Ziel erreichen, aber nichts hat gezeigt, dass es antwortet. Übergeben Sie `--probe`, um jedes Detector-Plugin zu fragen; eines, das antwortet, wird als `covered` bewertet |
| `not-covered` | In diesem Setup behandelt es nichts |

Die letzte Zeile zählt Posture-Befunde über das Setup selbst. `CG-POS-020`
bedeutet zum Beispiel, dass eine kritische Detection nur von einem
Klassifikator abhängt, ohne deterministische Kontrolle dahinter.

> **Note:** „Measured on internal suites only“ bedeutet, dass Cigua den
> Detektor auf eigenen Seed-Daten getestet hat, nicht auf einem externen
> Datensatz. Wie Detektoren gemessen werden, steht unter
> [Cigua Bench](../bench.md).

## Fehlerbehebung

| Symptom | Behebung |
|---|---|
| `make build` schlägt mit `go: command not found` fehl | Installieren Sie Go 1.21 oder neuer von [go.dev/dl](https://go.dev/dl/) |
| `stat <path>: no such file or directory` und Exit-Code `2` | Führen Sie die Befehle vom Wurzelverzeichnis des Repositorys aus, oder übergeben Sie einen absoluten Pfad |
| Eine Zeile `scanner ... failed` in den Gründen des Gates | Ein Scanner konnte nicht laufen, daher lässt Cigua das Gate fehlschlagen: Eine nicht gescannte Datei ist keine saubere. Führen Sie `cigua doctor` aus: Es nennt den Scanner und die Behebung. Ohne `python3` lautet die Zeile `python3 not found: the pickle scanner ... needs it`, mit einem `python3` älter als 3.10 `python3 is Python 3.9.6: the pickle scanner ... needs Python 3.10 or later`, und die Modelldateien, die es nicht prüfen konnte, werden als `CG-SC-011`-Befunde aufgeführt |
| `cigua: command not found` | Verwenden Sie `./bin/cigua`, oder nehmen Sie `bin/` in Ihren `PATH` auf: `export PATH="$PWD/bin:$PATH"`. Das Installationsskript gibt den Pfad aus, in den es installiert hat (`./.cigua/bin/cigua`) |
| `cigua init` meldet `kept` für eine Datei | Die Datei existiert, und `init` überschreibt nie. Sehen Sie sie an, oder führen Sie `cigua init --force` aus, um sie zu ersetzen |

## Was Sie gelernt haben

- `cigua scan` findet riskante MCP-Konfigurationen, vergiftete Tools und Skills,
  offengelegte Schlüssel und bösartige Modelldateien und meldet jedes als
  Detection-ID.
- `cigua doctor` prüft die Installation und sagt, wie jedes Problem zu beheben
  ist.
- Das Gate des `SecurityProfile` macht aus Befunden einen Exit-Code: `0`
  bestanden, `1` fehlgeschlagen, `2` Cigua konnte nicht laufen.
- `cigua init` richtet ein Repository für das Gate und für GitHub Actions ein,
  und `cigua baseline` akzeptiert die Befunde, die es bereits hat.
- `cigua coverage` zeigt mit Nachweisen, was geschützt ist und was nicht.

## Nächste Schritte

| Anleitung | Was Sie tun |
|---|---|
| [Ein Repository scannen und CI absichern](02-scan-in-ci.de.md) | Das Gate einstellen, eigene Regeln hinzufügen und Cigua in pre-commit und GitHub Actions ausführen |
| [Eine LLM-App schützen](03-protect-an-llm-app.de.md) | Den Laufzeit-Guard vor ein LLM setzen |
| [Einen Agenten absichern](04-secure-an-agent.de.md) | Kontrollieren, welche Tools ein Agent aufrufen darf |
| [Ihre App mit Red Teaming testen](05-red-team.de.md) | Ihre App angreifen und einen Risikowert von 0–100 erhalten |
| [Inventar und Sicherheitslage](06-inventory-and-posture.de.md) | Die KI-Assets in einer Codebasis finden und ihre Sicherheitslage prüfen |
| [Die Konsole verwenden](07-console.de.md) | Die Webkonsole öffnen |
| [Compliance-Nachweise erzeugen](08-compliance-evidence.de.md) | Einen signierten Nachweisbericht erzeugen |

Referenz: [Feature-Übersicht](../feature-map.md) ·
[Architektur](../architecture.md).
