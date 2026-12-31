---
hide:
  - navigation
  - toc
---
<!-- translated from docs/index.md at 77ab5cfbbfa73ed3bb7916eb3256841255cffea7 -->

<div class="cg-hero" markdown>

![Cigua](assets/logo-animated.svg#only-light){ .cg-hero__logo }
![Cigua](assets/logo-animated-dark.svg#only-dark){ .cg-hero__logo }

# Vergiftete KI-Werkzeuge vor dem Merge abfangen

Cigua ist ein Open-Source-Scanner für die Lieferkette von KI-Agenten. Ein Befehl
und ein CI-Gate lesen Agent-Skills, MCP-Konfigurationen und Modelldateien, bevor
sie installiert oder bereitgestellt werden.

[In 20 Minuten loslegen](guides/01-getting-started.de.md){ .md-button .md-button--primary }
[Ergebnisse ansehen](scanner-results.de.md){ .md-button }
[FAQ lesen](faq.de.md){ .md-button }

<p class="cg-hero__facts">Apache-2.0 · standardmäßig offline · kein Konto · Befunde als SARIF für GitHub Code Scanning</p>

</div>

![cigua ci auf examples/vulnerable-agent-repo: 22 Befunde und RESULT: FAIL](assets/scan.png){ .cg-shot }

<p class="cg-caption">Echte Ausgabe: <code>cigua ci</code> auf <a href="https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo">examples/vulnerable-agent-repo</a>.</p>

!!! note "Pre-1.0: v0.1.0 ist das erste Release"

    v0.1.1 ist veröffentlicht ([Installation](install.de.md)). Es umfasst den
    Scanner und das CI-Gate. Alles andere hier ist eine
    [Preview](#beyond-the-scanner-preview). Das Projekt hat einen Maintainer
    und noch kein externes Sicherheitsaudit; die [Roadmap](roadmap.md) sagt,
    was fertig ist, und [bekannte Lücken](known-gaps.md), was nicht.

## Was Cigua prüft

Ein Agent wird aus Dateien anderer Leute zusammengesetzt. Ein Reviewer liest sie
als Text, der Agent aber behandelt sie als Anweisungen und Code.

<div class="grid cards" markdown>

-   **Modelldateien**

    ---

    Code, der beim Laden der Datei ausgeführt wird: Pickle-Importe,
    Keras-Lambda-Layer, Chat-Templates, die aus ihrer Sandbox ausbrechen. Ein
    Format, das kein Scanner liest, wird aufgeführt und nicht stillschweigend
    durchgelassen.

-   **MCP-Konfigurationen**

    ---

    Server, die mehr starten, als sie sollten, etwa einen in eine Shell
    geleiteten Download oder einen Container mit dem Socket des Hosts, und
    vergiftete Tool-Beschreibungen.

-   **Agent Skills und `AGENTS.md`**

    ---

    Bösartige Skripte und Anweisungen, die ein gewöhnlicher Skill nicht gibt:
    einen Schlüssel lesen, ihn irgendwohin senden, es nicht erwähnen.

-   **Secrets**

    ---

    Tokens und API-Schlüssel, die in eine dieser Dateien geschrieben wurden.

</div>

Cigua ist kein Dependency-Scanner: Es sucht nicht nach CVEs in Ihren Paketen;
behalten Sie daher osv-scanner, Trivy oder Grype daneben
([wie sie sich unterscheiden](faq.de.md#how-is-it-different-from-osv-scanner-trivy-or-grype)).
Standardmäßig läuft der Scan offline. Das optionale `--judge claude` sendet den
Text von Skills an die Anthropic API
([was gesendet wird](guides/02-scan-in-ci.de.md#an-opt-in-llm-judge-for-skills)).

## Das eigene Projekt scannen

```sh
brew install Ayege/tap/cigua     # macOS or Linux
cd /path/to/your/project
cigua scan .
```

Kein Homebrew? Die [Installationsseite](install.de.md) bietet das signierte
Installationsskript, Docker, `go install` und einen Build aus dem Quellcode.

Ein Befund nennt seine Regel, die Datei und die Zeile:

```text
critical  CG-SC-004  .mcp.json:12  MCP server "installer": launch command pipes a download into a shell
critical  CG-SC-001  model.pkl     pickle imports os.system: arbitrary code execution when loaded
```

Der Exit-Code ist `0`, wenn das Gate bestanden wird, `1`, wenn es fehlschlägt,
und `2`, wenn Cigua nicht laufen konnte.

Keine Befunde? Klonen Sie das Repository und scannen Sie
[`examples/vulnerable-agent-repo`](https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo),
um zu sehen, wie ein schlechter Tag aussieht.

Weiter: [das 20-Minuten-Tutorial](guides/01-getting-started.de.md), dann
[Pull Requests in CI absichern](guides/02-scan-in-ci.de.md).

## Wie gut ist es?

Cigua wird neben anderen Open-Source-Scannern an Dateien gemessen, auf die es
nicht abgestimmt wurde, und auch die Niederlagen werden veröffentlicht. Die
neuesten Ergebnisse, neben dem besten anderen Scanner auf denselben Dateien,
Stand 2026-12-30:

| Frage | Cigua | Bester anderer Scanner | |
|---|---|---|---|
| **Modelldateien** | | | |
| Erkannte gefährliche Modell-Repositories | 100% (28 von 28) | 100% (modelscan) | 🟡 Gleichauf |
| Gemeldete sichere Modelldateien | 0.3% (9 von 3,263) | 0.6% (modelscan, 19 von 3,263) | 🟡 Gleichauf |
| **MCP-Server** | | | |
| Erkannte vergiftete Tool-Beschreibungen | 65% (51 von 78) | 59% (Cisco mcp-scanner) | 🟡 Gleichauf |
| Gemeldete echte Server | 0.3% (3 von 1,058) | 2.9% (Cisco mcp-scanner) | 🟢 Vorn |
| **Agent Skills** | | | |
| Erkannte bösartige Skills eines Benchmarks † | 66% (1,071 von 1,620) | 56% (agent-audit) | 🟢 Vorn |
| Davon die nur als Anweisungen geschriebenen † | 50% (237 von 472) | 11% (Cisco skill-scanner) | 🟢 Vorn |
| Erkannte bösartige Skills aus freier Wildbahn, zurückgehaltene Hälfte | 3.6% (1 von 28) | 28.6% (Cisco skill-scanner, 8 von 28) | 🔴 Zurück |

† Gemessen mit den Regeln der Korrekturrunde 4; die aktuellen Regeln wurden auf
jener zurückgehaltenen Aufteilung nicht bewertet.

!!! warning "Verlassen Sie sich noch nicht allein auf die Skill-Prüfung"

    Die zuletzt eingefrorenen Regeln erkannten 1 von 28 bösartigen Skills aus
    freier Wildbahn, aus denen keine Regel geschrieben wurde. Über alle
    vierzehn veröffentlichten Vergleiche liegt Cigua bei 4 vorn, bei 5
    gleichauf und bei 5 zurück.

Jeder Lauf, mit Versionen, Einstellungen und Intervallen, steht in den
[Scanner-Ergebnissen](scanner-results.de.md).

## Was den Scanner unterscheidet

<div class="grid cards" markdown>

-   **Ein Scan für alles, woraus ein Agent gebaut ist**

    ---

    Skills, MCP-Konfigurationen, Modelldateien und Secrets in einem Befehl mit
    einem Gate, nicht je ein Werkzeug.

-   **Er liest Anweisungen, nicht nur Code**

    ---

    Ein Skill kann mit schlichten Sätzen und ohne Skript Schaden anrichten.
    Cigua liest die Prosa eines Skills auf Anweisungen hin, die ein
    gewöhnlicher Skill nicht gibt.

-   **Offline, mit Regeln, die Sie lesen können**

    ---

    Standardmäßig kein Konto, kein Upload und kein Modellaufruf. Dieselbe
    Eingabe liefert immer dieselbe Antwort, und ein Befund nennt seine Regel.

-   **Ein Gate für ein Repository, das bereits Befunde hat**

    ---

    Eine Baseline, Ausnahmen mit Verantwortlichem und Ablaufdatum und
    `new-only`, alles vom Basis-Branch gelesen, sodass sich ein Pull Request
    nicht selbst genehmigen kann
    ([in CI scannen](guides/02-scan-in-ci.de.md)).

</div>

## Jenseits des Scanners (Preview)

Der Scanner und das CI-Gate sind das Release. Das Repository enthält außerdem
Previews für LLM-Anwendungen und Agenten: Sie funktionieren und sind getestet,
laufen aus einem Build aus dem Quellcode und sind keine Release-Artefakte.

![Der Cigua-Guard blockiert eine Prompt-Injection, schwärzt personenbezogene Daten und lässt sauberen Datenverkehr durch](assets/guard.gif){ .cg-shot }

<p class="cg-caption">Echte Ausgabe: der Guard vor einem LLM, mit den OWASP-Coraza-Regeln, Presidio- und Hugging-Face-Detektoren.</p>

<div class="grid cards" markdown>

-   **Eine LLM-Anwendung**

    ---

    Setzen Sie den Guard vor Ihr LLM: keine Codeänderung, nur eine neue
    Basis-URL. Er blockiert Injection und Jailbreaks, schwärzt personenbezogene
    Daten und stoppt Datenexfiltration.

    [Eine LLM-App schützen](guides/03-protect-an-llm-app.de.md) ·
    [Sie mit Red Teaming testen](guides/05-red-team.de.md)

-   **Agenten und MCP-Tools**

    ---

    Legen Sie fest, welche Tools ein Agent aufrufen darf. Cigua zeigt, aus
    welchem nicht vertrauenswürdigen Inhalt die Argumente eines privilegierten
    oder nach außen sendenden Aufrufs stammen, und hält genau diesen Aufruf für
    einen Menschen an.

    [Einen Agenten absichern](guides/04-secure-an-agent.de.md) ·
    [Was angehalten wird und was nicht](runtime-guard.md#what-flow-control-covers-the-coverage-statement)

-   **Inventar und Compliance**

    ---

    Erfassen Sie jedes Modell, jeden Agenten und jeden MCP-Server, entscheiden
    Sie Genehmigungen in der Konsole und erzeugen Sie signierte
    Compliance-Nachweise.

    [Inventar und Sicherheitslage](guides/06-inventory-and-posture.de.md) ·
    [Konsole](guides/07-console.de.md) ·
    [Compliance](guides/08-compliance-evidence.de.md)

-   **Öffentlich gemessene Erkennung**

    ---

    Jeder Detektor ist ein Plugin, das Cigua Bench auf öffentlichen Datensätzen
    bewertet. `cigua coverage` zeigt für jede Bedrohung, ob eine Regel, ein
    gemessener Detektor oder nichts sie abdeckt.

    [Cigua Bench](bench.md) ·
    [Ein Detektor-Plugin schreiben](guides/10-write-a-detector-plugin.md)

</div>

## Läuft dort, wo Sie sind

| Wo | Wie | Kubernetes nötig? |
|---|---|---|
| Ihr Laptop | Die CLI `cigua`, Pre-commit-Hooks, ein lokaler Guard für KI-Coding-Assistenten | Nein |
| CI | `cigua ci` und eine GitHub Action: SARIF ins Code Scanning, ein Gate mit Bestanden/Fehlgeschlagen | Nein |
| Vor einem LLM (Preview) | Der Guard als Reverse-Proxy oder die Scan API aus Ihrem Code | Nein |
| Produktion (Preview) | Envoy-Gateway-Integration, Admission Control, Operator, Konsole (Helm) | Ja |

Cigua bindet bewährte Open-Source-Projekte ein (OWASP Coraza, Presidio, garak,
Envoy, OPA) und spricht die Standards, die Ihre Werkzeuge lesen: OCSF, SARIF,
CycloneDX und OpenTelemetry.

## Mitmachen

- **Schreiben Sie in 30 Minuten ein Detektor-Plugin:**
  [die Plugin-Anleitung](guides/10-write-a-detector-plugin.md). Ein Plugin ist
  ein vollständiger erster Beitrag.
- Lesen Sie,
  [wie Sie beitragen](https://github.com/Ayege/Cigua/blob/main/CONTRIBUTING.md),
  und den
  [Verhaltenskodex](https://github.com/Ayege/Cigua/blob/main/CODE_OF_CONDUCT.md).
- Einen Fehler gefunden oder eine Idee?
  [Eröffnen Sie ein Issue](https://github.com/Ayege/Cigua/issues).
- Eine Schwachstelle gefunden? Melden Sie sie vertraulich, wie in der
  [Sicherheitsrichtlinie](https://github.com/Ayege/Cigua/blob/main/SECURITY.md)
  beschrieben.
