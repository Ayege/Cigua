<!-- translated from docs/guides/README.md at 803c050c552771267a650410064e4bd67a0b632b -->
# Cigua-Anleitungen

Schritt-für-Schritt-Anleitungen für alle, die Cigua zum Absichern von
KI-Anwendungen und Agenten verwenden, und How-tos für alle, die es ändern. Jede
Anleitung behandelt eine Aufgabe von Anfang bis Ende auf Ihrem eigenen Rechner.

Neu bei Cigua? Beginnen Sie mit den [ersten Schritten](01-getting-started.de.md).
Die folgenden Anleitungen stehen für sich, Sie können also direkt zu der
springen, die Sie brauchen:

- **Sie liefern eine LLM-App aus:** Anleitungen 3, 5 und 13.
- **Sie bauen Agenten oder MCP-Tools:** Anleitungen 4, 9, 13 und 21.
- **Sie verantworten CI oder die Lieferkette:** Anleitungen 2, 6, 9 und 11.
- **Sie leiten ein Plattform- oder Sicherheitsteam:** Anleitungen 6, 7, 8 und
  12.
- **Sie möchten mitwirken:** Anleitung 10, dann die übrigen
  [How-tos](#how-tos-for-contributors-and-maintainers), Anleitungen 14 bis 20.

### Anleitungen für Benutzer

Aufgaben für alle, die Cigua betreiben. **v0.1** ist der Scanner und das
CI-Gate: Anleitungen 1 und 2. Jede andere Anleitung behandelt eine **Preview**,
die aus dem Quellcode gebaut wird und nicht Teil von v0.1 ist.

| # | Anleitung | Was Sie tun | Dauer | Status |
|---|---|---|---|---|
| 1 | [Erste Schritte](01-getting-started.de.md) | Cigua bauen, einen Befund lesen, die Abdeckung prüfen, dann das eigene Projekt scannen und korrigieren | 20 min | v0.1 |
| 2 | [Ein Repository in CI scannen](02-scan-in-ci.de.md) | Pull Requests anhand der Scan-Ergebnisse absichern, SARIF hochladen und ein eigenes Profil schreiben | 20 min | v0.1 |
| 3 | [Eine LLM-App schützen](03-protect-an-llm-app.de.md) | Den Guard vor ein LLM setzen und sehen, wie er Injection blockiert und personenbezogene Daten schwärzt | 15 min | Preview |
| 4 | [Einen Agenten absichern](04-secure-an-agent.de.md) | Die Tool-Aufrufe eines Agenten mit einer `AgentPolicy`, Genehmigungen und dem Not-Aus-Schalter kontrollieren | 20 min | Preview |
| 5 | [Ihre App mit Red Teaming testen](05-red-team.de.md) | Den eigenen Endpunkt angreifen, den Risikowert lesen und Regressionen absichern | 15 min | Preview |
| 6 | [Inventar und Sicherheitslage](06-inventory-and-posture.de.md) | Die KI-Assets im eigenen Code finden, eine AI-BOM schreiben und Posture-Regeln prüfen | 10 min | Preview |
| 7 | [Die Webkonsole verwenden](07-console.de.md) | Die Konsole öffnen: bearbeiten, was Aufmerksamkeit braucht, Genehmigungen entscheiden, Tool-Aufrufe, Routen und die Lieferkette prüfen | 20 min | Preview |
| 8 | [Compliance-Nachweise erzeugen](08-compliance-evidence.de.md) | Einen signierten Nachweisbericht, System Cards und ein manipulationsevidentes Audit-Log schreiben | 15 min | Preview |
| 9 | [Threat Intel aktuell halten](09-keep-threat-intel-current.de.md) | Advisories auffrischen, sehen, wie der Guard bösartige, per Typosquatting benannte und halluzinierte Installationen stoppt, offline und nach Zeitplan laufen | 15 min | Preview |
| 11 | [Ein Modell signieren und verifizieren](11-sign-and-verify-a-model.de.md) | Ein Modellverzeichnis signieren, es verifizieren und sehen, wie eine geänderte, hinzugefügte oder entfernte Datei, ein nicht vertrauenswürdiger Schlüssel und eine gefälschte Signatur als CG-SC-003 scheitern | 10 min | Preview |
| 12 | [Befunde und Entscheidungen durchsuchen](12-search-findings-and-decisions.de.md) | Befunde und Entscheidungen eines Guards speichern, dann mit `cigua findings` und `cigua decisions` durchsuchen, erklären, zählen und exportieren | 15 min | Preview |
| 13 | [Bilder, Dokumente und Audio prüfen](13-inspect-images-documents-and-audio.de.md) | PDFs und Bilder an Prompts und MCP-Antworten anhängen, sehen, wie versteckte Anweisungen und personenbezogene Daten in Dateien blockiert werden, und mit Teilen umgehen, die kein Extraktor lesen kann | 15 min | Preview |
| 21 | [Die Flusskontrolle ausprobieren](21-try-flow-control.de.md) | Beobachten, wie der lokale Guard einen sauberen Aufruf durchlässt, einen von einer Webseite gewählten anhält und einen nach einer Genehmigung freigibt | 5 min | Preview |
| 22 | [Einem Vorfall von einem Asset aus folgen](22-follow-an-incident.md) | Einen angehaltenen Aufruf mit dem Inhalt gruppieren, aus dem er ein Argument nahm, lesen, warum der Vorfall seine Priorität hat, und von einem Asset zu seinen Befunden und Vorfällen und zurück gehen | 10 min | Preview |

### How-tos für Mitwirkende und Maintainer

Aufgaben für alle, die Cigua ändern: ein Plugin, den Katalog, eine Regel, einen
Provider, ein Release. Die Anleitungen 10, 14, 16, 17 und 20 erweitern eine
Preview.

| # | Anleitung | Was Sie tun | Dauer |
|---|---|---|---|
| 10 | [Ein Detektor-Plugin schreiben](10-write-a-detector-plugin.md) | Eine eigene Erkennung in Python hinzufügen, sie verifizieren, hinter dem Guard betreiben und mit Bench messen | 30 min |
| 14 | [Ein Detektor-Plugin in Go schreiben](14-write-a-go-detector-plugin.md) | Einen IBAN-Detektor in einem eigenen Go-Modul bauen, `cigua plugin verify` bestehen, damit hinter dem Guard schwärzen und ihn mit Unit-Tests testen | 30 min |
| 15 | [Eine Detection-ID hinzufügen](15-add-a-detection-id.md) | Einen Katalogeintrag hinzufügen, die Mapping-Tests des Katalogs erfüllen, Konformitätsbeispiele ergänzen und ihn in `cigua catalog` und in der Abdeckung sehen | 20 min |
| 16 | [Eine Posture-Regel schreiben](16-write-a-posture-rule.md) | Eine Rego-Posture-Regel über das Inventar schreiben, beide Seiten testen und mit `cigua posture` sehen, wie sie auslöst | 20 min |
| 17 | [Einen LLM-Provider hinzufügen](17-add-an-llm-provider.md) | Die Dateien, Funktionen und Tests finden, die für eine neue Provider-Route, ein Wire-Format oder ein Red-Team-Ziel zu ändern sind | 30 min |
| 18 | [Ein Release erstellen](18-cut-a-release.md) | Die Versionen erhöhen, das Chart proben, taggen und die signierten Binärdateien, Images, das Chart und das SDK so verifizieren, wie Benutzer es tun | 1 hour |
| 19 | [Ein ADR schreiben](19-write-an-adr.md) | Entscheiden, ob eine Änderung ein ADR braucht, dann eines nummerieren, schreiben, in den Index aufnehmen, prüfen und ergänzen | 15 min |
| 20 | [Einen Alarmkanal hinzufügen](20-add-an-alert-channel.md) | Zuerst den Test für einen Discord-Kanal schreiben, dann beobachten, wie ein laufender Store einen Alarm an einen Discord-Stellvertreter zustellt | 30 min |

## Bevor Sie beginnen

Jede Anleitung läuft lokal. Sie benötigen:

- Go 1.21 oder neuer (der Build lädt die festgeschriebene Toolchain), `git`,
  `make` und `curl`.
- Einen Klon dieses Repositorys. Führen Sie alle Befehle von dessen
  Wurzelverzeichnis aus.
- Die Binärdateien, einmal gebaut:

  ```sh
  make build
  go build -o bin/cigua-guard ./cmd/cigua-guard
  go build -o bin/mockllm ./hack/mockllm
  go build -o bin/mockmcp ./hack/mockmcp
  (cd plugins/coraza-detector && go build -o ../../bin/coraza-detector .)
  ```

  `make build` genügt für die Anleitungen 1, 2, 6, 8, 11 und 15 bis 21; es baut
  auch `toy-detector` und `toy-extractor`, die die Anleitungen 12 und 13
  ausführen. Die übrigen verwenden außerdem:
  - `cigua-guard`, den In-Cluster-Guard, lokal ausgeführt (Anleitungen 3, 4, 7,
    12 und 13);
  - `mockllm` und `mockmcp`, kleine Stellvertreter für eine LLM-API und einen
    MCP-Server, sodass Sie keine API-Schlüssel benötigen (Anleitungen 3, 4, 5,
    9, 10 und 14);
  - `coraza-detector`, das Detektor-Plugin mit OWASP Coraza + Core Rule Set
    (Anleitung 3).
- `jq` für die Anleitungen 3, 4, 9, 11, 12, 13, 14 und 20 sowie
  [`uv`](https://docs.astral.sh/uv/) für Anleitung 10.
- Für Anleitung 18 (ein Release): Maintainer-Rechte, `helm` und `cosign`. Ihr
  Test führt nur die lokalen Schritte aus: die Probe des Charts und die Fakten,
  die sie zitiert.

Keine Anleitung benötigt Docker, Kubernetes oder Netzwerkzugriff, sofern sie es
nicht sagt. Schritte, die einen Cluster benötigen, sind mit **Weiterführend**
markiert und verlinken auf die Referenzdokumentation.

## Wie diese Anleitungen korrekt bleiben

Jeder Befehl und jede Ausgabe in diesen Anleitungen stammt aus einem echten
Lauf, und ebenso jedes Bild. Ein Testskript je Anleitung in
[`hack/docs/guides/`](../../hack/docs/guides/) führt dieselben Befehle in
derselben Reihenfolge aus und prüft die Ausgabe, die die Anleitung zeigt. Alle
führen Sie aus mit:

```sh
make docs-test
```

IDs, Zeiten, Pfade und Hashes unterscheiden sich von Lauf zu Lauf, und `...`
oder `…` kennzeichnet etwas Ausgelassenes oder Gekürztes; Ihre Ausgabe wird
also nicht Zeichen für Zeichen mit einem Block übereinstimmen: Die Tests prüfen
die Teile, die gleich bleiben.

## Eine Anleitung aktualisieren oder hinzufügen

Die Markdown-Dateien in diesem Ordner sind die einzige Quelle. Dieselben Dateien
erscheinen auf GitHub und auf der Dokumentationsseite, Sie bearbeiten also nie
etwas doppelt.

So ändern Sie eine Anleitung:

1. Bearbeiten Sie `docs/guides/NN-name.md`. Auf der Website öffnet das
   Stiftsymbol oben auf jeder Seite diese Datei auf GitHub.
2. Wenn Sie einen Befehl oder seine Ausgabe geändert haben, ändern Sie denselben
   Schritt in `hack/docs/guides/NN-name.sh` und führen Sie es aus:
   `bash hack/docs/guides/NN-name.sh`.
3. Wenn ein Bild eine geänderte Ausgabe zeigt, rendern Sie es vom
   Wurzelverzeichnis des Repositorys neu:
   `vhs hack/docs/guides/tapes/NN-name.tape`. Öffnen Sie das PNG und prüfen Sie
   es, bevor Sie es committen. Jedes Tape lädt das Aussehen aus
   `hack/demo/theme.tape` (die Palette „Palm canopy“,
   [Markenleitfaden](../brand.md#recordings-and-charts)); ein Tape setzt nur
   seine Größe und Tippgeschwindigkeit.
4. Sehen Sie sich die Website mit `make docs-serve` in der Vorschau an und
   öffnen Sie <http://127.0.0.1:8000>. Seiten werden beim Speichern neu geladen.

Um eine Anleitung hinzuzufügen, außerdem:

- übernehmen Sie den Aufbau einer vorhandenen Anleitung: den Kasten mit Dauer,
  Voraussetzungen und Lerninhalten, nummerierte Schritte, nach jedem Befehl
  einen Block „Sie sollten sehen“, dann Fehlerbehebung, Was Sie gelernt haben
  und Nächste Schritte;
- fügen Sie ein Testskript `hack/docs/guides/NN-name.sh` hinzu, das mit
  `source "$(dirname "$0")/lib.sh"` beginnt und mit `pass` endet;
- tragen Sie die Anleitung in ihre Tabelle oben und in `nav` in
  [`mkdocs.yml`](../../mkdocs.yml) ein.

## Veröffentlichen

Die Website wird mit MkDocs aus `docs/` gebaut
([ADR-0034](../adr/0034-documentation-site.md)). Sie veröffentlichen nichts von
Hand. Bei jedem Pull Request baut der Workflow `docs` die Website mit strikten
Linkprüfungen und führt `make docs-test` aus. Wenn die Änderung in `main`
gemergt wird, veröffentlicht der Workflow die Website auf GitHub Pages, aber nur
wenn beide Prüfungen bestehen.

Um die Website lokal zu bauen, wie CI es tut, führen Sie `make docs-site` aus.
Die Ausgabe geht nach `site/`, das git ignoriert.

## Referenz

Die Anleitungen zeigen, wie Sie eine Aufgabe erledigen. Wie jeder Teil
funktioniert und jede Option, steht in der Referenzdokumentation:
[Laufzeit-Guard](../runtime-guard.md) ·
[Agentensicherheit](../agent-security.md) ·
[Red Teaming](../red-teaming.md) ·
[Inventar und Sicherheitslage](../inventory-posture.md) ·
[wie Cigua aktuell bleibt](../threat-intel.md) ·
[Konsole](../console.md) ·
[Compliance](../compliance.md) ·
[Suche](../query.md) ·
[Betrieb](../operations.md).
