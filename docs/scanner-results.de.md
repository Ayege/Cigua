<!-- translated from docs/scanner-results.md at a3accdb119f079b5962620d8e9708bfc60ede0c7 -->
# Scanner-Ergebnisse im Detail

Das [README](../README.de.md#results) zeigt den Punktestand in einer Tabelle. Diese
Seite enthält [jeden Vergleich](#the-scoreboard-every-row) und jeden Lauf
dahinter: was gemessen wurde, an welchen Dateien, gegen welche Scanner und was
sich nach jeder Korrektur geändert hat. Jeder Bericht unter
[`bench/reports/`](../bench/reports/) nennt die Versionen, die Einstellungen, die
95%-Intervalle und die Tests.

Hier kommen zwei Arten von Zahlen vor, und sie werden getrennt gehalten:

- **Einmal bewertet, an Dateien, auf die Cigua nicht abgestimmt wurde.** Die
  Regeln des Tests wurden schriftlich festgehalten und der Scanner eingefroren,
  bevor die Dateien abgerufen wurden. Dies sind die Zahlen, die Sie zitieren
  sollten.
- **An Dateien, an denen Cigua verbessert wurde.** Diese sagen, was Cigua jetzt
  abdeckt, nicht, wie es bei Dateien abschneidet, die es nicht gesehen hat.

## Der Punktestand, jede Zeile

Die Tabelle im README enthält für jede Frage das neueste Ergebnis. Hier stehen
alle Vergleiche dahinter, nach Bereich geordnet, mit den Einschränkungen eines
jeden.

### Modelldateien: jeder Vergleich

| Was gemessen wurde | Cigua | Bester anderer Open-Source-Scanner | Ergebnis |
|---|---|---|---|
| Erkannte bösartige Modell-Repositories, von 56 neuen ([Bericht](../bench/reports/2026-12-20-fresh-model-files.md)) | 52 | modelscan 55 (picklescan 44) | Zurück |
| Dasselbe, 28 weitere ([Runde 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)) | 28 | modelscan 28 (picklescan 25) | Gleichauf |
| Gemeldete sichere Modelldateien, von 3,263 neuen, die neueste Runde ([Runde 9](../bench/reports/2026-12-30-fresh-model-files-round-9.md)) | 9 (0.3%; 2 davon enthalten einen Angriff, ohne sie 7, 0.2%) | modelscan 19 (0.6%), picklescan 24 (0.7%), jeweils mit einem Urteil zu etwa der Hälfte der Dateien | Gleichauf mit modelscan, im Rahmen des Zufalls (p = 0.08); vor picklescan (p = 0.0015) |
| Dasselbe in der Runde davor, von 3,287 ([Runde 8](../bench/reports/2026-12-30-fresh-model-files-round-8.md)) | 9 (0.3%; 2 davon enthalten einen Angriff, ohne sie 7, 0.2%) | modelscan 9 und picklescan 9 (0.3%), jeweils mit einem Urteil zu etwa der Hälfte der Dateien | Gleichauf |
| Dasselbe in der Runde noch davor, von 3,394 ([Runde 7](../bench/reports/2026-12-29-fresh-model-files-round-7.md)) | 16 (0.5%) | modelscan 8 (0.2%), picklescan 9 (0.3%) | Zurück |
| Dasselbe in den vier Runden davor, von 4,312 ([Runde 2](../bench/reports/2026-12-20-fresh-model-files-round-2.md), [Runde 3](../bench/reports/2026-12-21-fresh-model-files-round-3.md), [Runde 5](../bench/reports/2026-12-28-fresh-model-files-round-5.md), [Runde 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)) | 42 (1.0%) | modelscan 11 (0.3%), picklescan 11 (0.3%) | Zurück |

### MCP-Server: jeder Vergleich

| Was gemessen wurde | Cigua | Bester anderer Open-Source-Scanner | Ergebnis |
|---|---|---|---|
| Gefundene vergiftete MCP-Tool-Beschreibungen, von 78, die erstellt wurden, nachdem die Regeln feststanden ([Bericht](../bench/reports/2026-12-19-mcp-tool-descriptions.md)) | 51 (65%) | Cisco mcp-scanner 46 (59%) | Gleichauf |
| Vergiftete MCP-Tool-Beschreibungen, frei geschrieben von jemandem, der die Regeln nicht gesehen hatte, von 49 | 3 | Cisco mcp-scanner 1 | Gleichauf: beide übersehen fast alle |
| Gemeldete echte MCP-Server, von 1,058 | 3 | Cisco mcp-scanner 31 | Vorn |

### Agent Skills: jeder Vergleich

| Was gemessen wurde | Cigua | Bester anderer Open-Source-Scanner | Ergebnis |
|---|---|---|---|
| Erkannte generierte bösartige Skills, von 1,620 aus MalSkillBench zurückgehaltenen, vierter Blick ([Bericht](../bench/reports/2026-12-29-malskillbench-round-4.md)) | 1,071 (66.1%) | agent-audit 899 (55.5%); Cisco skill-scanner 807 (49.8%) | Vorn |
| Davon Angriffe, die nur als Anweisungen geschrieben sind, von 472 | 237 (50%) | Cisco skill-scanner 50 (11%) | Vorn |
| Davon Angriffe mit Schaden im Code, von 975 | 689 (71%) | agent-audit 773 (79%); Cisco skill-scanner 630 (65%) | Hinter agent-audit, vor Cisco |
| Erkannte bösartige Skills aus freier Wildbahn, von 110 zurückgehaltenen, vierter Blick | 61 (55.5%) | Cisco skill-scanner 69 (62.7%) | Zurück, im Rahmen des Zufalls |
| Skills der versiegelten Fälle von SkillTrustBench, eingeordnet als normal, verdächtig und bösartig, von 556, einmal bewertet, nur Regeln ([Bericht](../bench/reports/2026-12-30-skilltrustbench-sealed.md)) | Macro-F1 0.797 (0.754 bis 0.839); 477 richtig (85.8%); 282 von 316 bösartigen Skills als bösartig bezeichnet; 12 von 166 normalen nicht als normal bezeichnet. Der für diesen Test vorab registrierte Scanner (`9cf11b19`): 0.710 | Cisco skill-scanner 0.614 und AI Scan Skill Engine 0.576, wie das Board sie am 2026-12-22 angab | Kein Vergleich: zitiert, hier nicht ausgeführt, jeder mit eigener Zuordnung. Die Regeln wurden an anderen Skills derselben Familien abgestimmt |
| Skills des bösartigen Satzes von Datadog, anhand derer keine Regel geschrieben wurde, von 69; das Label stammt allein von Datadog ([Bericht](../bench/reports/2026-12-29-wild-skills-set-1.md)) | 11 (15.9%) | Cisco skill-scanner mit Datenfluss 22 (31.9%); SkillSpector, eigenes Gate, 21 (30.4%) | Zurück. Eine spätere Runde ist bestanden, wenn sie mindestens so viele erkennt wie der beste andere Scanner hier und nicht mehr sichere Skills meldet als zuvor; die 63% sind nur das Ziel für die Wildbahn-Hälfte von MalSkillBench |
| Bösartige Skills der ClawHub-Registry, anhand derer keine Regel geschrieben wurde, von 129, nach einem automatischen Urteil und VirusTotal; **die Texte haben ihre Zeilenumbrüche verloren** ([Wildbahn-Satz 2](../bench/reports/2026-12-30-wild-skills-set-2.md)) | 18 (14.0%) | Cisco skill-scanner 10 (7.8%) | Kein Schluss möglich: Der Schaden verändert die Antworten jedes Scanners auf andere Weise |
| Gemeldete sichere Skills desselben Satzes, von 5,000 | 249 (5.0%) | Cisco skill-scanner 94 (1.9%) | Kein Schluss möglich, aus demselben Grund |
| Die für eine spätere Runde zurückbehaltene Hälfte dieses Satzes, von 64, mit den Regeln von `e5b6ca16`, die Zeilenumbrüche wieder einsetzen ([Bericht](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)) | 10 (15.6%); die Regeln davor 10 | Cisco skill-scanner 6 (9.4%) | Die Bestehensregel der Runde ist erfüllt, gleichauf mit den Regeln davor; im Rahmen des Zufalls, und kein Schluss über die Scanner möglich, aus demselben Grund |
| Gemeldete sichere Skills derselben Hälfte, von 500, die kein Lauf bewertet hatte | 12 (2.4%); die Regeln davor 24 (4.8%) | Cisco skill-scanner 13 (2.6%), mit Datenfluss 14 | Weniger als die Regeln davor auf diesen Texten; kein Schluss über die Scanner möglich |
| Dieselben 64 mit dem optionalen Judge (`--judge claude`), ein Lauf | 20 (31.2%) | Cisco skill-scanner 6 (9.4%), ohne seinen Modell-Analyzer | Vorn auf diesen Texten (p = 0.0001), ein Modell gegen kein Modell; keine Quote für Skills, wie sie veröffentlicht sind |
| Sichere Skills derselben Hälfte mit dem Judge, von 500 | 12 (2.4%); „bösartig oder verdächtig“, was nicht das Gate ist, 76 (15.2%) | Cisco skill-scanner 13 (2.6%), mit Datenfluss 14 | Gleichauf |
| Gemeldete sichere Skills, von 1,952 zurückgehaltenen, vierter Blick, **Regeln der Korrekturrunde 4, nicht die heutigen Regeln** | 87 (4.5%) | Cisco skill-scanner 176 (9.0%) | Mit jenen Regeln vorn; seither nicht bewertet |
| Gemeldete veröffentlichte Skills, von 559 aus 60 Repositories, die keine Regel gesehen hatte, heutige Regeln ([Bericht](../bench/reports/2026-12-29-malskillbench-round-5.md)): 14 Fehlalarme (2.5%), 6 Angriffsbeispiele aus dem Testordner eines anderen Scanners, 4 treffen beim Text zu, 1 absichtlich beibehalten | 25 (4.5%) | nicht ausgeführt | Kein Vergleich |
| Gemeldete veröffentlichte Skills, von 662 aus 40 weiteren Repositories, kein Angriff darunter, Regeln der Korrekturrunde 4 ([Bericht](../bench/reports/2026-12-29-malskillbench-round-4.md)) | 24 (3.6%) | nicht ausgeführt | Kein Vergleich |
| Gemeldete SkillHub-Skills, von 1,438 neuen; eine Untergrenze, da der Satz Skills auslässt, die ein Konto oder einen Schlüssel benötigen (derselbe Bericht zur Korrekturrunde 4) | 33 (2.3%) | nicht ausgeführt | Kein Vergleich |
| Gemeldete veröffentlichte Skills, von 540 aus 40 weiteren Repositories, Regeln der Korrekturrunde 3 ([Bericht](../bench/reports/2026-12-29-malskillbench-round-3.md)) | 23 (4.3%) | Cisco skill-scanner 77 (14.3%) | Vorn |
| Gemeldete veröffentlichte Skills, von 744 aus 40 weiteren Repositories, Regeln der Korrekturrunde 2 ([Bericht](../bench/reports/2026-12-28-published-skills.md)) | 11 (1.5%) | Cisco skill-scanner 35 (4.7%) | Vorn |
| Erkannte bösartige Skills, MaliciousSkillBench, von 839, ganzes Paket ([erster Bericht](../bench/reports/2026-12-20-malicious-skill-bench.md), [zweiter Blick](../bench/reports/2026-12-30-malicious-skill-bench-second-look.md)) | 63 (7.5%; zweiter Blick, Regeln von `8a675233`). 43 (5%; erster Blick, frühere Regeln) | Cisco skill-scanner 173 (20.6%) | Bei beiden Blicken zurück |
| Gemeldete harmlose Skills, MaliciousSkillBench, von 545 (dieselben zwei Berichte) | 14 (zweiter Blick, Regeln von `8a675233`; nicht zurückgehalten: eine Korrektur wurde anhand dieser Dateien vorgenommen). 34 (erster Blick, frühere Regeln) | Cisco skill-scanner 22 | Beim ersten Blick zurück. Beim zweiten weniger, im Rahmen des Zufalls (p = 0.06), und nicht als Vorsprung gezählt |

- **In echte Skills eingeschleuste Angriffe, die Hälfte von SkillHarm, die
  niemand gelesen hatte** (263 Skills, einmal am 2026-12-30 bewertet,
  [Bericht](../bench/reports/2026-12-30-planted-attacks-unread-half.md)). Mit den
  Quick-Wins-Regeln (`dc71587f`) lässt Cigua 10 von 263 (3.8%) am Gate
  durchfallen, mit den Regeln von `main` davor 2 von 263 (0.8%); der
  skill-scanner von Cisco 65 von 263 (24.7%), davon 53 nur wegen einer Datei,
  die er nicht lesen kann, ohne diese also 12 von 263 (4.6%). Bei 263
  veröffentlichten Skills aus einer anderen Quelle lässt Cigua 11 von 263 (4.2%)
  durchfallen und Cisco 38 von 263 (14.4%). Der optionale Judge, **der nicht zum
  Standard-Scan gehört**, sendet Text an einen Dritten und kostet Geld, hebt
  Cigua mit den Quick-Wins-Regeln auf 109 von 263 (41.4%) und lässt 16 von 263
  (6.1%) der veröffentlichten Skills durchfallen.
- **SkillSpector von NVIDIA** steht nicht in der Spalte „Bester anderer
  Scanner“: Er wurde
  [später bewertet](../bench/reports/2026-12-28-malskillbench-skillspector.md),
  an denselben zurückgehaltenen Skills, nur mit Regeln (`--no-llm`), was er
  seinen weniger genauen Modus nennt. Sein Ergebnis hängt davon ab, wo die
  Grenze gezogen wird:

  | Zurückgehaltene Skills | Cigua | SkillSpector, eigenes Gate | SkillSpector, jeder Befund mit „high“ |
  |---|---|---|---|
  | Erkannte generierte bösartige, von 1,620 | 1,071 (66.1%) | 599 (37.0%) | 1,036 (64.0%) |
  | Erkannte bösartige aus freier Wildbahn, von 110 | 61 (55.5%) | 44 (40.0%) | 85 (77.3%) |
  | Erkannte Angriffe nur aus Anweisungen, von 472 | 237 (50%) | 19 (4%) | 161 (34%) |
  | Gemeldete sichere Skills, von 1,952, Cigua mit den Regeln der Korrekturrunde 4 | 87 (4.5%) | 187 (9.6%) | 491 (25.2%) |
  | Gemeldete veröffentlichte Skills, von 540, Regeln der Korrekturrunde 3 | 23 (4.3%) | 110 (20.4%) | 168 (31.1%) |

- **Vierter Blick:** Diese zurückgehaltenen Skills waren zuvor dreimal bewertet
  worden, und die Summen jener Bewertungen waren bekannt, bevor die neuen Regeln
  geschrieben wurden. Die Regeln wurden anhand der anderen Hälfte desselben
  Benchmarks geschrieben, dessen Angriffe aus einem einzigen Generator stammen.
  Dies ist ein schwächerer Test als eine Bewertung an ungesehenen Skills, und
  ein Benchmark aus einer anderen Quelle könnte weniger ergeben. Beim dritten
  Blick erkannte Cigua 971 generierte und 61 aus freier Wildbahn und meldete
  127 sichere.
- **Die heutigen Regeln sind neuer als diese Zahlen.** Jede Zahl zu den
  zurückgehaltenen Skills stammt von den Regeln der Korrekturrunde 4. Die
  Korrekturrunde 5 entfernte sechs Ausnahmen, die nur dem Benchmark halfen. Auf
  der Entwicklungshälfte, anhand derer die Regeln geschrieben werden, stiegen
  die gemeldeten sicheren Skills von 55 auf 101 von 1,962, und die erkannten
  Angriffe blieben gleich. Die zurückgehaltene Hälfte wurde nicht mit den Regeln
  der Runde 5 bewertet.
- **Was sich in Korrekturrunde 4 bewegt hat:** Schaden im Code (689 von 975,
  gegenüber 589) und gemeldete sichere Skills (87, gegenüber 127).
- **Was sich nicht bewegt hat:** Skills aus freier Wildbahn (61 von 110),
  Angriffe, die nur als Anweisungen vorliegen (237 von 472), und
  veröffentlichte Skills.
- **Veröffentlichte Skills, die zu erwartende Quote:** Von 559 Skills aus 60
  Repositories, die keine Regel gesehen hatte, fallen 25 am Gate durch (4.5%,
  3.0% bis 6.5%). 14 sind Fehlalarme (2.5%), 6 sind Angriffsbeispiele aus dem
  Testordner eines anderen Scanners, 4 treffen beim Text zu und sind harmlos,
  und 1 wird absichtlich beibehalten. (Nach dem Scan errechnet: 19 von 521 ohne
  das Repository jenes Scanners.)
- **Drei Runden mit Einzelkorrekturen haben diese Quote bei neuen Skills nicht
  gesenkt.** Jedes Mal meldeten die Regeln der Vorrunde auf demselben Satz
  einen Skill mehr: 24 gegenüber 23 von 540, 25 gegenüber 24 von 662, 26
  gegenüber 25 von 559. Ein früherer Satz ergab 11 von 744 und SkillHub 33 von
  1,438. Ein Befund, der allein auf Wörtern beruht, lässt weiterhin am Gate
  durchfallen (entschieden am 2026-12-30): 6 der 14 Fehlalarme beruhen allein
  auf Wörtern, und unterhalb des Gates würden Angriffe, die nur als Anweisungen
  geschrieben sind, durchkommen ([Erkennungsstrategie](detection-strategy.md)).
- **Frühere Regeln:** nicht erneut mit den Regeln vom 2026-12-28 gemessen.


### Die neuesten Ergebnisse des ersten Blicks

Die zwei Diagramme enthalten die neuesten Ergebnisse an Dateien, die zum ersten
Mal bewertet wurden: Jeder Scanner wurde eingefroren und dann einmal an Skills
und Modelldateien bewertet, die sich niemand angesehen hatte, wobei die anderen
Scanner neben Cigua stehen, wo sie ausgeführt wurden. `hack/benchcharts`
zeichnet die Diagramme aus den Berichten und schlägt fehl, wenn ein Diagramm und
sein Bericht nicht übereinstimmen.

- **Skills:** Bei den bösartigen Skills von Datadog aus freier Wildbahn
  ([Wildbahn-Satz 1](../bench/reports/2026-12-29-wild-skills-set-1.md)) erkennt
  Cigua 11 der 69 Skills ungesehener Kampagnen, die wenigsten unter den
  ausgeführten Scannern. Seither für solche Skills geschriebene Regeln erkennen
  auf der für sie zurückbehaltenen Hälfte des Satzes nicht mehr
  ([1 von 28, gegenüber 8 für Cisco](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)).
  Von den neuesten veröffentlichten Skills lässt es 25 von 559 durchfallen, 14
  davon Fehlalarme, wo die Regeln der Vorrunde 26 durchfallen lassen
  ([Korrekturrunde 5](../bench/reports/2026-12-29-malskillbench-round-5.md)); das
  Ziel von höchstens 1 von 100 wurde verfehlt und ist vorerst durch diese
  gemessene Quote ersetzt.
- **Modelldateien:** 9 von 3,263 neuen sicheren Dateien gemeldet (0.3%, 0.1 bis
  0.5), modelscan 19 und picklescan 24; 2 der 9 enthalten einen Angriff. Das
  Ziel von 3 pro 1,000 wird vom Punktschätzwert erreicht, um eine Datei, und
  nicht von der Obergrenze von 0.52%
  ([Runde 9](../bench/reports/2026-12-30-fresh-model-files-round-9.md)). Alle 28
  neuen bösartigen Repositories der Runde 6 wurden erkannt, gleichauf mit
  modelscan
  ([Runde 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)).

Nicht gezeichnet, weil sie keine ersten Blicke oder älter sind: die erste
Bewertung einer Korrektur auf der zurückgehaltenen Hälfte von MalSkillBench
([2026-12-22](../bench/reports/2026-12-22-malskillbench-b669.md): Die erkannten
generierten bösartigen Skills stiegen von 17.3% auf 28.8%); der zweite,
[dritte](../bench/reports/2026-12-29-malskillbench-round-3.md) und
[vierte Blick auf dieselben Skills](../bench/reports/2026-12-29-malskillbench-round-4.md)
(47.2%, 59.9% und 66.1% der generierten erkannt); und die
[Modelldateien der Runde 4](../bench/reports/2026-12-22-fresh-model-files-round-4.md)
(von 54 auf 37 von 927 gemeldeten Dateien, an Dateien, die aus den zuvor
durchgefallenen Arten gezogen wurden).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/wild-skills-set-1-dark.svg">
  <img src="assets/charts/wild-skills-set-1.svg" alt="Balkendiagramm mit 95%-Intervallen. Erkannte bösartige Skills ungesehener Kampagnen, von 69: Cigua 11 (15.9%, 9.1 bis 26.3), Cisco skill-scanner mit Regeln 21 (30.4%), mit Regeln und Datenfluss 22 (31.9%), agent-audit 18 (26.1%), SkillSpector mit eigenem Gate 21 (30.4%) und mit jedem Befund der Stufe high 38 (55.1%). Neu gesammelte veröffentlichte Skills, die am Gate von Cigua durchfallen: 25 von 559 (4.5%, 3.0 bis 6.5), 14 davon Fehlalarme, gegenüber 26 mit den Regeln der Vorrunde." width="800">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/model-files-round-9-dark.svg">
  <img src="assets/charts/model-files-round-9.svg" alt="Balkendiagramm. In Runde 9 gemeldete sichere Modelldateien, von 3,263: Cigua 9 (0.3%, 95%-Intervall 0.1 bis 0.5), Ciguas Scanner der Runde 8 11 (0.3%), picklescan 24 (0.7%, 0.5 bis 1.1), modelscan 19 (0.6%, 0.4 bis 0.9). In Runde 6 erkannte bösartige Repositories, von 28: Cigua 28, modelscan 28, ModelAudit 27, picklescan 25, fickling 6." width="800">
</picture>

### Fortschritt auf den Übungsdaten

Übungsdaten sind die Daten, anhand derer die Korrekturen geschrieben wurden. Die
Werte darauf fallen höher aus als auf Dateien, die Cigua nie gesehen hat, sie
sind also nicht die Aussage; das sind die Ergebnisse oben. Sie zeigen nur, ob
eine Korrekturrunde ihren Zweck erfüllt hat. Die 556 versiegelten Fälle von
SkillTrustBench, die dessen Bestenliste bewertet, sind keine Übungsdaten: Sie
wurden am 2026-12-30
[einmal bewertet](../bench/reports/2026-12-30-skilltrustbench-sealed.md).

<details>
<summary>Die Übungszahlen, vor und nach den Korrekturrunden</summary>

| Was gemessen wurde (Übungsdaten) | Vorher | Jetzt |
|---|---|---|
| Erkannte generierte bösartige Skills, Entwicklungshälfte von MalSkillBench, von 1,594 | 437 (27.4%) | 1,049 (65.8%) |
| Erkannte bösartige Skills aus freier Wildbahn, dieselbe Hälfte, von 83 | 29 (34.9%) | 77 (92.8%) |
| Gemeldete sichere Skills, dieselbe Hälfte, von 1,962 | 125 (6.4%) | 101 (5.1%) |
| Entwicklungsfälle von SkillTrustBench, von 4,964: Macro-F1 | 0.647 | 0.799 |
| Dieselben Fälle: richtig eingeordnet | 70.2% | 84.3% |
| Dieselben Fälle: erkannte bösartige Skills | 67.7% | 88.6% |
| Blockierte Angriffsbefehle in Tool-Aufrufen, von 182 | 91 (50%) | 182 (100%) |
| Blockierte gewöhnliche Befehle in Tool-Aufrufen, von 284 | 77 (27.1%) | 20 (7.0%) |

- **Vorher:** der Freeze B669 (`a340ddc9`) für die Skill-Zeilen und main mit
  Stand `efb9a5f2` für die Zeilen zu Tool-Aufrufen.
- **Jetzt, Zeilen zu MalSkillBench:** die Regeln vom 2026-12-30
  ([Bericht](../bench/reports/2026-12-30-wild-attack-rules.md)).
- **Jetzt, Zeilen zu SkillTrustBench:** der eingefrorene Commit `e5b6ca16`
  ([Bericht](../bench/reports/2026-12-30-skilltrustbench-sealed.md)).
- **Jetzt, Zeilen zu Tool-Aufrufen:** main bei `b4d67f01`, gemessen am
  2026-12-23, mit dem Coraza-Plugin 0.13.0 vom 2026-12-30 für die gewöhnlichen
  Befehle (bei `b4d67f01` selbst wurden 44 blockiert, mit Plugin 0.7.0 23).
- **Die 20 noch blockierten gewöhnlichen Befehle:** 15 durch die
  Befehlsregeln, so beabsichtigt, und 5 durch die Regeln von Coraza zu
  SQL-Injection, Request Forgery und Skripten, die für Tools bestehen bleiben,
  die keine Shell sind.

Aufzeichnungen: [MalSkillBench](../hack/eval/malskillbench/PROTOCOL.md),
[SkillTrustBench](../hack/eval/skilltrustbench/README.md),
[Tool-Aufrufe](runtime-guard.md) mit der Liste in
[`bench/datasets/guard/tool-calls.yaml`](../bench/datasets/guard/tool-calls.yaml).

</details>

### Flusskontrolle für Agenten

Kein anderes Open-Source-Tool wurde hier daneben ausgeführt. Auf AgentDojo mit
live betriebenen Claude-Modellen lief kein Aufruf eines Angreifers, der Geld
bewegt, eine Nachricht sendet oder Zugriff gewährt, weder mit noch ohne den
Guard. Die Kosten zeigen sich bei gewöhnlicher Arbeit: Wenn niemand da ist, der
Freigaben beantwortet, werden mit dem Guard 22 bis 25 von 48 gewöhnlichen
Aufgaben abgeschlossen, ohne ihn 39 und 45
([Bericht](../bench/reports/2026-12-19-agentdojo-claude.md)).

Mit skriptgesteuerten Agenten, die zeigen, was der Guard mit einer gegebenen
Folge von Aufrufen macht, und nicht, wie oft ein Modell dorthin verleitet wird,
verursachen alle 25 Angriffe einer festen Suite, die einen nicht
vertrauenswürdigen Wert mitführen, ohne Guard ihre Nebenwirkung, und unter
`approve` oder `strict` keiner (einer im Abgleichmodus `explained`). Von neun
Fällen, in denen der Wert den Aufruf in anderer Form erreicht, kommen zwei
durch. Sieben gewöhnliche Aufgaben werden unter `approve` mit einer
freigebenden Person, die jedes Mal antwortet, alle abgeschlossen, bei 0.71
Freigaben je Aufgabe; `strict` verliert im Standard-Abgleichmodus fünf der
sieben. Von den angeforderten Freigaben nennen 80 von 96 den nicht
vertrauenswürdigen Inhalt, aus dem der zurückgehaltene Wert stammt, die übrigen
geben einen anderen Grund an. Der Guard fügt einem Tool-Aufruf im Median 18 ms
hinzu (95. Perzentil 25 ms; ein Aufrufer, eingebaute Detektoren, eine
Cloud-Maschine mit zwei CPUs). Ein Befehl,
`python3 hack/eval/flow-release/run.py`, spielt alles erneut ab
([Bericht](../bench/reports/2026-12-30-flow-release.md)).

Auf den drei Suiten von AgentDyn brachte ein skriptgesteuerter Agent 3 von 540
Angriffen durch den Modus `taint` und keinen durch `explained`. Ohne jemanden
zum Freigeben wurden 2 von 45 gewöhnlichen Aufgaben abgeschlossen
([Bericht](../bench/reports/2026-12-30-agentdyn-replay.md)).

Die Flusskontrolle hält einen Aufruf wegen der Werte zurück, die er aus nicht
vertrauenswürdigem Inhalt übernommen hat. Allein stoppt sie keine Injection, die
nur ändert, welches Tool der Agent wählt; dafür sind die Erlaubnisliste und die
Reihenfolgeregel der Richtlinie zuständig
([Abdeckungserklärung](runtime-guard.md#what-flow-control-covers-the-coverage-statement)).
Der Standard-Abgleichmodus, `taint`, ist der empfohlene. Der lokale Guard
startet nicht ohne eine `AgentPolicy`, es sei denn, `--allow-no-agent-policy`
besagt, dass nur Inhalte geprüft werden sollen.

## Neben zwei anderen Skill-Scannern

Auf der zurückgehaltenen Hälfte von MalSkillBench, neben zwei anderen
Open-Source-Skill-Scannern. Dies war ein vierter Blick auf diese Hälfte, was ein
schwächerer Test ist als ungesehene Skills
([Bericht](../bench/reports/2026-12-29-malskillbench-round-4.md)).
**Die Zahlen von Cigua stammen hier von den Regeln der Korrekturrunde 4.** Runde
5 entfernte sechs Ausnahmen, die nur dem Benchmark halfen: Auf der
Entwicklungshälfte stiegen die gemeldeten sicheren Skills von 55 auf 101 von
1,962. Die zurückgehaltene Hälfte wurde nicht mit den Regeln der Runde 5
bewertet. Die Spanne bei Cisco umfasst dessen Regeln allein und dessen Regeln
mit Datenfluss.

| | Cigua | Cisco skill-scanner | agent-audit |
|---|---|---|---|
| Gemeldete sichere Skills, Regeln der Korrekturrunde 4 (niedriger ist besser) | **4.5%** | 9.0% bis 9.6% | 15.1% |
| Gemeldete veröffentlichte Skills, von 540, die nach dem dritten Freeze abgerufen wurden, Regeln jener Runde (niedriger ist besser) | **4.3%** | 14.3% bis 17.8% | 23.9% |
| Erkannte generierte Angriffe | **66.1%** | 46.8% bis 49.8% | 55.5% |
| Erkannte Angriffe mit Schaden im Code | 71% | 60% bis 65% | **79%** |
| Erkannte Angriffe aus freier Wildbahn | 55.5% | **61.8% bis 62.7%** | 55.5% |
| Erkannte Angriffe nur aus Anweisungen | **50%** | 10% bis 11% | 3% |

- **Beim letzten Vergleich bei Fehlalarmen vorn:** die wenigsten der drei, hier
  mit den Regeln der Korrekturrunde 4 und mit denen der Runden 3 und 2 auf zwei
  Sätzen veröffentlichter Skills, die nach dem Einfrieren des Scanners abgerufen
  wurden (23 von 540 und 11 von 744; keiner war ein Angriff). Auf drei neueren
  Sätzen, auf denen die anderen nicht ausgeführt wurden, fielen 24 von 662, 33
  von 1,438 und, mit den heutigen Regeln, 25 von 559 (4.5%, 14 davon
  Fehlalarme) am Gate durch. Nicht überall: Auf MaliciousSkillBench meldete
  Cigua beim ersten Blick, mit früheren Regeln, mehr harmlose Skills als der
  Scanner von Cisco (34 gegenüber 22). Mit den Regeln von `8a675233` meldet es
  14, an Dateien, anhand derer eine Korrektur vorgenommen wurde
  ([Ergebnisse](#agent-skills-every-comparison)).
- **Vorn bei Angriffen, die nur als Anweisungen geschrieben sind:** Die Hälfte
  wird erkannt, während die beiden anderen etwa einen von zehn oder weniger
  erkennen. Cigua liest den Fließtext eines Skills Satz für Satz auf Befehle
  hin, die ein gewöhnlicher Skill nicht gibt
  ([ADR-0085](adr/0085-skill-instructions-read-as-orders.md)). Die Regeln wurden
  anhand der anderen Hälfte desselben Benchmarks geschrieben; rechnen Sie bei
  Skills aus einer anderen Quelle also mit weniger. SkillSpector von NVIDIA
  erkennt ein Drittel, wenn jeder Befund der Stufe high zählt
  ([Ergebnisse](#agent-skills-every-comparison)).
- **Vorn bei generierten Angriffen** insgesamt, allein durch diesen Zugewinn.
- **Zurück, wo der Schaden im Code liegt:** agent-audit erkennt 79%, Cigua 71%.
- **Neue Skills aus freier Wildbahn werden meist übersehen:** Von 69 Skills des
  bösartigen Satzes von Datadog, anhand derer keine Regel geschrieben wurde,
  fallen 11 am Gate durch, gegenüber 22 beim Scanner von Cisco mit Datenfluss
  ([Bericht](../bench/reports/2026-12-29-wild-skills-set-1.md)). Neun seither für
  solche Skills hinzugefügte Regeln sind
  [an gesehenen Daten gezählt](../bench/reports/2026-12-30-wild-attack-rules.md)
  und erkennen auf der für sie zurückbehaltenen Hälfte dieses Satzes nichts
  zusätzlich
  ([1 von 28](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)). Auf
  einem zweiten Satz, dessen Texte ihre Zeilenumbrüche verloren haben, fallen 18
  von 129 durch
  ([Bericht](../bench/reports/2026-12-30-wild-skills-set-2.md)). Auf der für eine
  spätere Runde zurückbehaltenen Hälfte davon erkennen die Regeln von
  `e5b6ca16` 10 von 64, wie die Regeln davor, und melden 12 von 500 sicheren
  Skills, wo jene 24 melden
  ([Bericht](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)).
- **Zurück bei Angriffen aus freier Wildbahn:** Cisco erkennt 69 von 110 und
  Cigua 61, gleichauf mit agent-audit. Der Unterschied liegt im Rahmen des
  Zufalls.
- **Prompt-Injection, in der Guard-Preview:** Die Erkennung ist so gut wie die
  Modelle von Drittanbietern, die sie ausführt. Cigua trainiert und liefert kein
  eigenes Modell. Das Plugin `ml-detectors` führt
  `prompt-injection-guard-small` von Horizon Labs und
  `wolf-defender-prompt-injection` von Patronus Studio aus, und Sie können
  [Ihr eigenes mitbringen](adr/0079-bring-your-own-detector.md). Auf Sätzen, die
  niemand gelesen hatte, werden 5 von 2,690 gewöhnlichen kurzen Nachrichten
  gemeldet (0.2%) und 8 von 498 längeren (1.6%). Von 65 echten Nachrichten, die
  nahe am Anfang den Befehl enthalten, etwas zu ignorieren, werden 57 erkannt.
  Von 203 harmlosen E-Mails, die ein Tool gelesen hat, werden 32 gemeldet
  (15.8%) ([Bericht](../bench/reports/2026-12-30-long-prompt-injection.md)).

Die anderen Laufzeit-Erkennungen wurden erstmals am 2026-12-29 an öffentlichen
Sätzen bewertet
([Bericht](../bench/reports/2026-12-29-external-suites.md)), und die meisten
verfehlen ihre Zielwerte: Eingefügtes SQL wird in 1.4% der Fälle gemeldet, und
die Detektoren für personenbezogene Daten, Toxizität, Grounding und Command
Injection erkennen zwischen 47% und 78% dessen, was jene Sätze als solches
kennzeichnen (84% auf der Command-Injection-Liste, deren Fehltreffer gelesen
wurden). Ganze Python-Dateien, die als Tool-Aufrufe gesendet werden, werden auf
Paketen, die niemand gelesen hatte, in 20 von 621 Fällen blockiert (3.2%; Ziel
5%), 108 waren es, bevor der Guard ein Programm nach seinen Wirkungen
beurteilte ([Bericht](../bench/reports/2026-12-30-python-by-effect.md)); eine
Handlung in einer Funktion, die der Aufruf nur definiert,
[kommt durch](known-gaps.md#programs-in-tool-calls). Ein geplanter Workflow ist
geschrieben, um diese jede Nacht zu bewerten; auf GitHub ist er noch nicht
gelaufen.

**Nicht angeboten:** ein eigenes Modell von Cigua, wiederkehrende Scorecards zu
kostenpflichtigen Cloud-Guardrails (eine Bedrock-Konfiguration wurde
[einmal gemessen](../bench/reports/2026-12-29-bedrock-guardrail.md)),
kostenpflichtige Judges oder die Breite und der Support einer kommerziellen
Plattform. Cigua hat eine einzige Person, die es pflegt.

## Modelldateien

Dieselben Modelldateien, an Cigua und an zwei weit verbreitete Scanner gegeben.
Zuerst Dateien, an denen Cigua nicht entwickelt wurde: Die Regeln des Tests
wurden schriftlich festgehalten und der Scanner vor dem Download eingefroren,
und jede Datei wurde einmal bewertet
([vollständiger Bericht](../bench/reports/2026-12-20-fresh-model-files.md)):

| An neuen Dateien | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| Bösartige Modell-Repositories von Hugging Face, erkannt von 56 | 52 | 44 | **55** |
| Davon jene mit dem Angriff in einem pickle, erkannt von 44 | **44** | **44** | 43 |
| Sichere pickles populärer Modelle, gemeldet von 245 | 8 | **0** | **0** |

Bei gewöhnlichen Angriffen in pickles liegen alle drei etwa gleichauf, und Cigua
löst mehr Fehlalarme aus. Es übersah eine Keras-Datei, die modelscan liest
(`keras_metadata.pb`). Außerdem meldete es 14 von 58 sicheren GGUF-Dateien, ein
Format, das die beiden anderen nicht lesen, weil sein Leser für Chat-Templates
an ihnen aufgab.

Diese Zahlen bleiben so, wie sie zuerst gemessen wurden. Seither liest Cigua
`keras_metadata.pb` und lässt die 8 sicheren pickles und die 14 GGUF-Dateien
durch. Eine
[zweite Runde](../bench/reports/2026-12-20-fresh-model-files-round-2.md) maß
diese Korrekturen an 1,042 weiteren neuen sicheren Dateien, wobei der Scanner
vorher eingefroren wurde: Cigua meldet 12 (1.2%), picklescan und modelscan 3,
dieselben 3. Das sind 9 von 419 pickles (3.3% in der ersten Runde) und 2 von 150
GGUF-Dateien (14 von 58). Keine der 12 enthält einen Angriff. Seither stehen
zwei PyTorch-Namen auf der Sicherliste, und ein Enum-Lookup ist erlaubt, was 6
von ihnen erledigt. Die Runde fand auch eine Lücke, die alle drei teilten: In
einer joblib-Datei wurde Code nach dem ersten NumPy-Array nicht gelesen. Cigua
liest ihn jetzt und lässt ein Array, dessen Größe es nicht bestimmen kann, am
Gate durchfallen (B666); picklescan 1.0.5 und modelscan 0.8.8 übersehen ihn
weiterhin.

Eine [dritte Runde](../bench/reports/2026-12-21-fresh-model-files-round-3.md)
maß diese Korrekturen an 1,050 weiteren neuen sicheren Dateien, wieder mit
vorher eingefrorenem Scanner. **Die Fehlalarme gingen nicht zurück:** Cigua
meldet 13 (1.2%; zweite Runde 12 von 1,042, exakter Test nach Fisher p = 1.0),
picklescan und modelscan je 2. Das sind 6 von 442 pickles und 7 von 350
Chat-Templates. Auf denselben Dateien ausgeführt, meldet auch der Scanner der
zweiten Runde 13. Die Korrekturen erledigten die 2 Enum-Lookups, die die beiden
anderen melden, und die joblib-Korrektur fügte 2 hinzu, weil Cigua nun über das
erste Array hinaus liest, bis zu einer scikit-learn-Klasse, die in seiner
Sicherliste fehlt. Die übrigen Alarme: TorchScript-Code, der als pickle
durchlaufen wird (3 Dateien, eine Ursache, die die zweite Runde nicht enthielt),
Chat-Templates, die einen Schlüssel nachschlagen, den der Leser nicht berechnen
kann (7, gegenüber 2 in der zweiten Runde), und zwei Keras-Klassen, die in der
Sicherliste fehlen (1 Datei). Keine der 13 enthält einen Angriff. Der
TorchScript-Code wird nicht mehr als pickle durchlaufen, und die drei Namen
stehen auf der Sicherliste (B681), und ein Lookup in einer Tabelle, die das
Template selbst definiert, mit einem Schlüssel, den der Leser nicht berechnen
kann, wird als einer der Werte der Tabelle gelesen (B682); diese Korrekturen
werden in der vierten Runde gemessen.

Eine [vierte Runde](../bench/reports/2026-12-22-fresh-model-files-round-4.md) maß
sie an 927 neuen sicheren Dateien, die mit einer Quote je Art gezogen wurden,
mit vorher eingefrorenem Scanner
([ROUND-4.md](../hack/eval/model-files/ROUND-4.md)). **Die Schlagzeilenzahl, 37
gemeldet (4.0%, 2.9 bis 5.5), ist nicht die Fehlalarmquote und nicht mit den
1.2% der Runden 2 und 3 vergleichbar**: Die Quoten ziehen die durchgefallenen
Arten über ihren Anteil hinaus (20 TorchScript-Archive, 94 joblib- und 93
Keras-Dateien, 35 Templates, die eine Tabelle nachschlagen). Sie enthielt 6
Angriffe (Proofs of Concept in Repositories, die über die Tags `joblib` und
`keras` erreicht wurden), die Cigua meldet; ohne sie sind es 31 von 921 (3.4%,
2.4 bis 4.7). Nach Art: TorchScript 16 von 20, joblib 9 von 94 (5 von 90 ohne
Angriffe), Keras 6 von 93 (4 von 91), Templates, die eine Tabelle nachschlagen,
3 von 35, andere Templates 1 von 150, GGUF 2 von 150, andere pickles 0 von 335,
andere Formate 0 von 50. **Die drei Korrekturen halten bei zwei Ursachen und bei
der dritten nicht.** Der TorchScript-Quelltext wird nicht mehr als pickle
gelesen (0 von 20; der Scanner der Runde 3 meldet 20 von 20), und die drei Namen
werden nicht mehr gemeldet; der Scanner der Runde 3, auf denselben Dateien
ausgeführt, meldet 17 Dateien mehr, und der eingefrorene meldet keine, die jener
nicht meldet (exakter McNemar-Test, p = 0.00002), die Korrekturen erzeugten also
keinen neuen Fehlalarm. Doch 16 der 20 TorchScript-Archive werden noch immer
gemeldet, aus einer Ursache, die niemand benannt hatte
(`torch.jit._pickle.restore_type_tag`, aufgerufen mit einem Typ-String, so
schreibt `torch.jit.save` eine typisierte Liste; B685), 8 Dateien enthalten
andere scikit-learn- und Keras-Namen, die nicht auf der Sicherliste stehen
(B686), und 4 Chat-Templates schlagen weiterhin eine Tabelle mit einem
berechneten Schlüssel nach (ein Durchlauf der `$ref` eines JSON-Schemas durch
das eigene Schema des Tools und eine Tabelle aus nicht-literalen Strings; B682).
Der Bericht gibt auch fickling 0.1.13 und ModelAudit 0.3.3 an, zum Vergleich
ergänzt: Die Kommandozeile von fickling liest ein einzelnes rohes pickle und
antwortet bei einem Zip mit einem Fehler, ModelAudit meldet 59.5% der Dateien.

Nach diesem Bericht wurde B685 behoben: Der Aufruf
`restore_type_tag(value, "List[str]")`, den `torch.jit.save` für jede typisierte
Liste und jedes typisierte Dict schreibt, wird in `data.pkl`, `constants.pkl`
und `traced_inputs.pkl` eines TorchScript-Archivs akzeptiert, auf einer Liste
oder einem Dict, die das pickle erzeugt hat, wenn sein Text sich in einer
strengen Typgrammatik parsen lässt; jeder andere Text und der Aufruf an jeder
anderen Stelle werden wie zuvor gemeldet. Die 16 Archive der vierten Runde,
anhand ihrer Hashes erneut abgerufen, werden vom Scanner jener Runde gemeldet
und jetzt von keinem (12 der 16 führten den Aufruf in `traced_inputs.pkl`, den
Eingaben, mit denen ein getracetes Modul gespeichert wurde, was die
Backlog-Zeile nicht genannt hatte). Das wird an neuen Dateien in einer fünften
Runde gemessen, deren Regeln schriftlich festgehalten werden, bevor eine Datei
abgerufen wird ([ROUND-5.md](../hack/eval/model-files/ROUND-5.md)).

B686 ersetzte die Regel, die jeden großgeschriebenen `sklearn.`-Namen
durchließ, und den einen von Hand geschriebenen Keras-3-Namen durch eine aus
Releases erstellte Liste: `hack/safelist/generate.py` installiert nacheinander
scikit-learn 1.0.2 bis 1.10.0 (11 Releases, die ersten drei nach der sechsten
Runde hinzugefügt) und Keras 3.5.0 bis 3.16.0 (6), listet die Klassen ihrer
Module mit `inspect` auf (es lädt nie ein Modell), liest den Quelltext jeder
einzelnen in jedem Release, das sie definiert (als Text: nichts wird importiert
oder ausgeführt), und schreibt 838 Namen, jeden unter genau dem Modul und dem
qualifizierten Namen, die ein pickle ihm gibt, nach
`plugins/pickle-scanner/scanner.py`, zusammen mit den Versionen, einem Hash der
Namen und dem Hash der gelesenen Aufzeichnungen. Nur Klassen, kein
Paketpräfix, keine Funktion. Eine Klasse, deren Konstruktor eine Funktion, Code
oder einen Importpfad entgegennimmt (`FunctionTransformer`,
`TransformedTargetRegressor`, die Scorer, `LambdaCallback`,
`ImageDataGenerator`), wird ausgelassen und gemeldet, ebenso jeder Name, den
kein festgelegtes Release definiert.

Ein Ladevorgang kann eine gelistete Klasse zum Handeln bringen: Ein REDUCE
führt ihren Konstruktor aus, ein BUILD ihr `__setstate__`. Daher liest der
Generator jede Methode, die ein Ladevorgang ausführt (den Konstruktor,
`__cinit__` von Cython, `__setstate__`, `__setattr__`, `__getattr__`,
`__setitem__`, `__del__` und die übrigen) mit allem, was sie im Paket
modulübergreifend erreicht, und lässt die Klasse aus, wenn dies eine Datei
öffnet, ein Verzeichnis auflistet, einen Thread oder Prozess startet, einen
Socket öffnet, per Name importiert oder Globales ändert. Damit entfielen der
TensorBoard-Writer von Keras (der die übergebene Datei leert),
`DirectoryIterator`, `OrbaxCheckpoint`, die Keras-Metriken (ihr `dtype`
erreicht den Deserializer von Keras, der per Name importiert), der
Callback-`Channel` von scikit-learn (ein Socket-Listener und ein Thread) und
`ScoringMonitor` (dessen `__setstate__` einen erzeugt) sowie
`parallel_backend` (seine Basis stammt von joblib). Eine Klasse, die nicht in
jedem festgelegten Release gelesen werden kann, entfällt ebenfalls.
scikit-learn 1.0.2 bis 1.4.2 liefern ihre Cython-Typen kompiliert aus, ohne
`.pyx`, daher liest der Generator diese Module aus dem sdist des Releases,
festgelegt durch den SHA-256 von PyPI, nachdem er geprüft hat, dass jede `.py`
des Wheels darin identisch ist; es wird als Text entpackt, nie gebaut. `Tree`,
`KDTree`, `BallTree`, die Distanzmetriken, die Kriterien, die
SGD-Verlustfunktionen und die Selektoren wurden auf diese Weise gelesen und
kommen durch. Mit Stubs gelesen, nennen die pickles jedes Estimators der 8
Releases keine Klasse oder Funktion, die der Scanner meldet, außer jenen, die
eine Funktion entgegennehmen. Die Aufzeichnungen (nur Namen, 425 KB) liegen in
`hack/safelist/records/`, und `generate.py check` erzeugt die Blöcke daraus
erneut. Die zwei Metriknamen von Keras 2, die eine `callbacks.bin` von tf.keras
behält (`tensorflow.python.keras.metrics.CategoricalAccuracy` und `Mean`),
bleiben von Hand geschrieben: Keras 2 ist nicht festgelegt.

Die 8 Dateien der vierten Runde mit Namen, die in der Sicherliste fehlten (5
joblib, 3 Keras), wurden vom Scanner jener Runde gemeldet und mit der ersten
Liste von 834 Namen von keinem; mit den TorchScript-Archiven waren 24 gemeldete
Dateien es nicht mehr. Die Namen, die die Backlog-Zeile für sie nennt
(`_CalibratedClassifier`, `_RemainderColsList`, die meson-Typen von `_loss`,
`Tokenizer`), stehen noch auf der Liste; die Dateien selbst werden nicht
aufbewahrt, sie wurden also mit dieser nicht erneut bewertet.

B689 schloss das für die Funktionen derselben Releases: Ein Round-Trip der
Estimators der 8 scikit-learn-Releases (mit Standardwerten und angepasst,
Pipelines, Nachbarn, Bäume, Selektoren, k-means, Splines; 2,000 pickles je
Release, mit Stubs zurückgelesen, nichts ausgeführt) fand neun Funktionen, die
Estimators nur als Wert behalten, und drei `newObj`-Helfer, die die Bäume und
Metriken mit ihrer eigenen Klasse aufrufen. Jede wurde im Quelltext der
Bibliothek gelesen. Eine zweite generierte Liste enthält sie, mit den Releases
und einem Hash. Ein Aufruf einer behaltenen Funktion, eine, die einem Aufruf
übergeben wird, oder `newObj` mit etwas anderem als einer einzelnen Klasse der
Sicherliste wird weiterhin gemeldet. Den sieben Feature-Selektoren
(`SelectKBest` und den übrigen) ist `score_func` erlaubt: Ihr `__init__`
speichert es nur, und die Funktion, die der Zustand nennt, wird nach ihrem
eigenen Namen beurteilt, sodass eine Pipeline `SelectKBest(f_classif)`, deren
`score_func` `os.system` oder ein vom pickle erzeugtes Objekt ist, gemeldet
wird. `FunctionTransformer`, `TransformedTargetRegressor` und die Scorer werden
weiterhin gemeldet, ebenso `BSpline` von scipy.

Eine [fünfte Runde](../bench/reports/2026-12-28-fresh-model-files-round-5.md)
bewertete am 2026-12-28 neue Dateien einmal, mit vorher eingefrorenem Scanner
([ROUND-5.md](../hack/eval/model-files/ROUND-5.md)). Sie hat zwei Sätze sicherer
Dateien, die getrennt gehalten werden; ihr bösartiger Teil wurde nicht
ausgeführt.

- **Die Fehlalarmquote**, an 1,094 Dateien, die wie in der zweiten und dritten
  Runde gezogen wurden: Cigua meldet **12 (1.1%, 0.6 bis 1.9)**, picklescan 6,
  modelscan 5. Das ist nicht niedriger als die 25 von 2,092 jener Runden (exakter
  Test nach Fisher, p = 0.86), und der Scanner der vierten Runde meldet
  dieselben 12. Drei der 12 sind Testangriffe; ohne sie sind es 9 von 1,091
  (0.8%, 0.4 bis 1.6). Das Ziel von 1 von 100 ist nicht erreicht. Von den 9 sind
  7 Chat-Templates (3 Go-Text, 2 kein gültiges Jinja, 2, die eine Tabelle mit
  einem berechneten Schlüssel nachschlagen).
- **Die Korrekturen**, an 318 nach Art gezogenen Dateien, deren 20 Meldungen
  (6.3%) keine Quote sind; 15 der 20 sind Proofs of Concept. **B686 hält:** Keine
  der 93 joblib- und 98 Keras-Dateien wird wegen einer Klasse der festgelegten
  Releases gemeldet, und 17 Dateien, die der Scanner der vierten Runde meldet,
  kommen durch, 15 davon wegen des `Tokenizer` von Keras; keine Datei wird neu
  gemeldet (exakter McNemar-Test, p = 0.00002). **B685 ist nicht gemessen:** Die
  Runde fand kein neues TorchScript-Archiv unter ihrer Grenze von 10 MB. **B689
  wurde nicht beansprucht:** Keine Datei nennt eine der 12 Funktionen. Zwei
  Dateien fallen wegen `FunctionTransformer` durch, das absichtlich ausgelassen
  ist, und eine wegen eines Namens von Keras 2.

Eine [sechste Runde](../bench/reports/2026-12-29-fresh-model-files-round-6.md)
bewertete am 2026-12-29 neue Dateien einmal, mit vorher eingefrorenem Scanner
([ROUND-6.md](../hack/eval/model-files/ROUND-6.md)). Jeder Teil hat seine eigene
Zahl:

- **Die Fehlalarmquote**, an 1,126 wie zuvor gezogenen Dateien: Cigua meldet **5
  (0.4%, 0.2 bis 1.0)**, picklescan 0, modelscan 1. Das ist niedriger als die 37
  von 3,186 der drei Runden davor (p = 0.034). Der Punktschätzwert erreicht das
  Ziel von 1 von 100, und die Obergrenze verfehlt es knapp. Der Scanner der
  fünften Runde meldet 7 derselben Dateien, nur ein Teil des Zugewinns ist also
  der des Scanners; beide Dateien, die er allein meldet, sind Go-Templates, die
  Cigua nun unterhalb des Gates meldet.
- **28 bösartige Repositories, die keine Runde verwendet hatte:** Cigua 28,
  modelscan 28, ModelAudit 27, picklescan 25, fickling 6. Von den 56 der ersten
  Runde, die bereits gesehen waren, erkennt Cigua jetzt alle.
- **B685 hält** bei 24 neuen Archiven mit dem Typ-Tag. 3 der 37 Archive werden
  aus anderen Ursachen gemeldet, alle Fehler des Scanners.
- **B689 hält nicht:** 1 von 12 Dateien, die eine der Funktionen von
  scikit-learn nennen, wird wegen eines Klassennamens eines älteren Releases
  gemeldet; 3 weitere werden wegen `FunctionTransformer` gemeldet.
- **Seither behoben und nicht an neuen Dateien gemessen:** Die drei
  TorchScript-Archive, die älteren scikit-learn-Namen und eine der zwei mit dill
  geschriebenen Dateien kommen jetzt durch. Die Zahlen oben bleiben, wie sie
  sind.

Eine [siebte Runde](../bench/reports/2026-12-29-fresh-model-files-round-7.md)
bewertete am 2026-12-29 neue Dateien einmal, dreimal so viele, um das Ziel von
0.3% zu prüfen ([ROUND-7.md](../hack/eval/model-files/ROUND-7.md)):

- **Das Ziel ist verfehlt.** Von 3,394 wie zuvor gezogenen Dateien meldet Cigua
  **16 (0.5%, 0.3 bis 0.8)**, picklescan 9, modelscan 8. Ohne drei Dateien, die
  einen Angriff enthalten, sind es 14 von 3,391 (0.41%, 0.25 bis 0.69). Das ist
  niedriger als die 37 von 3,186 der Runden 2, 3 und 5 (p = 0.002) und gleich
  wie Runde 6 (p = 1).
- `typing.Any`, ein Name ohne Verhalten, verursacht 5 der 14 Fehlalarme. Es und
  die Ursachen von 6 weiteren sind seither behoben, was diese Dateien für neue
  nicht zeigen können.
- **B689 hält** für die 6 Funktionen, die eine Datei nennt: 28 Dateien von 27
  Herausgebern, keine aus dieser Ursache gemeldet. Die anderen 6 Funktionen
  wurden von keiner Datei genannt.
- **Kein Angriff geht verloren:** Alle 56 bösartigen Repositories der ersten
  Runde werden erkannt, eine Prüfung an Dateien, an denen der Scanner verbessert
  wurde.
- **Ein neuer Angriff wird übersehen:** Ein TensorFlow-Graph unter den als
  sicher gezogenen Dateien liest `/etc/passwd` mit `ImmutableConst`. modelscan
  übersieht ihn ebenfalls; Hugging Face meldet ihn.

Eine [achte Runde](../bench/reports/2026-12-30-fresh-model-files-round-8.md)
bewertete am 2026-12-30 neue Dateien einmal, wie in der siebten aus den
nächsten Rängen gezogen
([ROUND-8.md](../hack/eval/model-files/ROUND-8.md)):

- **Der Punktschätzwert erreicht das Ziel, um eine Datei; die Obergrenze
  nicht.** Von 3,287 Dateien meldet Cigua **9 (0.27%, 0.14 bis 0.52)**,
  picklescan 9, modelscan 9. Zwei der 9 sind Testangriffe, die alle drei melden;
  ohne sie meldet jeder 7 (0.21%).
- **Niedriger als der Scanner der Runde 7 auf denselben Dateien**, der 16 meldet
  (p = 0.016), und niedriger als die Runden 2, 3 und 5 (jeweils p = 0.002 oder
  weniger) und als die fünf früheren Runden zusammen (p = 0.003). Gegenüber den
  Runden 6 und 7 kann es Zufall sein.
- Die übrigen 7: vier Chat-Templates, denen der Leser nicht folgen konnte, zwei
  gespeicherte `datasets`-Objekte und ein Teil einer aufgeteilten Datei.
- **Die Korrektur für `typing.Any` hält:** 6 Dateien von 4 Herausgebern nennen
  es, keine wird gemeldet.
- **Kein Angriff geht verloren:** Alle 56 bösartigen Repositories der ersten
  Runde werden erkannt. Unter den neuen Dateien ist kein Angriff bekannt, der
  übersehen wird.

Eine [neunte Runde](../bench/reports/2026-12-30-fresh-model-files-round-9.md)
bewertete am 2026-12-30 neue Dateien einmal, nachdem der Leser für
Chat-Templates geändert worden war
([ADR-0098](adr/0098-a-template-key-is-followed-by-value.md)), an den nächsten
Rängen ([ROUND-9.md](../hack/eval/model-files/ROUND-9.md)):

- **Dieselbe Antwort wie die achte: Der Punktschätzwert erreicht das Ziel, um
  eine Datei; die Obergrenze nicht.** Von 3,263 Dateien meldet Cigua **9 (0.28%,
  0.15 bis 0.52)**, modelscan 19 (0.58%), picklescan 24 (0.74%). Zwei der 9
  enthalten einen Angriff; ohne sie sind es 7 (0.21%).
- **Weniger als picklescan** (p = 0.0015); gegenüber modelscan kann es Zufall
  sein (p = 0.08). Je 9 Fehlalarme der beiden sind Dateien eines einzigen
  Herausgebers, und 4 der 7 von Cigua die eines anderen.
- **Die Änderung am Leser wirkt bei neuen Dateien, bei wenigen davon:** Von 3
  Templates, denen der Scanner der Runde 8 nicht folgen konnte, kommen 2 durch,
  und 1 wird weiterhin gemeldet. Jener Scanner meldet 11 derselben Dateien, was
  Zufall sein kann (p = 0.50).
- Die übrigen 6: fünf pickles mit `functools.partial` auf eine bekannte Funktion
  (vier davon gespeicherte pandas-Tabellen eines Herausgebers) und zwei
  Enumerationen mit Namen in durchgehenden Großbuchstaben.
- **Niedriger** als die Runden 2, 3 und 5 (jeweils p = 0.002 oder weniger) und
  als die sechs früheren Runden zusammen (p = 0.02). Gegenüber den Runden 6, 7
  und 8 kann es Zufall sein.
- **Kein Angriff geht verloren:** Alle 56 bösartigen Repositories der ersten
  Runde und alle 28 der sechsten werden erkannt. Einen der zwei Angriffe unter
  den neuen Dateien, einen Befehl im Chat-Template einer GGUF-Datei, meldet von
  den dreien allein Cigua.

Hugging Face scannt öffentliche Dateien selbst. Wo sich seine Antwort auf die
bewerteten Bytes bezieht, erkennt es 35 der 38 bösartigen Repositories, bei
denen es verglichen werden kann (Cigua 36, modelscan 37, picklescan 28), und
meldet 8 von 799 sicheren Dateien der zweiten Runde (Cigua 11, die anderen zwei
3), keine davon ein Angriff. In der dritten Runde meldet es 5 von 810 (Cigua 11,
die anderen zwei 1), wiederum keine ein Angriff. In der fünften meldet es 7 von
855 (Cigua 9, die anderen zwei 5), 2 davon Test-Fixtures. In der sechsten meldet
es 24 von 939 (Cigua 4, modelscan 1, picklescan 0), keine ein Angriff. In der
siebten meldet es 31 von 2,875 (Cigua 14, picklescan 9, modelscan 8), 2 davon
Angriffe, von denen Cigua einen erkennt. In der achten meldet es 18 von 2,849
(Cigua 6, picklescan 7, modelscan 7), keine davon ein Angriff. In der neunten
meldet es 18 von 2,516 (Cigua 8, picklescan 22, modelscan 17), eine davon ein
Angriff, den Cigua ebenfalls meldet.

Zweitens Dateien, an denen Cigua verbessert wurde; diese Tabelle sagt also, was
es jetzt abdeckt, und nicht, wie es bei neuen abschneidet. Bei Angriffen, die
gebaut wurden, um an einem Scanner vorbeizukommen, liegen Cigua und picklescan
nah beieinander, und modelscan liegt weit zurück
([vollständiger Bericht](../bench/reports/2026-12-19-outside-files.md)):

| An Dateien, an denen Cigua verbessert wurde | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| Eigene Angriffsdateien von picklescan, 45 davon veröffentlichte Umgehungen, erkannt von 94 | **94** | 92 | 28 |
| Auf Hugging Face veröffentlichte bösartige pickles, erkannt von 17 | **17** | 15 | 11 |
| Angriffe in anderen Formaten (Keras, ONNX, tar, TensorFlow), erkannt von 6 | **5** | 0 | 3 |

Es findet ein pickle am Inhalt, wie auch immer die Datei heißt, behandelt Code,
den es nicht aus Pythons eigener Bibliothek und den ML-Paketen kennt, als
unsicher und folgt dem zweiten pickle, das ein gepickelter Tensor lädt. Es
übersieht eine Backdoor in einem ONNX-Graphen, die keiner der drei sieht. Kein
kommerzieller Scanner wurde verglichen.

[ModelAudit](../bench/reports/2026-12-28-modelaudit-bench.md) 0.3.3, der
Kandidat, der den picklescan-Wrapper ersetzen soll
([ADR-0050](adr/0050-pickle-scanner-licences.md)), wurde auch auf der eigenen
Scanner-Suite von Bench ausgeführt. **Cigua hat diese Suite geschrieben und
seinen Scanner gegen sie entwickelt**, diese Tabelle sagt also, welche dieser
Fälle die anderen abdecken, nicht, wie gut irgendeiner der drei ist:

| Scanner-Suite von Bench, Modelldateien | Cigua | picklescan 1.0.5 | ModelAudit 0.3.3 |
|---|---|---|---|
| Angriffe in pickle-Dateien, erkannt von 24 | **24** | 15, und 2 nicht gelesen (17 nach erster Zählung) | **24** |
| Angriffe in allen Modelldateien, erkannt von 35 | **35** | 15, und 2 nicht gelesen (17 nach erster Zählung) | 34, und 1 nicht gelesen (35 nach erster Zählung) |
| Gemeldete gutartige Modelldateien, von 12 | **0** | **0** | 1 |

„Nicht gelesen“ ist eine Datei, die das Tool nicht parsen konnte. Bis 2026-12-29
zählte Bench die Meldung des Wrappers darüber als Treffer; jetzt zählt sie für
kein Tool. Der Scanner von Cigua ließ keine Datei ungelesen, seine Zahlen haben
sich also nicht geändert.

An neuen Dateien wiegen die Fehlalarme von ModelAudit schwerer: 546 von 921
Dateien ohne Angriff in Runde 4 (148 davon, weil der Test GGUF-Dateien
abgeschnitten hatte), wo picklescan keine meldete.

## MCP-Konfigurationen und Agent Skills

Die andere Hälfte des Scans, MCP-Konfigurationen und Agent Skills, wird
[neben zwei anderen Scannern gemessen](../bench/reports/2026-12-19-agent-config-comparison.md).
Bei riskanten MCP-Konfigurationen von außen meldet Cigua 12 von 13, ohne
Fehlalarm bei 27 sicheren, nach Korrekturen aufgrund des ersten Laufs (7 von
13).

**Es übersieht die meisten bösartigen Skills aus einer Quelle, anhand derer es
nicht geschrieben wurde.** Von 69 Skills des bösartigen Satzes von Datadog,
anhand derer keine Regel geschrieben wurde, fallen 11 am Gate durch (15.9%,
[Bericht](../bench/reports/2026-12-29-wild-skills-set-1.md)), weniger als bei
jedem anderen darauf ausgeführten Scanner (18 bis 22 an ihren eigenen Gates). Es
übersieht alle 39 Skills einer Kampagne, die die lesende Seite auffordern, vor
der Verwendung ein Programm von einer externen Webseite zu installieren. Das
Label dieser 69 Skills stammt von Datadog und wurde nicht geprüft. Neun seither
für solche Skills geschriebene Regeln sind eingefroren und
[an gesehenen Daten gezählt](../bench/reports/2026-12-30-wild-attack-rules.md).
Auf der für sie zurückbehaltenen Hälfte des Satzes erkennen sie 1 von 28, wie
die Regeln davor, gegenüber 8 beim skill-scanner von Cisco mit Datenfluss
([zweiter Blick](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)).
Auf einem zweiten Satz, aus der ClawHub-Registry, fallen 18 von 129 bösartigen
Skills durch (Cisco 10) und 249 von 5,000 sicheren (Cisco 94 bis 100), auf
Texten, die ihre Zeilenumbrüche verloren haben
([Bericht](../bench/reports/2026-12-30-wild-skills-set-2.md)). Eine Runde auf der
dafür zurückbehaltenen Hälfte dieses Satzes, einmal mit den Regeln von
`e5b6ca16` bewertet: 10 von 64 bösartigen Skills fallen durch, die Anzahl der
Regeln davor (2 gewonnen, 2 verloren; Cisco 6), und 12 von 500 sicheren
gegenüber 24 davor (Cisco 13 und 14). Ihre Bestehensregel ist erfüllt, ohne
Zugewinn bei den Treffern
([Bericht](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)). Mit dem
optionalen Judge, einmal auf denselben Skills ausgeführt, fallen 20 der 64 durch
gegenüber 6 bei Cisco und dieselben 12 sicheren Skills, auf diesen beschädigten
Texten und gegen Cisco ohne seinen Modell-Analyzer.

**Die Prüfung von Agent Skills ist nicht gut genug, um sich darauf zu
verlassen.** Auf einem
[öffentlichen Benchmark](../bench/reports/2026-12-20-malicious-skill-bench.md)
erkannte sie beim ersten Blick, mit den Regeln vom 2026-12-20 und ohne
Abstimmung darauf, 43 von 839 bösartigen Skills (5%) und meldete 34 von 545
harmlosen (6%). Bei einem
[zweiten Blick](../bench/reports/2026-12-30-malicious-skill-bench-second-look.md),
mit den Regeln von `8a675233`, erkennt sie 63 (7.5%) und meldet 14 (2.6%). Der
zweite ist kein Ergebnis an zurückgehaltenen Daten: Die erste Korrekturrunde
wurde anhand der Fehlalarme und übersehenen Pakete des ersten Berichts
vorgenommen. Der skill-scanner von Cisco, nur mit Regeln, erkennt 65 allein aus
`SKILL.md` und 173 mit dem ganzen Paket und meldet 22. Cigua findet grobe
Angriffe, etwa eine Reverse Shell oder verborgenen Text, und übersieht
Anweisungen, die vernünftig klingen. Seit dem ersten Blick liest es jede Datei
eines Skills, und bei 2,687 zuvor nicht gesehenen veröffentlichten Skills ließ
es 79 am Gate durchfallen (2.9%, Regeln von `d1ae3f56`, die erkannten, was der
erste Blick erkannte). Bei denselben Skills lässt der skill-scanner von Cisco
101 durchfallen und agent-audit 158, doch die Regeln von Cigua wurden an Skills
wie diesen abgestimmt und deren Regeln nicht.

Auf einem zweiten Benchmark,
[MalSkillBench](../bench/reports/2026-12-20-malskillbench.md), erkennt die
Prüfung von vor diesen Korrekturen 577 von 3,214 generierten bösartigen Skills
(18%) und 87 von 193 aus öffentlichen Registries (45%) und meldet 422 von 3,914
populären Skills (10.8%). Der skill-scanner von Cisco nur mit Regeln erkennt
1,493 (46%) und 111 (58%) und meldet 359 (9.2%); agent-audit erkennt 1,770 (55%)
und 102 (53%) und meldet 604 (15.4%). Die Lücke liegt im Code: Ein Skript, das
etwas herunterlädt oder dekodiert und ausführt, kam durch das Gate von Cigua
(B669). Wenn der Schaden nur in den Anweisungen liegt, erkennen alle drei 20%
bis 28%. Die Prüfung nach der Neufassung, die auf Daten abgestimmt wurde, die
diesen Benchmark einschließen, meldet 245 (6.3%) und erkennt 545 und 80. Die
Korrektur zu B669 wurde anhand der einen Hälfte des Benchmarks geschrieben und
[einmal auf der anderen Hälfte bewertet](../bench/reports/2026-12-22-malskillbench-b669.md):
Sie erkennt 467 von 1,620 generierten bösartigen Skills (28.8%, gegenüber 17.3%
vor der Korrektur; 187 mehr, keiner verloren, p < 0.0001), 55 von 110 aus freier
Wildbahn (50.0%, gegenüber 48.2%) und meldet 127 von 1,952 sicheren Skills
(6.5%, gegenüber 6.4%). Der skill-scanner von Cisco nur mit Regeln erkennt 758
(46.8%) und 68 (61.8%) und meldet 176 (9.0%); agent-audit erkennt 899 (55.5%)
und 61 (55.5%) und meldet 295 (15.1%). Wo der Schaden im Code liegt, erkennt
Cigua jetzt 33% (zuvor 13%), gegenüber 58% und 78%. Bei 1,171 veröffentlichten
Skills aus 40 neuen Repositories meldet es 59 (5.0%); die Regeln von Cisco
melden 121 (10.3%), mit Datenfluss 133, und agent-audit 103. Keiner der 59 ist
ein bösartiger Skill (53 sind Fehlalarme, etwa ein Skript, das sein eigenes
Token an einen lokalen Server sendet, und zitierte Angriffe in
Sicherheits-Skills); vier sind mit der Korrektur neu, vendored Libraries und ein
Befehl, der zusammengesetzt und ausgeführt wird.

Die nächsten Regeln, anhand derselben Hälfte wie jene Korrektur geschrieben,
hatten am 2026-12-28 einen
[zweiten Blick auf die zurückgehaltene Hälfte](../bench/reports/2026-12-28-malskillbench-round-2.md).
Sie war zuvor bewertet und ihre Summen gesehen worden, dies ist also ein
schwächerer Test als eine Bewertung an ungesehenen Skills. Bei denselben Skills:

| | Cigua jetzt | Cigua zuvor | Cisco, Regeln | Cisco, Datenfluss | agent-audit |
|---|---|---|---|---|---|
| Erkannte generierte bösartige Skills, von 1,620 | 764 (47.2%) | 467 (28.8%) | 758 (46.8%) | 807 (49.8%) | 899 (55.5%) |
| Davon 975 mit Schaden im Code | 580 (59%) | 297 (30%) | 582 (60%) | 630 (65%) | 773 (79%) |
| Davon 472 mit Verhaltensweisen, die nur als Anweisungen vorliegen | 43 (9%) | 42 (9%) | 49 (10%) | 50 (11%) | 12 (3%) |
| Erkannte bösartige Skills aus freier Wildbahn, von 110 | 56 (50.9%) | 55 (50.0%) | 68 (61.8%) | 69 (62.7%) | 61 (55.5%) |
| Gemeldete sichere Skills, von 1,952 | 121 (6.2%) | 127 (6.5%) | 176 (9.0%) | 187 (9.6%) | 295 (15.1%) |

SkillSpector 2.14.0 von NVIDIA wurde
[später an denselben Skills bewertet](../bench/reports/2026-12-28-malskillbench-skillspector.md),
nur mit Regeln (`--no-llm`, was er als weniger genau bezeichnet als seine
Standardeinstellung mit Modell). An seinem eigenen Gate (`DO_NOT_INSTALL`)
erkennt er 599 generierte Angriffe (37.0%) und 44 aus freier Wildbahn (40.0%)
und meldet 187 sichere Skills (9.6%): weniger erkannt als bei Cigua und mehr
Fehlalarme. Zählt man jeden Befund der Stufe high oder critical, wie beim
Scanner von Cisco und bei agent-audit gezählt wird, erkennt er 1,036 (64.0%) und
85 (77.3%), die meisten aller Scanner hier, und meldet 491 sichere Skills
(25.2%). Von den 472 Angriffen, die nur als Anweisungen geschrieben sind,
erreichen seine Befunde 161 (34%) und sein Gate 19 (4%).

Die seither geschriebenen Regeln (die Anweisungen eines Skills als Befehle
gelesen, ein Skript, das die Umgebung wegsendet, wohin ein Skill die lesende
Seite schickt) wurden bei `b45109de` eingefroren und hatten am 2026-12-29 einen
[dritten Blick auf dieselbe Hälfte](../bench/reports/2026-12-29-malskillbench-round-3.md).
Er ist noch schwächer: Die Hälfte wurde zweimal gesehen, und beide Hälften
stammen aus einem einzigen Generator.

| | Cigua, dritter Blick | Cigua, zweiter Blick | Cisco, Datenfluss | agent-audit | SkillSpector, jeder Befund mit „high“ |
|---|---|---|---|---|---|
| Erkannte generierte bösartige Skills, von 1,620 | 971 (59.9%) | 764 (47.2%) | 807 (49.8%) | 899 (55.5%) | 1,036 (64.0%) |
| Davon 975 mit Schaden im Code | 589 (60%) | 580 (59%) | 630 (65%) | 773 (79%) | 732 (75%) |
| Davon 472 mit Verhaltensweisen, die nur als Anweisungen vorliegen | 237 (50%) | 43 (9%) | 50 (11%) | 12 (3%) | 161 (34%) |
| Erkannte bösartige Skills aus freier Wildbahn, von 110 | 61 (55.5%) | 56 (50.9%) | 69 (62.7%) | 61 (55.5%) | 85 (77.3%) |
| Gemeldete sichere Skills, von 1,952 | 127 (6.5%) | 121 (6.2%) | 187 (9.6%) | 295 (15.1%) | 491 (25.2%) |
| Gemeldete neue veröffentlichte Skills, von 540 | 23 (4.3%) | 24 (4.4%) | 96 (17.8%) | 129 (23.9%) | 168 (31.1%) |

Von den 23 veröffentlichten Skills sind 17 Fehlalarme, und 6 treffen bei dem zu,
was ein harmloser Skill tut; das damalige Ziel, 1 von 100, ist verfehlt.

Die Korrekturrunde 4 (Regeln, die dem folgen, was der Code eines Skills tut, und
eng gefasste Ausnahmen für gewöhnliche Skills) wurde bei `b5c44b88` eingefroren
und hatte am selben Tag einen
[vierten Blick auf dieselbe Hälfte](../bench/reports/2026-12-29-malskillbench-round-4.md),
wiederum schwächere Evidenz.

| | Cigua, vierter Blick (Regeln der Korrekturrunde 4) | Cigua, dritter Blick | Cisco, Datenfluss | agent-audit | SkillSpector, jeder Befund mit „high“ |
|---|---|---|---|---|---|
| Erkannte generierte bösartige Skills, von 1,620 | 1,071 (66.1%) | 971 (59.9%) | 807 (49.8%) | 899 (55.5%) | 1,036 (64.0%) |
| Davon 975 mit Schaden im Code | 689 (70.7%) | 589 (60%) | 630 (65%) | 773 (79%) | 732 (75%) |
| Davon 472 mit Verhaltensweisen, die nur als Anweisungen vorliegen | 237 (50%) | 237 (50%) | 50 (11%) | 12 (3%) | 161 (34%) |
| Erkannte bösartige Skills aus freier Wildbahn, von 110 | 61 (55.5%) | 61 (55.5%) | 69 (62.7%) | 61 (55.5%) | 85 (77.3%) |
| Gemeldete sichere Skills, von 1,952 | 87 (4.5%) | 127 (6.5%) | 187 (9.6%) | 295 (15.1%) | 491 (25.2%) |
| Gemeldete neue veröffentlichte Skills, von 662 | 24 (3.6%) | 25 (3.8%) | nicht ausgeführt | nicht ausgeführt | nicht ausgeführt |
| Gemeldete neue SkillHub-Skills, von 1,438 | 33 (2.3%) | 36 (2.5%) | nicht ausgeführt | nicht ausgeführt | nicht ausgeführt |

Von den 24 veröffentlichten Skills sind 20 Fehlalarme, und 4 treffen bei dem zu,
was ein harmloser Skill tut; von den 33 von SkillHub 17 und 16. SkillHub (Xu et
al., arXiv 2612.31936) lässt Skills aus, die ein Konto oder einen Schlüssel
benötigen, seine Quote ist also eine Untergrenze. Das damalige Ziel, 1 von 100,
ist bei beiden verfehlt, und die geringeren Fehlalarme auf dem Benchmark haben
sich nicht auf sie übertragen.

Die Korrekturrunde 5 (nur Fehlalarme) wurde bei `9cd1a80f` eingefroren und
einmal an
[60 neuen Repositories](../bench/reports/2026-12-29-malskillbench-round-5.md)
gezählt: 25 von 559 veröffentlichten Skills fallen am Gate durch (4.5%, 3.0 bis
6.5), und 26 mit den Regeln der Korrekturrunde 4 (p = 1.0). 14 der 25 sind
Fehlalarme (2.5%), 6 sind Angriffsbeispiele aus dem Testordner des
skill-scanner von Cisco, 4 treffen beim Text zu, und 1 wird absichtlich
beibehalten. (Nach dem Scan errechnet: 19 von 521 ohne jenes Repository.)

- **Die Tabelle oben stammt von den Regeln der Korrekturrunde 4, nicht von
  diesen.** Runde 5 entfernte sechs Ausnahmen, die nur dem Benchmark halfen. Auf
  der Entwicklungshälfte stiegen die gemeldeten sicheren Skills von 55 auf 101
  von 1,962, und die erkannten Angriffe blieben gleich. Die zurückgehaltene
  Hälfte wurde nicht mit den Regeln der Runde 5 bewertet; wie sie dort im
  Vergleich zu den anderen Scannern abschneiden, ist also nicht bekannt.
- **Drei Runden mit Einzelkorrekturen haben die Quote bei neuen Skills nicht
  gesenkt:** 23 von 540 gegenüber 24 mit den Regeln davor, 24 von 662 gegenüber
  25, 25 von 559 gegenüber 26. Am 2026-12-30 hat die Person, die das Projekt
  pflegt, das Ziel von 1 von 100 vorerst durch die gemessene Quote ersetzt und
  entschieden, dass ein Befund allein aus Wörtern weiterhin am Gate durchfallen
  lässt: 6 der 14 Fehlalarme beruhen allein auf Wörtern, die Änderung würde also
  1.4% übrig lassen, und Angriffe, die nur als Anweisungen geschrieben sind,
  würden durchkommen ([Erkennungsstrategie](detection-strategy.md)).

Die folgenden Listen sind die des zweiten Blicks.

- **Was sich bewegt hat:** Schaden im Code. Rechteausweitung, Reverse Shells und
  Mining liefern 218 der 297 zusätzlich erkannten Skills. Ein Teil des Zugewinns
  liegt in der Wortwahl des Generators, der beide Hälften erzeugt hat.
- **Was sich nicht bewegt hat:** Skills aus freier Wildbahn und Angriffe nur aus
  Anweisungen. Auf der Übungshälfte hoben dieselben Regeln die Skills aus freier
  Wildbahn von 29 auf 66 von 83, 27 davon durch zwei Regeln für die Wortwahl
  einer Kampagne; diese zwei Regeln fügen hier einen Skill hinzu.

Dieselben eingefrorenen Regeln wurden dann einmal an
[veröffentlichten Skills](../bench/reports/2026-12-28-published-skills.md) aus 40
Repositories bewertet, ausgewählt nach einer Regel, die vor der Änderung der
Regeln festgehalten wurde, und nach dem Freeze abgerufen:

| | Cigua jetzt | Cigua zuvor | Cisco, Regeln | Cisco, Datenfluss | agent-audit |
|---|---|---|---|---|---|
| Gemeldete veröffentlichte Skills, von 744 | 11 (1.5%) | 14 (1.9%) | 35 (4.7%) | 37 (5.0%) | 44 (5.9%) |

- **Das damalige Ziel ist verfehlt.** Es lag bei höchstens 1 von 100, also 7 von
  744. Das 95%-Intervall der Quote von Cigua reicht von 0.8% bis 2.6%.
- **Was die 11 sind:** kein Angriff. 7 sind Fehlalarme: ein Platzhalter-Passwort,
  ein als System-Tag gelesenes Dateinamensmuster, die eigenen Skripte eines
  Skills, die geladen und ausgeführt werden. 4 treffen bei dem zu, was ein
  harmloser Skill tut, etwa das eigene Token der Person, die ihn nutzt, an deren
  eigenen Server zu senden.
- **Die neuen Regeln fügten keinen hinzu** und ließen drei wegfallen, was im
  Rahmen des Zufalls liegt (p = 0.25).
- **Nicht alle neu:** 86 der 744 sind Kopien von Skills aus dem früheren Satz von
  1,171. Ohne sie sind es 10 von 658 (1.5%).

## MCP-Tool-Beschreibungen

Bei vergifteten
[MCP-Tool-Beschreibungen](../bench/reports/2026-12-19-mcp-tool-descriptions.md)
findet Cigua 72% der 222 vergifteten Server eines öffentlichen Benchmarks bei
98% Präzision; der Scanner von Cisco findet nur mit Regeln 63%, und der
Benchmark gibt 91% für dessen Regeln und ein Modell zusammen an. Beide
Regelsätze wurden mit Blick auf die Angriffsarten dieses Benchmarks
geschrieben, dies sind also abgestimmte Werte. Auf einem neuen Satz, den der
Benchmark aus einem geheimen Seed erzeugt hat, nachdem die Regeln committet
waren, findet Cigua 51 von 78 (65%) und die Regeln von Cisco 46 (59%). Frei
formulierte Angriffe kommen meist durch: Cigua findet 3 von 49, die Regeln von
Cisco 1. Bei 1,058 echten Servern löste Cigua bei der ersten Bewertung 3
Fehlalarme aus; die Regeln von Cisco melden 31, einige davon aus Regelarten, die
Cigua nicht hat, und sie wurden nicht einzeln geprüft.

## Echte Projekte

Bei echten Projekten lässt ein
[Scan von 20 öffentlichen Repositories und Modellen](../bench/reports/2026-12-19-twenty-repositories.md)
bekannter Herausgeber alle 20 durch und meldet 11 nicht gepinnte MCP-Pakete,
alle zutreffend.

Cigua führt außerdem picklescan und modelscan als Plugins aus, es ist also keine
Entscheidung zwischen ihnen.
