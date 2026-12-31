<!-- translated from docs/faq.md at 04c74b4ee848f200157f0fabcca3aba3de7ab8e9 -->
# Häufig gestellte Fragen

Kurze Antworten auf das, was zuerst gefragt wird, mit Links zu den Details.

## Erste Schritte

### Was macht Cigua, in einem Satz?

Es scannt ein Repository nach KI-Werkzeugen, die auf Ihrem Rechner Code
ausführen können (Modelldateien, MCP-Server, Agent Skills), und lässt den Pull
Request fehlschlagen, der sie hinzufügt. Dieselbe Engine und Policy prüfen
außerdem zur Laufzeit, was in Ihre LLMs und Agenten hinein- und aus ihnen
herausgeht; dieser Teil ist eine Preview.

### Was ist in v0.1, und was ist eine Preview?

v0.1 ist der Scanner und das CI-Gate: der Befehl `cigua` und die GitHub Action.
Es ist als v0.1.1 veröffentlicht
([Installation](install.de.md)). Der Laufzeit-Guard, die Agentensicherheit, das
Red Teaming, die Sicherheitslage und die Konsole funktionieren und sind
getestet, sind aber eine Preview, die aus einem Build aus dem Quellcode läuft.

### Brauche ich Kubernetes?

Nein. Die CLI, das CI-Gate, der lokale Guard und die Scan API laufen überall,
wo Go-Binärdateien laufen. Kubernetes fügt Produktionsfunktionen hinzu: die
Envoy-Gateway-Integration, Admission Control für Modelle, den Operator und
geteilten Zustand über Guard-Replicas hinweg. Beginnen Sie mit den
[ersten Schritten](guides/01-getting-started.de.md); nichts in den ersten neun
Anleitungen benötigt einen Cluster.

### Wie lange dauert es, bis man einen Nutzen sieht?

Etwa fünfzehn Minuten vom Klonen bis zu Befunden in Ihrem eigenen Repository
([Erste Schritte](guides/01-getting-started.de.md)) und fünfzehn, um den Guard vor
ein LLM zu setzen ([Eine LLM-App schützen](guides/03-protect-an-llm-app.de.md)).

### Muss ich meinen Anwendungscode ändern?

Nein, wenn Sie den Datenverkehr durch den Guard leiten: Richten Sie die
Basis-URL Ihres Clients auf ihn, so wie Sie einen Proxy hinzufügen würden. Wenn
Sie keinen Proxy hinzufügen können, rufen Sie stattdessen die Scan API aus Ihrem
Code auf. Beides steht in
[Eine LLM-App schützen](guides/03-protect-an-llm-app.de.md).

### Welche LLM-Provider und Protokolle werden unterstützt?

OpenAI Chat Completions, Open Responses, Anthropic Messages, Gemini und jeder
OpenAI-kompatible Endpunkt, einschließlich gestreamter Antworten. Für Agenten:
das Model Context Protocol (MCP), Agent2Agent (A2A), Agent Skills und
`AGENTS.md`.

## Vertrauen und Daten

### Sendet Cigua meine Prompts oder Daten irgendwohin?

Standardmäßig nicht. Die Prüfung findet in Ihrer Umgebung statt, durch
Detektoren, die Sie betreiben, und ein Scan führt keinen Netzwerkaufruf aus.
Inhalte verlassen Ihr Netzwerk nur, wenn Sie etwas einschalten, das sie sendet,
zum Beispiel:

- **Den LLM-Judge für Skills**, standardmäßig aus. `--judge claude` sendet die
  Textdateien jedes Skills, den er bewertet, wobei alles, was wie ein Secret
  aussieht, geschwärzt wird, sowie die Befunde der Regeln an die Anthropic API
  ([was gesendet wird und was nicht](guides/02-scan-in-ci.de.md#an-opt-in-llm-judge-for-skills)).
- **Ein Profil**, das ausdrücklich einen Detektor außerhalb Ihres Netzwerks
  einschaltet.

Abgesehen von Inhalten sendet der Threat-Intel-Sync Paketnamen und -versionen
an OSV.dev, wenn Sie ihn ausführen, und lädt Listen und Feeds herunter, die Sie
anfordern ([wie Cigua aktuell bleibt](threat-intel.md)). Der Laufzeit-Guard
leitet außerdem Ihren Datenverkehr an das Upstream-LLM weiter, das Sie ohnehin
aufrufen.

### Ist es kostenlos? Gibt es eine Bezahlversion, zu der ich gedrängt werde?

Cigua kann kostenlos in Ihrer eigenen Organisation betrieben werden, ohne Konto
und ohne Nutzungsgrenzen. Jede Erkennung, jeder Durchsetzungspunkt und jede
Plugin-Art, die es heute gibt, ist im Open-Source-Projekt, und die gesamte
Plattform läuft auf Ihrer eigenen Infrastruktur. Siehe die
[Roadmap](roadmap.md) für das, was es heute gibt.

Bezahlangebote sind daneben geplant, nicht anstelle davon: ein gehosteter
Dienst, Funktionen für Teams und Prüfer, ein schnellerer Erkennungs-Feed und
Support ([Strategie](strategy.md#commercial-plan)). Noch gibt es keines davon.

### Ist Cigua Open Source? Darf ich es in mein Produkt einbauen?

Ja, und ja. Die Lizenz ist die Apache License, version 2.0
([ADR-0095](adr/0095-apache-license-with-attribution.md)).

- Sie dürfen Cigua ausführen, ändern, in einem Produkt ausliefern oder als
  Dienst anbieten, kostenlos und ohne Ihren Quellcode zu veröffentlichen.
- Die Bedingung ist die Nennung der Urheber. Wenn Sie Cigua oder etwas daraus
  Gebautes weitergeben, behalten Sie die Urheberrechtsvermerke bei, legen Sie
  die Datei `NOTICE` bei, die Cigua und seine Urheberschaft nennt, und
  kennzeichnen Sie die Dateien, die Sie geändert haben.
- Die SDKs in `sdk/` und die Plugins stehen unter derselben Lizenz.
- Die Lizenz umfasst weder den Namen Cigua noch sein Logo.

### Ist es produktionsreif?

Noch nicht. Cigua ist pre-1.0: Es ist End-to-End gegen echte Envoy-, Kubernetes-
und Detektor-Plugins getestet, aber nicht für die Produktion gehärtet, und die
Schnittstellen können sich vor 1.0 ändern. Die [Roadmap](roadmap.md) zeigt mit
Nachweisen, was fertig ist, [bekannte Lücken](known-gaps.md) sagt, was noch
nicht funktioniert, und das [Backlog](backlog.md) führt jeden offenen Fehler
auf.

## Erkennung

### Wie gut ist die Erkennung?

Das hängt von der Prüfung ab; deshalb misst Cigua jede einzelne und
veröffentlicht die Zahlen, Niederlagen eingeschlossen.

- **Scanner.** Gemessen neben anderen Open-Source-Scannern an Dateien, auf die
  Cigua nicht abgestimmt wurde. Bei Modelldateien ist es gleichauf mit den
  besten. Bei MCP-Servern erkennt es etwa ebenso viele vergiftete
  Tool-Beschreibungen, mit weniger Fehlalarmen. Die Prüfung der Agent Skills
  fällt gemischt aus: vorn bei den generierten Angriffen eines Benchmarks und
  bei Fehlalarmen, zurück bei Schaden durch Code und bei Skills aus freier
  Wildbahn (16% erkannt gegenüber 32%), verlassen Sie sich also noch nicht
  allein darauf ([Scanner-Ergebnisse](scanner-results.de.md)).
- **Laufzeit-Detektoren.** [Cigua Bench](bench.md) bewertet jeden Detektor auf
  öffentlichen Datensätzen, und `cigua coverage` zeigt für jede Bedrohung, ob er
  sein Ziel erreicht, darunter liegt oder sie nicht abdeckt. Einige liegen heute
  unter dem Ziel und sind entsprechend gekennzeichnet.

[Bekannte Lücken](known-gaps.md) führt auf, was noch nicht funktioniert.

### Was passiert, wenn ein Detektor einen Angriff übersieht?

Für Agenten gibt es zwei Kontrollen, die nicht von der Erkennung abhängen. Eine
`AgentPolicy` legt fest, welche Tools ein Agent aufrufen darf. Die
Informationsflusskontrolle zeigt, aus welchem nicht vertrauenswürdigen Inhalt
(einem Tool-Ergebnis, einer Webseite) die Argumente eines privilegierten oder
nach außen sendenden Tool-Aufrufs stammen, und hält genau diesen Aufruf zur
Prüfung an. Beides sind Regeln, sie funktionieren also auch, wenn jeder
Detektor abgeschaltet ist.

Sie haben Grenzen. Die Flusskontrolle verfolgt, woher Argumentwerte stammen und
ob eine Sitzung gemeldeten Inhalt gelesen hat; sie leitet nicht jeden Weg ab,
auf dem Inhalt ein Modell beeinflussen kann, und ein Wert, den das Modell so
umgeschrieben hat, dass der Guard ihn nicht mehr erkennt, wird übersehen. Ein
Aufruf, dessen Argumente nichts aus nicht vertrauenswürdigem Inhalt übernehmen,
liegt außerhalb der Flusskontrolle; diesen Weg muss die Allowlist schließen.
Datenverkehr, der den Guard umgeht, ist nicht geschützt
([was angehalten wird](runtime-guard.md#what-flow-control-covers-the-coverage-statement),
[Einen Agenten absichern](guides/04-secure-an-agent.de.md)). Die Idee stammt aus
früheren Arbeiten: CaMeL, FIDES, FORGE/SASY, Progent, MetaGrail und DP-Bits.

### Wie viel Latenz fügt der Guard hinzu?

Mit dem regelbasierten Detektor (OWASP Coraza) etwa 17 ms bei p95 für eine
Chat-Nachricht, bei über 1,600 Anfragen pro Sekunde in einem Prozess auf einem
Laptop. ML-Detektoren auf CPU sind viel langsamer (Hunderte von Millisekunden);
betreiben Sie sie in der Produktion daher auf GPU. Gemessene Zahlen und die
Methode stehen unter [Betrieb](operations.md#load-baseline).

### Was passiert, wenn ein Detektor ausfällt oder langsam ist?

Jede Route hat einen Ausfallmodus. Standardmäßig schlagen Tool-Aufrufe und
Tool-Ergebnisse geschlossen fehl (blockiert), Chat dagegen offen (zugelassen und
gemeldet). Inhalt, den der Guard nicht lesen kann, etwa eine unbekannte
Kompression oder ein zu großer Body, wird abgelehnt. Siehe die
[Referenz zum Laufzeit-Guard](runtime-guard.md).

### Wie erfährt Cigua von neuen Schwachstellen und Angriffen?

Bedrohungsdaten, etwa Advisories und Meldungen über bösartige Pakete, werden
täglich mit `cigua intel sync` aufgefrischt, ohne Cigua zu aktualisieren. Die
Erkennungslogik verbessert sich durch Upgrades, die das Qualitäts-Gate von Bench
bestehen müssen. Siehe [wie Cigua aktuell bleibt](threat-intel.md).

## Vergleich mit anderen Werkzeugen

### Wie unterscheidet sich Cigua von LLM Guard, NeMo Guardrails oder Presidio?

Cigua ersetzt sie nicht; es führt sie aus. Detektoren sind Plugins, sodass
Presidio, Hugging-Face-Klassifikatoren und die OWASP-Coraza-Regeln bereits
hinter derselben Policy laufen und weitere hinzugefügt werden können. Was Cigua
darum herum ergänzt: deterministische Agentenkontrollen, Durchsetzung am
Gateway, in CI und bei der Admission, öffentliche Messung jedes Detektors und
Standard-Ausgaben.

### Wie unterscheidet es sich von garak oder PyRIT?

garak und PyRIT erzeugen Angriffe. Das Red Teaming von Cigua führt Angriffe
gegen Ihren Endpunkt aus, bewertet das Risiko von 0 bis 100, sichert Pull
Requests gegen Regressionen ab und beurteilt Angriffe mit denselben Detektoren,
die Ihr Laufzeit-Guard verwendet. garak läuft als Scanner-Plugin von Cigua
([Ihre App mit Red Teaming testen](guides/05-red-team.de.md)).

### Wie unterscheidet es sich von osv-scanner, Trivy oder Grype?

Diese scannen alle Ihre Abhängigkeiten, und Sie sollten sie weiter verwenden.
Cigua deckt ab, was sie nicht sehen: Pakete, die aus MCP-Client-Konfigurationen
gestartet werden, vergiftete MCP-Tools, bösartige Agent Skills und
Modelldateien sowie KI-Pakete, die ein Assistent zur Laufzeit zu installieren
versucht. Cigua liest ihr SARIF, statt mit ihnen zu konkurrieren.

### Wie verhält es sich zu kommerziellen KI-Sicherheitsplattformen?

Es deckt dieselben Bereiche ab: ein KI-Gateway, Laufzeitschutz,
Agentensicherheit, Lieferkette, Red Teaming, Sicherheitslage und
Compliance-Nachweise. Die Unterschiede: Es ist Open Source, läuft vollständig in
Ihrer Umgebung, veröffentlicht seine Erkennungszahlen und verwendet offene
Standards (OCSF, SARIF, CycloneDX, OSCAL), sodass Ihre Befunde in die Werkzeuge
fließen, die Sie bereits haben.

## Mitwirken

### Wie kann ich helfen?

Der schnellste erste Beitrag ist ein Detektor-Plugin:
[Ein Detektor-Plugin schreiben](guides/10-write-a-detector-plugin.md) dauert
etwa 30 Minuten. Meldungen über einen übersehenen Angriff oder ein
False Positive sind ebenso wertvoll:
[eröffnen Sie ein Issue](https://github.com/Ayege/Cigua/issues). Lesen Sie
zuerst
[CONTRIBUTING.md](https://github.com/Ayege/Cigua/blob/main/CONTRIBUTING.md).

### Wo melde ich ein Sicherheitsproblem in Cigua selbst?

Vertraulich, wie in der
[Sicherheitsrichtlinie](https://github.com/Ayege/Cigua/blob/main/SECURITY.md)
beschrieben. Eröffnen Sie kein öffentliches Issue.
