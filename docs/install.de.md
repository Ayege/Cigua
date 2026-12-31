<!-- translated from docs/install.md at 2ac7a5589929ab29325e5b9537e600012eec862b -->
# Cigua installieren

Cigua ist eine Sammlung von Go-Binärdateien. Die meisten benötigen nur `cigua`,
das Kommandozeilenwerkzeug. Es scannt Repositories, sichert CI ab, betreibt
einen lokalen Guard und öffnet die Konsole.

> **Note:** Cigua ist pre-1.0, und v0.1.0 ist das erste Release. Installieren
> Sie es mit dem signierten Installationsskript oder dem Container-Image
> ([das Release](#the-v011-release)), bauen Sie es
> [aus dem Quellcode](#from-source), oder verwenden Sie
> [`go install`](#with-go-install) oder Homebrew
> (`brew install Ayege/tap/cigua`).

## Aus dem Quellcode

Sie benötigen Go 1.21 oder neuer, `git` und `make`. Go lädt genau die
Toolchain, die Cigua festschreibt; ein älteres Go 1.21+ genügt also. Das Scannen
von Modelldateien benötigt außerdem Python 3.10 oder neuer als `python3`, weil
der Pickle-Scanner ein Python-Skript ist. Das mitgelieferte macOS-Python ist
3.9.

```sh
git clone https://github.com/Ayege/Cigua && cd Cigua
make build
./bin/cigua version
```

Sie sollten die Version sehen und den Commit, aus dem die Binärdatei gebaut
wurde (eine außerhalb eines Git-Checkouts gebaute Binärdatei gibt nur die
Version aus):

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` schreibt `cigua`, den Broker, die eingebauten Scanner und zwei
Referenz-Plugins nach `bin/`. Die Anleitungen benötigen einige weitere
Binärdateien, aufgeführt unter
[Bevor Sie beginnen](guides/README.de.md#before-you-start).

Um `cigua` von überall aus zu verwenden, kopieren Sie es in Ihren `PATH`:

```sh
sudo install -m 0755 bin/cigua /usr/local/bin/cigua
```

## Mit `go install`

Wenn Sie nur die CLI benötigen und keinen Klon möchten:

```sh
go install github.com/ayege/cigua/cmd/cigua@main
```

Go legt die Binärdatei in `$(go env GOPATH)/bin` ab. Verwenden Sie `@v0.1.1`
für das Release und `@main` für den neuesten Commit. Ein so aus `v0.1.0`
gebautes `cigua` gibt bei `cigua version` `0.0.0-dev` aus; ein späterer Tag gibt
seine eigene Version aus. Die Binärdatei führt beide Referenz-Scanner selbst aus
([ADR-0078](adr/0078-install-without-an-archive.md)); Modelldateien benötigen
weiterhin `python3`.

> **Note:** Die Scan-Beispiele und die Anleitungen verwenden Dateien aus dem
> Repository (`examples/`). Richten Sie Cigua bei `go install` stattdessen auf
> Ihr eigenes Projekt.

## Das Release v0.1.1

Jeder Weg liefert dasselbe `cigua`
mit beiden Referenz-Scannern.

| Installation | Befehl | Hinweise |
|---|---|---|
| Installationsskript (Linux, macOS) | `curl -fsSLO https://raw.githubusercontent.com/Ayege/Cigua/v0.1.1/actions/install-cigua.sh`, dann `CIGUA_VERSION=0.1.1 sh install-cigua.sh` | Benötigt `curl` und `cosign`. Installiert nichts, wenn der Download nicht zu den signierten Prüfsummen passt. Legt `cigua` in `./.cigua/bin` ab |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.1 scan .` | Python ist im Image enthalten. Es läuft als Benutzer 65532: Fügen Sie unter Linux für `cigua ci`, das `cigua.sarif` in den eingehängten Ordner schreibt, `--user "$(id -u):$(id -g)"` hinzu |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.1` | Wie [oben](#with-go-install) |
| Homebrew | `brew install Ayege/tap/cigua` | Homebrew unter macOS oder Linux; es installiert `python@3.13` mit. Die Formel für v0.1.0 wurde von Hand aus den Release-Dateien geschrieben; ein späteres Release aktualisiert den Tap erst dann selbst, wenn sein Upload eingeschaltet ist ([Anleitung 18](guides/18-cut-a-release.md)) |

## Auf Kubernetes

Das Helm-Chart installiert den Guard, den Operator, den Worker und optional die
Konsole:

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace
```

Das ergibt einen Guard (`guard.replicas: 1`), der seinen Flusszustand im
Speicher hält. Für mehr als einen, oder für Autoscaling, müssen sich die Guards
diesen Zustand teilen: Was einer in seinem eigenen Speicher markiert oder als
tainted kennzeichnet, sieht der andere nicht. Das Chart stellt kein NATS bereit
und verweigert daher das Rendern, bis Sie eine dieser Möglichkeiten wählen:

- **Den Zustand teilen** über Ihr NATS 2.14 oder neuer mit JetStream:
  `--set guard.replicas=2 --set
  guard.flowStore.url=nats://nats.nats.svc:4222 --set
  guard.flowStore.hmacKeySecret=flow-keys`
  ([Betrieb](operations.md#flow-state-across-replicas-nats-jetstream),
  mit den Kosten).
- **Zustand je Replica akzeptieren**: `--set guard.replicas=2 --set
  guard.flowRouting=accept-split`. Ein Tool-Aufruf, der eine andere Replica
  erreicht als der Inhalt, den seine Sitzung gelesen hat, wird dann so bewertet,
  als wäre die Sitzung sauber; nicht für Agenten mit Flusskontrolle.

Der Guard erreicht seine Detektor- und Extraktor-Plugins standardmäßig über mTLS
(`plugins.tls`, [ADR-0046](adr/0046-plugin-output-is-untrusted.md)), mit
Zertifikaten aus dem csi-driver-spiffe von cert-manager. Installieren Sie diesen
zuerst ([Plugin-mTLS](#plugin-mtls)), oder schalten Sie ihn auf einem
Entwicklungs-Cluster wie einem frischen kind-Cluster ab:

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace --set plugins.tls=false
```

Mit dieser Abschaltung spricht der Guard innerhalb des Namespace im Klartext mit
seinen Plugins; die NetworkPolicies begrenzen weiterhin, wer sie erreichen kann,
und die Installationshinweise geben eine Warnung aus.

**Eine Standardinstallation erkennt weder Prompt-Injection noch personenbezogene
Daten.** Sie führt nur den Detektor Coraza + CRS aus. Fügen Sie
`--set mlDetectors.enabled=true` für das Plugin ml-detectors hinzu (2 CPUs und 4
bis 6 GiB je Pod,
[Laufzeit-Guard](runtime-guard.md#ml-detectors-in-the-chart)). Noch hat kein
Release sein Image veröffentlicht: Bis eines es tut, bauen Sie
`plugins/ml-detectors/Dockerfile` vom Wurzelverzeichnis des Repositorys, pushen
Sie es in Ihre Registry und setzen Sie `mlDetectors.image.repository` und
`mlDetectors.image.tag`.

**Ein öffentlich zugänglicher Chatbot muss `untrusted` wählen.** Das
Standardprofil des Charts vertraut den Personen, die die Prompts schreiben: Eine
Prompt-Injection oder ein Jailbreak im eigenen Prompt des Benutzers wird
gemeldet und durchgelassen. Das passt zu einem Assistenten für die eigene
Belegschaft. Wenn Fremde die Anwendung nutzen, installieren Sie mit

```sh
--set defaultProfile.spec.injection.userPrompts=untrusted
```

und ein solcher Prompt wird blockiert. Die Installationshinweise wiederholen
dies, bis Sie es gesetzt haben. Bei einem eigenen SecurityProfile setzen Sie
`spec.injection.userPrompts` dort
([wer den Text geschrieben hat](runtime-guard.md#prompt-injection-who-wrote-the-text)).
Es benötigt einen Detektor für Prompt-Injection, siehe oben.

Die NetworkPolicy des Guards lässt ext_proc nur aus dem Namespace von Envoy
Gateway (`envoy-gateway-system`) zu. Laufen die Proxys Ihres Gateways woanders
(Gateway-Namespace-Modus von Envoy Gateway, ein anderes Gateway), benennen Sie
sie:
`--set-json 'guard.networkPolicy.extprocFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-gateway-ns"}}}]'`.

Der Metrik-Port (9090) des Guards und des Brokers ist nur für den Prometheus
offen, der ihn abfragt: standardmäßig den Namespace namens `monitoring`. Läuft
Ihr Prometheus woanders, benennen Sie ihn, sonst laufen seine Targets in einen
Timeout:
`--set-json 'guard.networkPolicy.metricsFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-prometheus-ns"}}}]'`.
`guard.networkPolicy.metricsFromAnySource=true` lässt wieder jeden Pod zu. Siehe
[Upgrades](operations.md#upgrades).

In einem Istio-Ambient-Namespace (`istio.io/dataplane-mode=ambient`)
transportiert ztunnel den Pod-zu-Pod-Verkehr als HBONE auf TCP 15008 und sendet
die Probes des Kubelets von `169.254.7.127`, was die Policies blockieren würden:
Die Pods würden nicht ready. Setzen Sie `networkPolicies.ambient=true`, um
beides zuzulassen (eine Ingress-Regel für 15008 und für die Probe-Adresse in
jeder Policy, die Ingress begrenzt, und eine Egress-Regel für 15008 in der des
Guards). Es ist standardmäßig ausgeschaltet (B428). Der gesamte Verkehr eines
Peers kommt dann auf 15008 an, sodass die Policies die Ports eines Pods nicht
mehr unterscheiden: Die Policies von Konsole, Plugins, Store und Worker lassen
15008 nur von den Peers zu, die sie schon zulassen (die des Brokers: den Guard
und `metricsFrom`), und die des Guards von `extprocFrom`, `scanAPIFrom`, der
Konsole und `metricsFrom`.

**Das Chart verweigert Ambient, wenn `guard.networkPolicy.scanAPIFrom` leer ist
oder `metricsFromAnySource: true` gesetzt ist.** Die Policy des Guards würde
dann 15008 von jedem Pod zulassen, sodass jeder Pod im Mesh ext_proc (9002), die
Scan API und die Metriken erreichen würde (beobachtet auf einem kind-Cluster mit
Istio 1.32.1 am 2026-12-29: Ein Pod im Mesh, der kein Gateway ist, bekam eine
Antwort von 9002 und keine vom Port eines Coraza-Plugins). Setzen Sie
`scanAPIFrom` auf die Pods, die die Scan API aufrufen:

```sh
--set networkPolicies.ambient=true \
--set-json 'guard.networkPolicy.scanAPIFrom=[{"podSelector":{"matchLabels":{"app":"my-app"}}}]'
```

Wenn etwas anderes einschränkt, wer den Guard erreicht, setzen Sie
`networkPolicies.ambientOpensGuardToAnyMeshPod=true`, um trotzdem zu
installieren. Ist `scanAPIFrom` gesetzt, erreichen die Peers, die es und
`metricsFrom` benennen, weiterhin jeden Port des Guards: Das mTLS von ztunnel
authentifiziert die Mesh-Identität des Aufrufers und autorisiert nichts, und ein
Peer wie `namespaceSelector: {}` lässt wieder jeden Pod zu. Um die Ports zu
trennen, fügen Sie eine Istio-AuthorizationPolicy hinzu, die auf 9002 nur das
Gateway und auf 9090 nur den Scraper zulässt, oder stellen Sie ext_proc mit
`guard.extprocTLS` bereit. Der HBONE-Egress des Guards erreicht jeden Pod im
Mesh.

Jeder Extraktor ist standardmäßig ausgeschaltet (`extractors.*.enabled`); so
behandelt der Guard also Dateien, bis Sie einen einschalten:

- **HTML** (ein Mail-Body, eine MCP-Ressource) wird als rohes Markup geprüft und
  mit `CG-PI-006` gemeldet: Es wird durchgelassen, Tool-Ergebnisse
  eingeschlossen, sofern kein Detektor darin etwas findet. Nichts prüft es auf
  versteckte Elemente. Schalten Sie für diese Prüfung `doc-extractor` ein, oder
  fügen Sie den `detections` des Profils die Regel
  `{id: CG-PI-006, action: block}` hinzu, um solches HTML in Tool-Aufrufen und
  -Ergebnissen abzulehnen; das strikte Beispielprofil enthält sie.
- **HTML, das der Guard nicht vollständig lesen kann** (ein Zeichensatz, den er
  nicht dekodiert, eine Seite über der Größengrenze) und **jede andere Datei**
  (PDF, Office, Bilder, Audio) werden in Tool-Ergebnissen abgelehnt und in
  Prompts und Antworten gemeldet.

Details: [multimodale Prüfung](multimodal.md#html-without-an-extractor).

Policies (SecurityProfile, GatewayPolicy, AgentPolicy, AgentQuarantine, ResponsePlaybook)
gelten nur im Release-Namespace, sofern Sie nicht weitere Namespaces in
`operator.policyNamespaces` aufführen, zum Beispiel
`--set 'operator.policyNamespaces={cigua-system,platform-policies}'`
([ADR-0047](adr/0047-policy-namespaces.md)). Der Operator und die Konsole lesen
sie über eine Role in jedem dieser Namespaces; legen Sie daher jeden
aufgeführten Namespace vor der Installation an (B217).

RedTeamCampaigns laufen nur in `operator.campaignNamespaces` (Standard: der
Release-Namespace), und `spec.image` muss ein Digest auf
`operator.campaignImages` sein (Standard: das Image des Charts). Legen Sie auch
jeden Kampagnen-Namespace vor der Installation an
([ADR-0051](adr/0051-campaign-images-and-namespaces.md)).

Kyverno und Argo Workflows sind optional. Ohne Kyverno werden ScanPolicies nicht
durchgesetzt und melden `Ready=False` `KyvernoNotInstalled`
([ADR-0005](adr/0005-kyverno-imagevalidatingpolicy.md), Ergänzung); ohne Argo
melden RedTeamCampaigns `ArgoNotInstalled`; ohne die PolicyReport-CRD, die
Kyverno installiert, werden Posture-Befunde nicht veröffentlicht
([Betrieb](operations.md#posture-policyreports-are-missing)). Der Rest des
Operators läuft in beiden Fällen. Werden sie später installiert, werden sie
innerhalb einer Minute übernommen (PolicyReports beim nächsten Inventarlauf),
ohne Neustart
([Betrieb](operations.md#a-scanpolicy-reports-kyvernonotinstalled)).

### Guard-Edge (mTLS)

Standardmäßig stellt der Guard ext_proc im Klartext bereit und vertraut keinem
Peer, sodass `helm install` auf einem frischen Cluster ohne Zertifikatsquelle
funktioniert. Die Inhaltsprüfung funktioniert, aber keine Anfrage hat eine
Identität: Sobald eine AgentPolicy existiert, wird jeder Tool-Aufruf blockiert
(`CG-AG-004`), und eine Route mit Credential-Audience weigert sich, ein
Credential zu injizieren. Die Installationshinweise sagen das.

Um Agentenidentität zu nutzen, stellen Sie ext_proc mit mTLS bereit
([ADR-0042](adr/0042-authenticated-guard-edge.md)):

1. Geben Sie dem Guard ein Zertifikat mit seiner SPIFFE-ID
   (`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`). Standardmäßig
   hängt das Chart das csi-driver-spiffe-Volume von cert-manager aus
   `broker.tls` ein; für ein Secret mit `tls.crt`, `tls.key` und `ca.crt` setzen
   Sie
   `--set-json 'guard.extprocTLS.volume={"secret":{"secretName":"cigua-guard-tls"}}'`.
2. Geben Sie dem Gateway ein Client-Zertifikat von einer CA aus diesem
   `ca.crt`, mit der SPIFFE-ID des Gateways als URI-SAN. Für Envoy Gateway zeigt
   `deploy/gateway/envoy-gateway/gateway.yaml` den EnvoyProxy, das
   cert-manager-Certificate und die BackendTLSPolicy.
3. Installieren Sie mit
   `--set guard.extprocTLS.enabled=true --set guard.extprocTLS.gatewayID=spiffe://cluster.local/ns/cigua-system/gateway/ai-gateway`.
   Das Chart lehnt `enabled` ohne `gatewayID` ab.

Der Guard liest Identität und `x-cigua-*`-Header dann nur von einem Peer mit
diesem Zertifikat. Die Route liest er aus Envoys Attribut `xds.route_name`; die
Gateway-Konfiguration muss es also anfordern
([runtime-guard.md](runtime-guard.md#guard-edge-ext_proc)). Die Routennamen von
Envoy Gateway haben die Form `<namespace>/<HTTPRoute>`, und
AgentPolicy-Regeln benennen den MCP-Server auf diese Weise.

Der Guard identifiziert Aufrufer über mTLS (`x-forwarded-client-cert`). Um sie
stattdessen über einen Header zu identifizieren, den das Gateway aus einem
JWT-Claim setzt, setzen Sie `guard.identityHeader` (standardmäßig aus, B190).
Lesen Sie zuerst [runtime-guard.md](runtime-guard.md#identity): Das Gateway muss
den Header bei jeder Anfrage überschreiben, und Envoy Gateway benötigt dafür
Envoy 1.40.0 oder neuer. In beiden Fällen ist `guard.extprocTLS.enabled`
erforderlich.

Der Guard führt das in seine signierte Binärdatei eingebettete Policy-Bundle
aus. Um eigene Rego-Regeln hinzuzufügen, signieren Sie das Verzeichnis und geben
Sie dem Chart dessen ConfigMap und den öffentlichen Schlüssel
([ADR-0045](adr/0045-signed-policy-bundles.md)):

```sh
cigua keygen --out policy                  # policy.key stays in CI; policy.pub goes to the chart
cigua policy sign my-rules/ --key policy.key
kubectl -n cigua-system create configmap my-rules --from-file=my-rules/
helm upgrade --install cigua deploy/helm/cigua -n cigua-system --reuse-values \
  --set guard.policyBundle.configMap=my-rules \
  --set-file guard.policyBundle.publicKey=policy.pub
```

Halten Sie das Regelverzeichnis flach: `kubectl create configmap --from-file=DIR`
verpackt nur reguläre Dateien, und „Any directory entries except regular
files are ignored (e.g. subdirectories, symlinks ...)“ (kubectl-Referenz,
kubernetes.io, gelesen 2026-12-07), sodass eine signierte Datei in einem
Unterverzeichnis als fehlend gemeldet würde.
Der Operator kopiert die ConfigMap nur dann nach `cigua-guard-policy`, wenn
deren `bundle.dsse` verifiziert wird und die Regeln kompilieren, und zeichnet
andernfalls ein Ereignis `PolicyBundleRefused` auf. Der Guard verifiziert die
Kopie erneut, behält sein letztes gutes Bundle, wenn ein Neuladen fehlschlägt,
und bewahrt das neueste geladene signed_at auf einem `emptyDir` auf, sodass ein
neu gestarteter Guard-Container ein älteres Bundle ablehnt (B232). Ein
unsigniertes Bundle benötigt `guard.policyBundle.allowUnsigned=true`, was der
Guard als Abdeckungslücke CG-POS-027 meldet.

Produktions-Setup, Hochverfügbarkeit und Air-Gap-Installationen sind unter
[Betrieb](operations.md) beschrieben.

### Plugin-mTLS

Jeder Cigua-Pod, der mit einem Plugin spricht, und jedes Plugin erhält von
csi-driver-spiffe eine X.509-SVID für sein Service Account:
`spiffe://<trust domain>/ns/<namespace>/sa/<service account>`. Der Guard pinnt
die ID jedes Plugins, und jedes Plugin akzeptiert nur den Guard (und den
Bench-Job). Die folgenden Schritte folgen der Installationsanleitung des
csi-driver-spiffe von cert-manager
([gelesen 2026-12-07](https://cert-manager.io/docs/usage/csi-driver-spiffe/installation/)).

1. Installieren Sie cert-manager v1.15.0 oder neuer mit ausgeschaltetem
   Standard-Approver. Die Anleitung nennt dies „vital“: Andernfalls steht der
   Approver von cert-manager in einer Race Condition mit dem von
   csi-driver-spiffe.

   ```sh
   helm install cert-manager oci://quay.io/jetstack/charts/cert-manager \
     --namespace cert-manager --create-namespace --set crds.enabled=true --set disableAutoApproval=true
   ```

2. Erstellen Sie einen Issuer, der eine eigene URI-SAN signieren kann; ACME- und
   SelfSigned-Issuer können das nicht. Der Demo-ClusterIssuer der Anleitung ist
   eine CA, deren Schlüssel im Cluster liegt; verwenden Sie in der Produktion
   daher Ihre eigene CA. Da die automatische Genehmigung aus ist, genehmigen Sie
   seinen CertificateRequest von Hand:

   ```sh
   kubectl apply -f https://raw.githubusercontent.com/cert-manager/csi-driver-spiffe/ed646ccf28b1ecdf63f628bf16f1d350a9b850c1/deploy/example/clusterissuer.yaml
   cmctl approve -n cert-manager $(kubectl get cr -n cert-manager -ojsonpath='{.items[0].metadata.name}')
   ```

3. Installieren Sie csi-driver-spiffe mit der Trust Domain, die Sie Cigua geben
   (`operator.trustDomain`, Standard `cluster.local`). Konfigurieren Sie auch
   sein CA-Bundle. „By default, the CSI driver will only mount the Pod's
   private key and signed certificate“
   ([csi-driver-spiffe, gelesen 2026-12-07](https://cert-manager.io/docs/usage/csi-driver-spiffe/)),
   und Cigua benötigt `ca.crt`, um die Gegenseite zu verifizieren:

   ```sh
   helm upgrade -i -n cert-manager cert-manager-csi-driver-spiffe \
     oci://quay.io/jetstack/charts/cert-manager-csi-driver-spiffe --wait \
     --set app.trustDomain=cluster.local \
     --set app.issuer.name=csi-driver-spiffe-ca --set app.issuer.kind=ClusterIssuer --set app.issuer.group=cert-manager.io \
     --set "app.driver.volumes[0].name=root-cas" \
     --set "app.driver.volumes[0].secret.secretName=csi-driver-spiffe-ca" \
     --set "app.driver.volumeMounts[0].name=root-cas" \
     --set "app.driver.volumeMounts[0].mountPath=/var/run/secrets/cert-manager-csi-driver-spiffe" \
     --set "app.driver.sourceCABundle=/var/run/secrets/cert-manager-csi-driver-spiffe/ca.crt"
   ```

4. Installieren Sie Cigua wie oben, ohne die Abschaltung. Seine Pods hängen
   Volumes von `spiffe.csi.cert-manager.io` ein. Das Chart erlaubt ihren Service
   Accounts, CertificateRequests zu erstellen (Role `cigua-svid`), was
   csi-driver-spiffe von „all pods using csi-driver-spiffe“ verlangt.

csi-driver-spiffe erneuert jede SVID, bevor sie abläuft, und Cigua liest die
Dateien bei jeder neuen Verbindung erneut, sodass nichts neu startet. Um
stattdessen cert-manager-Certificates mit DNS-Namen zu verwenden (ein Secret je
Komponente), setzen Sie `plugins.overrides`; siehe den Kommentar zu `plugins` in
der `values.yaml` des Charts. Ein Detektor, den das Chart nicht bereitstellt,
benötigt seine Identität in `guard.detectors[].identity` und die ID des Guards
(`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`) in seinem
`CIGUA_TLS_CLIENTS`.

## Aktuell halten

Die Bedrohungsdaten von Cigua werden ohne Neuinstallation aktualisiert: Führen
Sie täglich `cigua intel sync` aus
([wie Cigua aktuell bleibt](threat-intel.md)). Aktualisieren Sie die
Binärdateien für neue Erkennungslogik und Korrekturen, und lesen Sie zuerst das
[Changelog](https://github.com/Ayege/Cigua/blob/main/CHANGELOG.md): Vor 1.0 kann
eine Minor-Version Flags und Formate ändern.

## Nächste Schritte

- [Erste Schritte](guides/01-getting-started.de.md): ein Repository scannen und
  die ersten Befunde lesen.
- [FAQ](faq.de.md): was Cigua benötigt, was es sendet und wie es sich zu anderen
  Werkzeugen verhält.
