<!-- translated from docs/install.md at 39684ab1a24bb9f8c63bcedc9dd6fb6b7c5e1e6b -->
# Instalar Cigua

Cigua es un conjunto de binarios de Go. La mayoría de las personas solo necesita
`cigua`, la herramienta de línea de comandos. Analiza repositorios, controla la
CI, ejecuta un guard local y abre la consola.

> **Nota:** Cigua está en fase pre-1.0, y v0.1.0 es su primera versión
> publicada. Instálela con el instalador firmado o la imagen de contenedor
> ([la versión](#the-v010-release)), compílela [desde el código
> fuente](#from-source), o use [`go install`](#with-go-install) o Homebrew
> (`brew install Ayege/tap/cigua`).

## Desde el código fuente

Necesita Go 1.21 o posterior, `git` y `make`. Go descarga la toolchain exacta que
Cigua fija, así que un Go 1.21+ anterior sirve. Analizar archivos de modelo
requiere además Python 3.10 o posterior como `python3`, porque el escáner de
pickle es un script de Python. macOS de serie trae la 3.9.

```sh
git clone https://github.com/Ayege/Cigua && cd Cigua
make build
./bin/cigua version
```

Debería ver la versión y el commit a partir del cual se compiló el binario (un
binario compilado fuera de un checkout de git muestra solo la versión):

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` escribe `cigua`, el broker, los escáneres integrados y dos plugins
de referencia en `bin/`. Las guías necesitan algunos binarios más, enumerados en
[Antes de empezar](guides/README.es.md#before-you-start).

Para usar `cigua` desde cualquier lugar, cópielo en su `PATH`:

```sh
sudo install -m 0755 bin/cigua /usr/local/bin/cigua
```

## Con `go install`

Si solo necesita la CLI y no quiere clonar el repositorio:

```sh
go install github.com/ayege/cigua/cmd/cigua@main
```

Go coloca el binario en `$(go env GOPATH)/bin`. Use `@v0.1.0` para la versión
publicada y `@main` para el commit más reciente. Un `cigua` compilado de esta
forma a partir de `v0.1.0` muestra `0.0.0-dev` en `cigua version`; una etiqueta
posterior muestra la suya. El binario ejecuta por sí mismo los dos escáneres de
referencia ([ADR-0078](adr/0078-install-without-an-archive.md)); los archivos de
modelo siguen necesitando `python3`.

> **Nota:** los ejemplos de análisis y las guías usan archivos del repositorio
> (`examples/`). Con `go install`, apunte Cigua a su propio proyecto.

## La versión v0.1.0

Todas proporcionan el mismo `cigua` con los dos escáneres de referencia.

| Instalación | Comando | Notas |
|---|---|---|
| Instalador (Linux, macOS) | `curl -fsSLO https://raw.githubusercontent.com/Ayege/Cigua/v0.1.0/actions/install-cigua.sh` y después `CIGUA_VERSION=0.1.0 sh install-cigua.sh` | Necesita `curl` y `cosign`. No instala nada a menos que la descarga coincida con las sumas de verificación firmadas. Coloca `cigua` en `./.cigua/bin` |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.0 scan .` | Python está en la imagen. Se ejecuta como usuario 65532: en Linux, añada `--user "$(id -u):$(id -g)"` para `cigua ci`, que escribe `cigua.sarif` en la carpeta montada |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.0` | Como se describe [arriba](#with-go-install) |
| Homebrew | `brew install Ayege/tap/cigua` | Homebrew en macOS o Linux; instala `python@3.13` junto con él. La fórmula de v0.1.0 se escribió a mano a partir de los archivos de la versión publicada; una versión posterior actualiza el tap por sí misma solo cuando se active su subida ([guía 18](guides/18-cut-a-release.md)) |

## En Kubernetes

El chart de Helm instala el guard, el operator, el worker y la consola opcional:

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace
```

Eso es un solo guard (`guard.replicas: 1`), con su estado de flujo en memoria.
Para más de uno, o para el autoescalado, los guards deben compartir ese estado:
lo que uno marca o contamina (taint) en su propia memoria, el otro no lo ve. El
chart no despliega NATS, así que se niega a renderizarlos hasta que usted elija
una de estas opciones:

- **Compartir el estado** a través de su NATS 2.14 o posterior con JetStream:
  `--set guard.replicas=2 --set
  guard.flowStore.url=nats://nats.nats.svc:4222 --set
  guard.flowStore.hmacKeySecret=flow-keys`
  ([operaciones](operations.md#flow-state-across-replicas-nats-jetstream),
  con lo que cuesta).
- **Aceptar estado por réplica**: `--set guard.replicas=2 --set
  guard.flowRouting=accept-split`. Una llamada a herramienta que llega a una
  réplica distinta de la que leyó el contenido de su sesión se evalúa entonces
  como si la sesión estuviera limpia; no apto para agentes con control de flujo.

El guard se comunica con sus plugins detectores y extractores sobre mTLS de forma
predeterminada (`plugins.tls`,
[ADR-0046](adr/0046-plugin-output-is-untrusted.md)), con certificados de
csi-driver-spiffe de cert-manager. Instálelo primero
([mTLS de plugins](#plugin-mtls)) o, en un clúster de desarrollo, como un
clúster kind nuevo, desactívelo:

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace --set plugins.tls=false
```

Con esa desactivación, el guard habla con sus plugins en texto plano dentro del
namespace; las NetworkPolicies siguen limitando quién puede alcanzarlos, y las
notas de instalación muestran una advertencia.

**Una instalación predeterminada no detecta inyección de prompts ni datos
personales.** Ejecuta solo el detector Coraza + CRS. Añada
`--set mlDetectors.enabled=true` para el plugin ml-detectors (2 CPU y de 4 a
6 GiB por pod,
[guard en tiempo de ejecución](runtime-guard.md#ml-detectors-in-the-chart)).
Ninguna versión ha publicado todavía su imagen: hasta que una lo haga, compile
`plugins/ml-detectors/Dockerfile` desde la raíz del repositorio, súbala a su
registro y defina `mlDetectors.image.repository` y `mlDetectors.image.tag`.

**Un chatbot de cara al público debe elegir `untrusted`.** El perfil
predeterminado del chart confía en las personas que escriben los prompts: una
inyección de prompts o un jailbreak en el prompt del propio usuario se marca y
pasa. Eso encaja con un asistente para su propio personal. Si personas
desconocidas usan la aplicación, instale con

```sh
--set defaultProfile.spec.injection.userPrompts=untrusted
```

y un prompt así se bloquea. Las notas de instalación repiten esto hasta que usted
lo defina. Con un SecurityProfile propio, defina allí
`spec.injection.userPrompts`
([quién escribió el texto](runtime-guard.md#prompt-injection-who-wrote-the-text)).
Necesita un detector de inyección de prompts, véase más arriba.

La NetworkPolicy del guard admite ext_proc solo desde el namespace de Envoy
Gateway (`envoy-gateway-system`). Si los proxies de su gateway se ejecutan en
otro sitio (el modo Gateway namespace de Envoy Gateway, otro gateway),
nómbrelos:
`--set-json 'guard.networkPolicy.extprocFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-gateway-ns"}}}]'`.

El puerto de métricas (9090) del guard y del broker está abierto solo al
Prometheus que lo recoge: de forma predeterminada, el namespace llamado
`monitoring`. Si su Prometheus se ejecuta en otro sitio, nómbrelo, o sus targets
agotarán el tiempo de espera:
`--set-json 'guard.networkPolicy.metricsFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-prometheus-ns"}}}]'`.
`guard.networkPolicy.metricsFromAnySource=true` vuelve a admitir cualquier pod.
Véase [actualizaciones](operations.md#upgrades).

En un namespace en modo ambient de Istio
(`istio.io/dataplane-mode=ambient`), ztunnel transporta el tráfico entre pods
como HBONE en TCP 15008 y envía las sondas del kubelet desde `169.254.7.127`,
que las políticas bloquearían: los pods no llegarían a estar listos. Defina
`networkPolicies.ambient=true` para admitir ambos (una regla de entrada para
15008 y para la dirección de las sondas en cada política que limita la entrada, y
una regla de salida para 15008 en la del guard). Está desactivado de forma
predeterminada (B428). Todo el tráfico de un par llega entonces por 15008, así
que las políticas ya no distinguen los puertos de un pod: las políticas de la
consola, los plugins, el almacén y el worker admiten 15008 solo desde los pares
que ya admiten (la del broker: el guard y `metricsFrom`), y la del guard desde
`extprocFrom`, `scanAPIFrom`, la consola y `metricsFrom`.

**El chart rechaza ambient con `guard.networkPolicy.scanAPIFrom` vacío o
`metricsFromAnySource: true`.** La política del guard admitiría entonces 15008
desde cualquier pod, de modo que cualquier pod de la malla alcanzaría ext_proc
(9002), la Scan API y las métricas (observado en un clúster kind con Istio 1.32.1
el 2026-12-29: un pod de la malla que no es un gateway obtuvo respuesta del 9002,
y ninguna del puerto de un plugin Coraza). Defina `scanAPIFrom` con los pods que
llaman a la Scan API:

```sh
--set networkPolicies.ambient=true \
--set-json 'guard.networkPolicy.scanAPIFrom=[{"podSelector":{"matchLabels":{"app":"my-app"}}}]'
```

Si algo distinto restringe quién alcanza el guard, defina
`networkPolicies.ambientOpensGuardToAnyMeshPod=true` para instalar de todos
modos. Con `scanAPIFrom` definido, los pares que este y `metricsFrom` nombran
siguen alcanzando todos los puertos del guard: el mTLS de ztunnel autentica la
identidad en la malla de quien llama y no autoriza nada, y un par como
`namespaceSelector: {}` vuelve a admitir cualquier pod. Para separar los puertos,
añada una AuthorizationPolicy de Istio que admita solo al gateway en el 9002 y
solo al recolector en el 9090, o sirva ext_proc con `guard.extprocTLS`. La salida
HBONE del guard alcanza cualquier pod de la malla.

Todos los extractores están desactivados de forma predeterminada
(`extractors.*.enabled`), así que esto es lo que el guard hace con los archivos
hasta que usted active uno:

- El **HTML** (el cuerpo de un correo, un recurso MCP) se inspecciona como
  marcado sin procesar y se informa con `CG-PI-006`: pasa, incluidos los
  resultados de herramientas, a menos que un detector encuentre algo en él. Nada
  lo revisa en busca de elementos ocultos. Active `doc-extractor` para esa
  comprobación, o añada la regla `{id: CG-PI-006, action: block}` a las
  `detections` del perfil para rechazar ese HTML en llamadas a herramientas y
  resultados; el perfil de ejemplo estricto la incluye.
- El **HTML que el guard no puede leer completo** (un juego de caracteres que no
  decodifica, una página por encima del límite de tamaño) y **cualquier otro
  archivo** (PDF, Office, imágenes, audio) se rechazan en los resultados de
  herramientas y se marcan en los prompts y las respuestas.

Detalles: [inspección multimodal](multimodal.md#html-without-an-extractor).

Las políticas (SecurityProfile, GatewayPolicy, AgentPolicy, AgentQuarantine,
ResponsePlaybook) cuentan solo en el namespace de la release, a menos que
enumere otros namespaces en `operator.policyNamespaces`, por ejemplo
`--set 'operator.policyNamespaces={cigua-system,platform-policies}'`
([ADR-0047](adr/0047-policy-namespaces.md)). El operator y la consola las leen
mediante un Role en cada uno de esos namespaces, así que cree todos los
namespaces enumerados antes de la instalación (B217).

Las RedTeamCampaigns se ejecutan solo en `operator.campaignNamespaces`
(predeterminado: el namespace de la release), y `spec.image` debe ser un digest
de `operator.campaignImages` (predeterminado: la imagen del chart). Cree también
cada namespace de campaña antes de la instalación
([ADR-0051](adr/0051-campaign-images-and-namespaces.md)).

Kyverno y Argo Workflows son opcionales. Sin Kyverno, las ScanPolicies no se
aplican e informan `Ready=False` `KyvernoNotInstalled` (enmienda de
[ADR-0005](adr/0005-kyverno-imagevalidatingpolicy.md)); sin Argo, las
RedTeamCampaigns informan `ArgoNotInstalled`; sin el CRD PolicyReport, que
instala Kyverno, los hallazgos de postura no se publican
([operaciones](operations.md#posture-policyreports-are-missing)). El resto del
operator funciona en cualquier caso. Si se instalan más tarde, se detectan en el
plazo de un minuto (los PolicyReports en la siguiente ejecución del inventario),
sin reinicio
([operaciones](operations.md#a-scanpolicy-reports-kyvernonotinstalled)).

### Borde del guard (mTLS)

De forma predeterminada el guard sirve ext_proc en texto plano y no confía en
ningún par, de modo que `helm install` funciona en un clúster nuevo sin ninguna
fuente de certificados. La inspección de contenido funciona, pero ninguna
petición tiene identidad: una vez que existe una AgentPolicy, toda llamada a
herramienta se bloquea (`CG-AG-004`), y una ruta con una audiencia de credencial
se niega a inyectar una. Las notas de instalación lo indican.

Para usar la identidad de los agentes, sirva ext_proc con mTLS
([ADR-0042](adr/0042-authenticated-guard-edge.md)):

1. Dé al guard un certificado con su id SPIFFE
   (`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`). De forma
   predeterminada el chart monta el volumen de csi-driver-spiffe de cert-manager
   de `broker.tls`; para un Secret con `tls.crt`, `tls.key` y `ca.crt`, defina
   `--set-json 'guard.extprocTLS.volume={"secret":{"secretName":"cigua-guard-tls"}}'`.
2. Dé al gateway un certificado de cliente de una CA de ese `ca.crt`, con el id
   SPIFFE del gateway como URI SAN. Para Envoy Gateway,
   `deploy/gateway/envoy-gateway/gateway.yaml` muestra el EnvoyProxy, el
   Certificate de cert-manager y la BackendTLSPolicy.
3. Instale con
   `--set guard.extprocTLS.enabled=true --set guard.extprocTLS.gatewayID=spiffe://cluster.local/ns/cigua-system/gateway/ai-gateway`.
   El chart rechaza `enabled` sin un `gatewayID`.

El guard lee entonces la identidad y las cabeceras `x-cigua-*` solo de un par con
ese certificado. Lee la ruta del atributo `xds.route_name` de Envoy, así que la
configuración del gateway debe solicitarlo
([runtime-guard.md](runtime-guard.md#guard-edge-ext_proc)). Los nombres de ruta
de Envoy Gateway tienen la forma `<namespace>/<HTTPRoute>`, y las reglas de
AgentPolicy nombran así el servidor MCP.

El guard identifica a quienes llaman mediante mTLS
(`x-forwarded-client-cert`). Para identificarlos, en cambio, mediante una
cabecera que el gateway fija a partir de un claim de JWT, defina
`guard.identityHeader` (desactivado de forma predeterminada, B190). Lea antes
[runtime-guard.md](runtime-guard.md#identity): el gateway debe sobrescribir la
cabecera en cada petición, y Envoy Gateway necesita Envoy 1.40.0 o posterior para
ello. En cualquier caso, requiere `guard.extprocTLS.enabled`.

El guard ejecuta el bundle de políticas incrustado en su binario firmado. Para
añadir sus propias reglas de Rego, firme el directorio y entregue al chart su
ConfigMap y la clave pública
([ADR-0045](adr/0045-signed-policy-bundles.md)):

```sh
cigua keygen --out policy                  # policy.key stays in CI; policy.pub goes to the chart
cigua policy sign my-rules/ --key policy.key
kubectl -n cigua-system create configmap my-rules --from-file=my-rules/
helm upgrade --install cigua deploy/helm/cigua -n cigua-system --reuse-values \
  --set guard.policyBundle.configMap=my-rules \
  --set-file guard.policyBundle.publicKey=policy.pub
```

Mantenga plano el directorio de reglas: `kubectl create configmap --from-file=DIR`
empaqueta solo archivos regulares, y "Any directory entries except regular
files are ignored (e.g. subdirectories, symlinks ...)" (referencia de kubectl,
kubernetes.io, consultada el 2026-12-07), así que un archivo firmado en un
subdirectorio se notificaría como ausente.
El operator copia el ConfigMap en `cigua-guard-policy` solo cuando su
`bundle.dsse` se verifica y las reglas compilan, y en caso contrario registra un
evento `PolicyBundleRefused`. El guard vuelve a verificar la copia, conserva su
último bundle válido cuando una recarga falla y guarda en un `emptyDir` el
signed_at más reciente que cargó, de modo que un contenedor del guard reiniciado
rechaza un bundle más antiguo (B232). Un bundle sin firmar necesita
`guard.policyBundle.allowUnsigned=true`, que el guard notifica como la brecha de
cobertura CG-POS-027.

La configuración de producción, la alta disponibilidad y las instalaciones
aisladas (air-gapped) están en [operaciones](operations.md).

### mTLS de plugins

Cada pod de Cigua que habla con un plugin, y cada plugin, recibe de
csi-driver-spiffe un X.509-SVID para su service account:
`spiffe://<trust domain>/ns/<namespace>/sa/<service account>`. El guard fija el
id de cada plugin, y cada plugin acepta solo al guard (y al job de Bench). Los
pasos siguientes siguen la guía de instalación de csi-driver-spiffe de
cert-manager
([consultada el 2026-12-07](https://cert-manager.io/docs/usage/csi-driver-spiffe/installation/)).

1. Instale cert-manager v1.15.0 o posterior con su aprobador predeterminado
   desactivado. La guía lo califica de "vital": de lo contrario, el aprobador de
   cert-manager compite con el de csi-driver-spiffe.

   ```sh
   helm install cert-manager oci://quay.io/jetstack/charts/cert-manager \
     --namespace cert-manager --create-namespace --set crds.enabled=true --set disableAutoApproval=true
   ```

2. Cree un issuer que pueda firmar un URI SAN personalizado; los issuers ACME y
   SelfSigned no pueden. El ClusterIssuer de demostración de la guía es una CA
   cuya clave vive en el clúster, así que use su propia CA en producción. Como la
   aprobación automática está desactivada, apruebe a mano su CertificateRequest:

   ```sh
   kubectl apply -f https://raw.githubusercontent.com/cert-manager/csi-driver-spiffe/ed646ccf28b1ecdf63f628bf16f1d350a9b850c1/deploy/example/clusterissuer.yaml
   cmctl approve -n cert-manager $(kubectl get cr -n cert-manager -ojsonpath='{.items[0].metadata.name}')
   ```

3. Instale csi-driver-spiffe con el trust domain que dé a Cigua
   (`operator.trustDomain`, predeterminado `cluster.local`). Configure también su
   bundle de CA. "By default, the CSI driver will only mount the Pod's
   private key and signed certificate"
   ([csi-driver-spiffe, consultado el 2026-12-07](https://cert-manager.io/docs/usage/csi-driver-spiffe/)),
   y Cigua necesita `ca.crt` para verificar al otro extremo:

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

4. Instale Cigua como se indica arriba, sin la desactivación. Sus pods montan
   volúmenes `spiffe.csi.cert-manager.io`. El chart permite que sus service
   accounts creen CertificateRequests (Role `cigua-svid`), algo que
   csi-driver-spiffe exige a "all pods using csi-driver-spiffe".

csi-driver-spiffe renueva cada SVID antes de que caduque, y Cigua vuelve a leer
los archivos en cada conexión nueva, así que no se reinicia nada. Para usar en su
lugar Certificates de cert-manager con nombres DNS (un Secret por componente),
defina `plugins.overrides`; véase el comentario sobre `plugins` en el
`values.yaml` del chart. Un detector que el chart no despliega necesita su
identidad en `guard.detectors[].identity`, y el id del guard
(`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`) en su
`CIGUA_TLS_CLIENTS`.

## Manténgalo actualizado

Los datos de amenazas de Cigua se actualizan sin reinstalar: ejecute
`cigua intel sync` a diario
([cómo se mantiene al día Cigua](threat-intel.md)). Actualice los binarios para
obtener nueva lógica de detección y correcciones, y lea antes el
[registro de cambios](https://github.com/Ayege/Cigua/blob/main/CHANGELOG.md):
antes de la 1.0, una versión menor puede cambiar opciones y formatos.

## Siguientes pasos

- [Primeros pasos](guides/01-getting-started.es.md): analice un repositorio y lea
  sus primeros hallazgos.
- [FAQ](faq.es.md): qué necesita Cigua, qué envía y cómo se compara con otras
  herramientas.
