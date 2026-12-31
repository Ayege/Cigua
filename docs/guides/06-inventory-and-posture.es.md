<!-- translated from docs/guides/06-inventory-and-posture.md at 950a7a418d3ce1116505834e81a5043e5aea4293 -->
# Encontrar sus activos de IA y corregir problemas de postura

Enumerará cada modelo, servidor MCP, Agent Skill, prompt y archivo AGENTS.md de
un árbol de código fuente, los exportará como un AI-BOM CycloneDX y los
contrastará con las reglas de postura y con inteligencia de amenazas actual.
Después corregirá un hallazgo y controlará en CI los demás. No puede proteger
activos de IA de los que no tiene conocimiento, y la mayoría de los incidentes de
IA empiezan con un error de configuración, no con un ataque exótico.

> **Estado:** versión preliminar. Se compila desde el código fuente y no forma parte de la v0.1, que es el escáner y el control de CI.
>
> **Tiempo:** 10 minutos (más aproximadamente un minuto para la descarga de inteligencia de amenazas)
>
> **Necesita:** un repositorio compilado (`make build`); acceso a la red para el paso 6
>
> **Aprenderá:**
> - cómo inventariar activos de IA y escribir un AI-BOM
> - cómo leer, corregir y controlar los hallazgos de postura
> - cómo detectar paquetes de IA vulnerables y maliciosos

Todos los comandos se ejecutan desde la raíz del repositorio sobre los
repositorios de ejemplo de [`examples/`](../../examples/). Cuando esté listo,
apunte `--path` a su propio repositorio.

## 1. Inventariar un repositorio

```sh
./bin/cigua inventory examples/vulnerable-agent-repo
```

La carpeta también se puede indicar como `--path DIR`, una vez por cada carpeta.
Una que no exista es un error, no una lista vacía.

Debería ver:

![Salida de cigua inventory: una tabla de ocho activos de IA con tipo, nombre, ubicación, origen y propiedades clave](../assets/guides/06-inventory.png)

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

Cigua lee configuraciones de clientes MCP (Claude, Cursor, VS Code), archivos de
modelo, conjuntos de datos, skills, AGENTS.md y prompts, y los modelos que
nombran el código, la configuración y los scripts (este repositorio no nombra
ninguno). Una nota bajo la tabla cuenta los archivos cuyos modelos no se listan,
como las pruebas. Las propiedades clave ya apuntan a problemas: un secreto en una
configuración MCP, un servidor MCP sobre HTTP sin cifrar, una skill que nadie ha
revisado.

## 2. Obtener el inventario en JSON

Use JSON cuando un script u otra herramienta consuma el inventario.

```sh
./bin/cigua inventory --format json --path examples/vulnerable-agent-repo \
  | grep -A9 '"Kind": "model"'
```

Debería ver:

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

Cada activo de archivo lleva un resumen SHA-256, así que puede saber cuándo
cambia un modelo o un AGENTS.md.

## 3. Escribir un AI-BOM

Un AI-BOM es una lista de materiales de los componentes de IA. Cigua escribe
CycloneDX 1.7, el formato que ya leen las herramientas de SBOM y los auditores.

```sh
mkdir -p /tmp/cigua-guide
./bin/cigua bom --path examples/vulnerable-agent-repo > /tmp/cigua-guide/ai-bom.json
grep -E '"(specVersion|type)"' /tmp/cigua-guide/ai-bom.json | sort | uniq -c
```

Debería ver:

```
   1           "type": "application",
   5       "type": "application"
   3       "type": "file"
   1       "type": "machine-learning-model"
   1   "specVersion": "1.7",
```

Los servidores MCP son componentes `application`, el modelo es un
`machine-learning-model`, y las skills, los prompts y AGENTS.md son componentes
`file`. La entrada `application` adicional es la propia Cigua, listada como la
herramienta que produjo el BOM. Cuando quedaron archivos sin leer, o falló una
fuente, el BOM también lo dice: su entrada `compositions` es `unknown`, porque
esos archivos pueden nombrar un modelo o no, y la propiedad de metadatos
`cigua:not_read` los nombra. Adjunte este archivo a una release, o entrégueselo a
sus herramientas de SBOM.

## 4. Evaluar la postura

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo
```

Debería ver:

```
SEVERITY  DETECTION   LOCATION               SOURCE   MESSAGE
high      CG-POS-003  .mcp.json#github       posture  mcp_server github has plaintext secrets in its configuration
medium    CG-POS-002  .mcp.json#remote-crm   posture  MCP server remote-crm uses plaintext HTTP
medium    CG-POS-005  models/classifier.pkl  posture  model classifier.pkl has no verified signature
medium    CG-POS-007  skills/pdf-helper      posture  agent skill pdf-helper is not trusted (state "unknown")

8 assets, 4 posture findings
note: no threat-intel cache; run `cigua intel sync` to check AI packages and MCP servers for known vulnerabilities
```

Cada hallazgo nombra una regla (`CG-POS-*`), el activo y lo que está mal. Las
reglas están en Rego, el mismo paquete de políticas que usa el clúster. La lista
completa está en la
[referencia de inventario y postura](../inventory-posture.md#posture-rules-rego-ciguaposture).
La `note` desaparece cuando sincronice la inteligencia de amenazas en el paso 6.

## 5. Corregir un hallazgo: confiar en una skill revisada

El repositorio de ejemplo limpio tiene un hallazgo: su skill nunca se evaluó.

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

Debería ver:

```
SEVERITY  DETECTION   LOCATION              SOURCE   MESSAGE
medium    CG-POS-007  skills/release-notes  posture  agent skill release-notes is not trusted (state "unknown")

6 assets, 1 posture findings
...
```

Analice la skill. Si el análisis se supera, Cigua la registra como de confianza,
ligada al resumen de su contenido:

```sh
./bin/cigua skill evaluate --store /tmp/cigua-guide/trust.json \
  examples/clean-agent-repo/skills/release-notes
```

Debería ver:

```
No findings.

skill release-notes sha256:409305b01c86: trusted (scan passed)
```

Cigua también imprime una `note:` que indica que no hay ningún feed de
indicadores de skills en la caché: todavía no se publica ningún feed de
[skills maliciosas conocidas](../threat-intel.md#known-malicious-skills).

Ejecute de nuevo la postura con el mismo almacén de confianza:

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

Debería ver:

```
No findings.

6 assets, 0 posture findings
...
```

Como la confianza está ligada al resumen, cualquier edición de la skill la vuelve
a dejar sin confianza hasta que alguien la evalúe de nuevo. Una skill que no
supera el análisis se registra en cambio como `revoked`: pruébelo con
`examples/vulnerable-agent-repo/skills/pdf-helper`, que termina con el código `1`
y `revoked (scan failed: 3 finding(s))`.

> **Nota:** Sin `--store` y `--trust-store`, ambos comandos usan
> `.cigua/trust.json` en el directorio actual. Eso es lo que interesa en su
> propio repositorio, donde hace commit del almacén de confianza.

## 6. Contrastar paquetes de IA con inteligencia de amenazas

La postura puede marcar paquetes de IA y servidores MCP con vulnerabilidades
conocidas o informes de malware. Primero, descargue los avisos actuales de
[OSV.dev](https://osv.dev) en una caché local:

```sh
./bin/cigua intel sync --path examples/vulnerable-agent-repo
```

Debería ver (las cifras cambian a medida que se publican avisos):

```
66 packages checked; 1913 advisories cached in /Users/you/Library/Caches/cigua/intel (1913 new, 0 updated)

ID                   SEVERITY  KIND           PACKAGES                                                   SUMMARY
GHSA-26p8-2jq9-3vq9  critical  vulnerability  PyPI:mlflow                                                MLflow vulnerable to remote code execution on unauthenticated servers ...
...
```

La sincronización envía a OSV solo nombres de paquetes, ecosistemas y versiones.
Después, `inventory`, `posture` y `bom` funcionan sin conexión desde la caché.

Ahora cree una pequeña aplicación que fije dos paquetes de IA:

```sh
mkdir -p /tmp/cigua-guide/app
printf 'litellm==1.82.7\ntransformers==4.30.0\nrequests==2.32.3\n' \
  > /tmp/cigua-guide/app/requirements.txt
./bin/cigua posture --path /tmp/cigua-guide/app
```

Debería ver:

![cigua posture marca transformers y litellm como vulnerables conocidos y litellm 1.82.7 como malicioso](../assets/guides/06-posture.png)

```
SEVERITY  DETECTION   LOCATION                       SOURCE   MESSAGE
critical  CG-POS-012  requirements.txt#transformers  posture  PyPI transformers 4.30.0 has 29 known vulnerabilities (GHSA-29pf-2h5f-8g72, GHSA-37mw-44qp-f5jm, ...
critical  CG-POS-012  requirements.txt#litellm       posture  PyPI litellm 1.82.7 has 20 known vulnerabilities (GHSA-3cv6-jpf6-8222, GHSA-4g5m-c9r5-49xf, GHSA-...
critical  CG-POS-013  requirements.txt#litellm       posture  PyPI package litellm is reported malicious (MAL-2026-2144)

2 assets, 3 posture findings
```

`CG-POS-012` significa vulnerabilidades conocidas. `CG-POS-013` significa un
informe de malware: litellm 1.82.7 fue una versión comprometida. `requests` no es
un paquete de IA, así que Cigua lo deja a escáneres generales como osv-scanner.

Para ver lo que la caché sabe de un paquete:

```sh
./bin/cigua intel list --package litellm --malicious
```

Debería ver:

```
ID             SEVERITY  KIND       PACKAGES      SUMMARY
MAL-2026-2144  critical  MALICIOUS  PyPI:litellm  Malicious code in litellm (PyPI)

1 of 1913 cached advisories (last sync 2026-12-02T22:00:03Z)
```

> **Advertencia:** Fije las versiones. Cigua necesita la versión instalada para
> cotejar vulnerabilidades y versiones comprometidas. Un paquete sin versión
> fijada solo se marca cuando todas las versiones son maliciosas.

## 7. Controlar la postura en CI

`--fail-on` define la severidad mínima que hace fallar el comando:

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo --fail-on high
echo "exit code: $?"
```

Debería ver los cuatro hallazgos del paso 4, y después:

```
exit code: 1
```

El hallazgo `high` de secreto en texto plano hace fallar el control. Use
`--fail-on critical` para empezar con más suavidad, y endurézcalo una vez
corregidos los hallazgos pendientes.

## 8. Escribir PolicyReports

Las herramientas de Kubernetes, como Policy Reporter de Kyverno, leen el formato
PolicyReport de `wgpolicyk8s.io`. Escriba los hallazgos en ese formato:

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo \
  --policyreport /tmp/cigua-guide/policyreport.yaml
head -17 /tmp/cigua-guide/policyreport.yaml
```

Debería ver la tabla de hallazgos, después `PolicyReports written to
/tmp/cigua-guide/policyreport.yaml`, y luego:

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

Cada resultado incluye una corrección. En un clúster, el operador de Cigua
mantiene estos informes al día por usted.

## Para profundizar: clústeres, tráfico y nube

Esta guía no lo ejecuta. Los mismos comandos `inventory`, `bom` y `posture`
admiten otras fuentes:

| Opción | Descubre |
|---|---|
| `--cluster` | Servidores de modelos, gateways de LLM, servidores MCP y agentes del clúster del kubeconfig actual |
| `--otlp spans.jsonl --gateway-host HOST` | Llamadas a LLM vistas en spans de OpenTelemetry, incluidas las que eluden su gateway |
| `--custodian DIR` | Recursos de SageMaker, Bedrock, Azure OpenAI y Vertex AI a partir de la salida de Cloud Custodian |

Consulte la [referencia de inventario y postura](../inventory-posture.md) para
ver lo que encuentra cada fuente. En CI, la action `actions/scan` ejecuta la
comprobación de inteligencia de amenazas cuando se define `intel: "true"`.

## Solución de problemas

| Síntoma | Solución |
|---|---|
| `note: no threat-intel cache` | Ejecute `./bin/cigua intel sync`. Apunte otros comandos a una caché distinta de la predeterminada con `--intel-dir`. |
| `note: models and servers named only in these files ...` | Es lo esperado en un árbol cuyas pruebas nombran modelos, o con una lista de más de 40 modelos: [lo que se deja fuera](../inventory-posture.md#what-the-filesystem-source-does-not-list). Cisco AI BOM lee código con un modelo de lenguaje; añada su salida con `--aibom`. Para `configuration files too large or not readable`, haga legible el archivo, o redúzcalo a menos de 5 MiB. |
| `intel sync` agota el tiempo de espera o falla | Necesita `https://api.osv.dev`. Detrás de un proxy o sin conexión, use `--osv-url` con un espejo, o copie un directorio de caché sincronizado y pase `--intel-dir`. |
| No aparece `CG-POS-012` para un paquete que sabe que es vulnerable | Fije la versión exacta, y compruebe que el paquete figura en [`catalog/ai-packages.yaml`](../../catalog/ai-packages.yaml). Las dependencias generales quedan fuera del alcance. |
| Una skill sigue sin confianza después de `skill evaluate` | Pase el mismo archivo a `--store` y `--trust-store`. Compruebe también que no editó la skill después de evaluarla. |

## Lo que ha aprendido

- `inventory` enumera sus activos de IA; `bom` los escribe como un AI-BOM
  CycloneDX 1.7.
- `posture` convierte el inventario en hallazgos que puede corregir, usar como
  control con `--fail-on` y exportar como PolicyReports.
- `intel sync` añade a la postura los paquetes de IA y servidores MCP
  vulnerables y maliciosos, y las ejecuciones posteriores funcionan sin
  conexión.

## Siguientes pasos

- Mantenga actualizados, sin conexión o de forma programada, los avisos en los
  que se basan estos hallazgos:
  [Mantener actualizada la inteligencia de amenazas](09-keep-threat-intel-current.es.md).

- [Usar la consola](07-console.es.md): vea el inventario, la postura y la cobertura
  en el navegador.
- [Someta su aplicación LLM a red teaming](05-red-team.es.md): ataque los endpoints
  que ha encontrado.
- [Referencia de inventario y postura](../inventory-posture.md): todas las
  fuentes, reglas y salidas.
