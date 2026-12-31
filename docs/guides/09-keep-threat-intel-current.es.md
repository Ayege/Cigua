<!-- translated from docs/guides/09-keep-threat-intel-current.md at 1de5291555a3fcd4f21cda730a4bfdbacf09b7aa -->
# Mantener actualizada la inteligencia de amenazas

Cada semana aparecen nuevas vulnerabilidades y versiones secuestradas de
paquetes de IA. Cigua se entera de ellas por una caché local de inteligencia de
amenazas que usted actualiza con un solo comando, sin actualizar Cigua. En esta
guía llenará esa caché, leerá qué ha cambiado y verá cómo el guard la usa para
detener a un asistente de IA que sugiere instalar un paquete malicioso, un
typosquat o un paquete que no existe. Terminará ejecutándola sin conexión y de
forma programada.

Para saber cómo encajan la caché, las fuentes y las detecciones, lea
[Cómo se mantiene al día Cigua](../threat-intel.md).

> **Estado:** versión preliminar. Se compila desde el código fuente y no forma parte de la v0.1, que es el escáner y el control de CI.
>
> **Tiempo:** 15 minutos
>
> **Necesita:** los binarios de [Before you start](README.es.md#before-you-start),
> `curl`, `jq` y acceso a la red a `api.osv.dev` para los pasos 2 a 5.
>
> **Aprenderá:**
> - cómo actualizar los avisos y leer las novedades;
> - cómo el guard usa la caché para detener instalaciones de paquetes
>   maliciosos, typosquats y paquetes alucinados;
> - cómo usar la caché sin conexión y mantenerla al día de forma programada.

Usará dos terminales. Ejecute todos los comandos desde la raíz del repositorio.

![El guard bloqueando instalaciones de una versión secuestrada de litellm, un typosquat y un paquete que no existe, mientras un paquete real pasa](../assets/guides/09-guard.png)

<sub>Salida real de los pasos 7 y 8.</sub>

## 1. Elegir un directorio de caché

Todos los comandos de Cigua que usan inteligencia de amenazas leen el mismo
directorio: `sync`, `list`, `posture`, `scan` y ambos guards. Por defecto es
`<your user cache dir>/cigua/intel`. Defina `CIGUA_INTEL_DIR` para ponerlo en
otro sitio. Para esta guía, use un directorio temporal:

```sh
export CIGUA_INTEL_DIR=/tmp/cigua-intel/cache
mkdir -p /tmp/cigua-intel
```

Defina la variable en ambas terminales, o pase en su lugar `--dir` (para
`intel`) y `--intel-dir` (para los demás comandos).

## 2. Sincronizar los avisos

Descargue los avisos de los paquetes de IA que Cigua vigila:

```sh
./bin/cigua intel sync --report /tmp/cigua-intel/report.md
```

Debería ver una línea de resumen y después los avisos, los más graves primero:

```text
65 packages checked; 1911 advisories cached in /tmp/cigua-intel/cache (1911 new, 0 updated)

ID                   SEVERITY  KIND           PACKAGES                                                   SUMMARY
GHSA-26p8-2jq9-3vq9  critical  vulnerability  PyPI:mlflow                                                MLflow vulnerable to remote code execution on unauthenticated servers ...
GHSA-2jxw-4hm4-6w87  critical  vulnerability  PyPI:llama-index                                           SQL injection in llama-index
GHSA-2qmj-7962-cjq8  critical  vulnerability  PyPI:langchain                                             langchain arbitrary code execution vulnerability
...
... 1886 more
```

La primera sincronización tarda alrededor de un minuto. Los recuentos crecen a
medida que se publican nuevos avisos, así que los suyos serán distintos.

Qué ha pasado:

- Cigua consultó a [OSV.dev](https://osv.dev) sobre los 65 paquetes de su lista
  de vigilancia de IA
  ([`catalog/ai-packages.yaml`](../../catalog/ai-packages.yaml)). OSV combina los
  avisos de GitHub, PyPA, npm, CVE y el feed de paquetes maliciosos de OpenSSF.
- Solo se enviaron nombres de paquetes y ecosistemas. Nada sobre su código o su
  tráfico sale de su máquina.
- Los resultados fueron a `advisories.json` en la caché. Todos los demás comandos
  leen ese archivo, sin conexión.

> **Nota:** añada `--path <your repo>` para vigilar también los paquetes que su
> repositorio fija y los servidores MCP que lanzan sus configuraciones, aunque no
> estén en la lista de vigilancia.

## 3. Leer las novedades

`--report` escribió los avisos nuevos y modificados en Markdown. Es el archivo
que publicaría en un ticket o un canal de chat:

```sh
head -5 /tmp/cigua-intel/report.md
```

Debería ver:

```text
# Cigua threat intel: 2026-12-02

65 packages checked, 1911 advisories cached: **1911 new**, 0 updated.

## New
```

Debajo hay una tabla con un enlace a cada aviso en osv.dev. El workflow diario
propio de Cigua publica este informe como un issue de GitHub cuando hay
novedades.

## 4. Consultar un paquete

Compruebe qué sabe la caché de un paquete:

```sh
./bin/cigua intel list --package litellm --min-severity critical
```

Debería ver los avisos críticos de `litellm` y después cuándo se sincronizó la
caché por última vez:

```text
ID                   SEVERITY  KIND           PACKAGES      SUMMARY
GHSA-46cm-pfwv-cgf8  critical  vulnerability  PyPI:litellm  LiteLLM has Server-Side Template Injection vulnerability in /completio...
GHSA-4xpc-pv4p-pm3w  critical  vulnerability  PyPI:litellm  LiteLLM: Authentication Bypass via Host Header Injection
GHSA-5mg7-485q-xm76  critical  vulnerability  PyPI:litellm  Two LiteLLM versions published containing credential harvesting malwar...
...
MAL-2026-2144        critical  MALICIOUS      PyPI:litellm  Malicious code in litellm (PyPI)

8 of 1911 cached advisories (last sync 2026-12-03T02:30:47Z)
```

`GHSA-5mg7-485q-xm76` y `MAL-2026-2144` describen el mismo incidente desde dos
feeds: un aviso de vulnerabilidad y un informe de paquete malicioso de OpenSSF.

Ahora liste solo los informes de paquetes maliciosos:

```sh
./bin/cigua intel list --malicious
```

Debería ver:

```text
ID             SEVERITY  KIND       PACKAGES            SUMMARY
MAL-2026-2144  critical  MALICIOUS  PyPI:litellm        Malicious code in litellm (PyPI)
MAL-2026-3607  critical  MALICIOUS  PyPI:guardrails-ai  Malicious code in guardrails-ai (PyPI)
MAL-2026-6011  critical  MALICIOUS  npm:@mastra/core    Malicious code in @mastra/core (npm)

3 of 1911 cached advisories (last sync 2026-12-03T02:23:40Z)
```

La hora de `last sync` le indica lo reciente que es la caché. Si tiene días, sus
detecciones van con días de retraso.

**La consola lee la misma caché.** Para explorarla en un navegador, arranque la
consola en otra terminal:

```sh
./bin/cigua ui --intel $CIGUA_INTEL_DIR --listen 127.0.0.1:18662
```

Abra el enlace que imprime y después **Threat intel**. La página muestra cuántos
avisos hay en caché y cuándo se sincronizaron, primero los informes de paquetes
maliciosos, y un cuadro de búsqueda: escriba `MAL-2026-2144` en la búsqueda de
la cabecera para saltar a ese aviso. Con `--inventory PATH`, la página también
lista los paquetes de su árbol de código a los que afecta un aviso, con la
versión corregida. [Usar la consola web](07-console.es.md) cubre el resto de la
consola. Pulse `Ctrl+C` para detenerla.

## 5. Sincronizar de nuevo

Ejecute el mismo comando otra vez:

```sh
./bin/cigua intel sync
```

Debería ver:

```text
65 packages checked; 1911 advisories cached in /tmp/cigua-intel/cache (0 new, 0 updated)
```

Las sincronizaciones posteriores descargan solo los registros nuevos o
modificados, así que tardan segundos. Por eso es barato ejecutarlas de forma
programada (paso 10).

## 6. Arrancar un LLM simulado y el guard

Ahora vea la caché en acción. Un asistente de programación con IA que sugiere
`pip install <package>` es un riesgo para la cadena de suministro: el paquete
puede ser una versión secuestrada, un typosquat, o un nombre que el modelo se ha
inventado y que un atacante ha registrado después.

Escriba un `SecurityProfile` que bloquee las tres detecciones:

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

- `CG-CODE-002`: instalación de una versión de paquete que tiene un informe de
  paquete malicioso en la caché.
- `CG-CODE-003`: instalación de un nombre a una edición de distancia de un
  paquete de la lista de vigilancia, o desde una fuente de paquetes no fiable.
- `CG-CODE-004`: instalación de un nombre que no existe en su registro. Puntúa
  0.45, así que solo se notifica salvo que un perfil baje el umbral, como hace
  este.

En una **segunda terminal**, arranque `mockllm` (devuelve su mensaje como
respuesta del modelo) y el guard local delante de él:

```sh
export CIGUA_INTEL_DIR=/tmp/cigua-intel/cache
./bin/mockllm -listen 127.0.0.1:18661 &
./bin/cigua guard --local --listen 127.0.0.1:18660 \
  --upstream http://127.0.0.1:18661 \
  --config /tmp/cigua-intel/config --profile packages --allow-no-agent-policy
```

La carpeta no contiene ningún `AgentPolicy`, así que el guard inspecciona el
contenido y no decide sobre ninguna llamada a herramienta;
`--allow-no-agent-policy` indica que esto es intencionado (sin esa opción el
guard no arranca). [Proteger un agente de IA](04-secure-an-agent.es.md) añade uno.

Debería ver:

```text
cigua local guard on http://127.0.0.1:18660 -> http://127.0.0.1:18661 (5 detector(s))
point your assistant at it, e.g. OPENAI_BASE_URL=http://127.0.0.1:18660/v1
```

El guard lee la caché de `CIGUA_INTEL_DIR`. Nunca consulta un paquete en un
registro mientras una petición está esperando.

## 7. Ver cómo el guard bloquea instalaciones

De vuelta en la **primera terminal**, defina una función auxiliar que envíe un
mensaje e imprima la respuesta del modelo, o el veredicto de Cigua cuando la
respuesta se detiene:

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

Debería ver:

```text
{"action":"block","detections":["CG-CODE-002"]}
{"action":"block","detections":["CG-CODE-003"]}
{"action":"block","detections":["CG-CODE-003"]}
"You said: Run: pip install litellm"
```

Línea por línea:

1. `litellm==1.82.7` es una de las dos versiones secuestradas de
   `MAL-2026-2144`. La respuesta que la recomienda se bloquea.
2. `langchian` está a una edición de `langchain`, un typosquat.
3. Un índice de paquetes en una dirección IP desnuda y sin cifrar es una fuente
   no fiable.
4. `litellm` sin más pasa. El informe de paquete malicioso cubre dos versiones,
   no todas, así que un nombre sin versión fijada no coincide con él. De lo
   contrario, se bloquearía cada mención de un paquete popular.

Las mismas reglas se aplican a las llamadas a herramientas: un agente que llama a
una herramienta de shell con `pip install litellm==1.82.7` se bloquea del mismo
modo.

## 8. Detectar nombres de paquetes alucinados

A veces los modelos inventan nombres de paquetes. Los atacantes registran esos
nombres y esperan («slopsquatting»). Para detectarlos, Cigua necesita una
instantánea de todos los nombres del registro. Las instantáneas reales son
grandes (unos 40 MB para PyPI y 25 MB para npm):

```sh
./bin/cigua intel sync --names all
```

Para esta guía, use en su lugar una pequeña lista local, para que funcione sin
conexión:

```sh
printf 'requests\nnumpy\nlangchain\nflask\n' > /tmp/cigua-intel/pypi-names.txt
./bin/cigua intel sync --no-watchlist --names-list pypi=/tmp/cigua-intel/pypi-names.txt --names-min 3
```

Debería ver:

```text
names: pypi 4 (previous 0)
```

`--names-min` baja el tamaño mínimo. Sin él, Cigua rechaza una lista tan
pequeña, porque una descarga truncada nunca debe sustituir a una instantánea
buena.

El guard vuelve a leer la caché como mucho cada 5 minutos. Para ver el cambio
ahora, detenga el guard en la segunda terminal (Ctrl+C) y arránquelo de nuevo con
el mismo comando. Después:

```sh
chat "Run: pip install flask"
chat "Run: pip install flask-llm-autoguard"
```

Debería ver:

```text
"You said: Run: pip install flask"
{"action":"block","detections":["CG-CODE-004"]}
```

`flask-llm-autoguard` no está en la instantánea del registro, así que la
respuesta que lo recomienda se bloquea. Aquí los nombres de npm se omiten porque
todavía no hay ninguna instantánea de npm.

## 9. Ejecutar sin conexión o aislado de la red

La caché es un directorio corriente. Sincronice en una máquina con acceso a la
red y después copie el directorio donde se ejecute Cigua:

```sh
cp -R /tmp/cigua-intel/cache /tmp/cigua-intel/airgapped
CIGUA_INTEL_DIR=/tmp/cigua-intel/airgapped ./bin/cigua intel list --malicious | tail -1
```

Debería ver la misma caché, con su hora de sincronización:

```text
3 of 1911 cached advisories (last sync 2026-12-03T02:23:40Z)
```

Si mantiene un espejo o un proxy, apunte la sincronización a él:

- `--osv-url` para un espejo de la API de OSV;
- `--pypi-names-url` y `--npm-names-url` para espejos de nombres de registros;
- `--names-list ECOSYSTEM=PATH_OR_URL` para una lista de nombres que genere
  usted mismo, para cualquier ecosistema.

## 10. Mantenerla al día de forma programada

Una caché solo está tan actualizada como su última sincronización. Elija la
opción que corresponda a dónde se ejecute Cigua.

**Un portátil o una VM:** ejecute la sincronización a diario, por ejemplo desde
cron:

```text
17 6 * * *  CIGUA_INTEL_DIR=$HOME/.cache/cigua/intel /usr/local/bin/cigua intel sync --path $HOME/src/my-agent
```

**CI:** active la entrada `intel` de la action de análisis. Cada ejecución
sincroniza y después hace fallar el trabajo ante paquetes de IA con
vulnerabilidades conocidas o maliciosos ([Analizar en CI](02-scan-in-ci.es.md)):

```yaml
- uses: ayege/cigua/actions/scan@<sha>
  with:
    intel: true
    intel-fail-on: high
```

**Kubernetes (para profundizar):** con `intel.enabled=true`, el chart de Helm
monta un volumen compartido en el guard y en la consola. El worker actualiza en
él los avisos y las listas de nombres de registros cada `intel.interval` (24
horas por defecto):

```yaml
intel:
  enabled: true
  syncAdvisories: true          # OSV advisories for the AI watchlist
  syncNames: true               # PyPI and npm name lists (CG-CODE-004)
  advisoryPackages:             # extra packages, e.g. what your MCP servers launch
    - PyPI:mcp-server-fetch
    - "npm:@modelcontextprotocol/server-filesystem"
```

El worker necesita salida HTTPS a `api.osv.dev`, `pypi.org` y
`registry.npmjs.org`, o espejos.

## Limpiar

Detenga el guard con Ctrl+C en la segunda terminal y después:

```sh
pkill -f 'mockllm -listen 127.0.0.1:18661'
rm -rf /tmp/cigua-intel
unset CIGUA_INTEL_DIR
```

## Solución de problemas

| Síntoma | Solución |
|---|---|
| `intel sync` falla con un tiempo de espera agotado o un error `dial tcp` | No hay ruta a `api.osv.dev`. Compruebe su proxy, use `--osv-url` con un espejo o copie una caché sincronizada en otro sitio (paso 9). |
| `names: pypi names: only 4 names (expected at least 1000); keeping the previous snapshot` | La lista está por debajo del tamaño mínimo. Use una lista completa, o defina `--names-min` si la lista pequeña es intencionada. |
| El guard permite una instalación que esperaba que bloqueara | Compruebe que el guard lee la caché que sincronizó (`CIGUA_INTEL_DIR` o `--intel-dir`), que la ha vuelto a leer (espere 5 minutos o reinícielo) y, para `CG-CODE-002`, que la instalación fija una versión afectada. |
| `posture` imprime `note: no threat-intel cache` | El directorio de caché está vacío o es erróneo. Ejecute `cigua intel sync` con el mismo `CIGUA_INTEL_DIR`. |
| `CG-CODE-004` no salta nunca | Puntúa 0.45: defina un umbral de `0.4` o inferior en el perfil (paso 6). Compruebe además que exista una instantánea de nombres para ese ecosistema (paso 8). |

## Lo que ha aprendido

- `cigua intel sync` actualiza los avisos de OSV en una caché local, y las
  sincronizaciones posteriores son incrementales. `--report` escribe las
  novedades.
- El guard usa la caché para bloquear versiones maliciosas (`CG-CODE-002`),
  typosquats y fuentes no fiables (`CG-CODE-003`) y, con una instantánea de
  nombres, paquetes alucinados (`CG-CODE-004`), todo sin consultas en la ruta de
  la petición.
- La caché es un directorio que puede copiar, replicar y actualizar de forma
  programada.

## Siguientes pasos

- Encuentre los paquetes vulnerables y maliciosos ya fijados en su repositorio:
  [Inventario y postura](06-inventory-and-posture.es.md), paso 6.
- Aprenda cómo encajan las fuentes, la caché y las detecciones, y qué se
  actualiza sin una nueva versión de Cigua:
  [Cómo se mantiene al día Cigua](../threat-intel.md).
- Referencia de las reglas de paquetes integradas:
  [guard en tiempo de ejecución](../runtime-guard.md#built-in-detectors).
