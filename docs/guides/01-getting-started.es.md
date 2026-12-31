<!-- translated from docs/guides/01-getting-started.md at 1a093ba99c4c2150948618cb531620942a6e5ad3 -->
# Primeros pasos con Cigua

En este tutorial instalará Cigua, comprobará que puede ejecutarse, analizará dos
pequeños repositorios de agentes, leerá un hallazgo y lo corregirá, configurará
Cigua en su propio repositorio y lo añadirá a la CI. Un repositorio de ejemplo
está lleno de problemas (un archivo de modelo malicioso, una herramienta MCP
envenenada, una clave de API filtrada). El otro está limpio.

Todo se ejecuta en su máquina. No necesita Docker, Kubernetes ni una clave de API
de un LLM. Los análisis de esta guía no hacen ninguna llamada de red.

> **Estado:** parte de la v0.1, el escáner y el control de CI, publicada como v0.1.0.
>
> **Tiempo:** 20 minutos
>
> **Necesita:** un clon de este repositorio, Go 1.21 o posterior y `make`. Para analizar archivos de modelo hace falta Python 3.10 o posterior (`python3`) (el escáner de pickle es un script de Python; el `python3` de macOS de serie es la 3.9)
>
> **Aprenderá:**
> - cómo instalar Cigua y comprobar la instalación con `cigua doctor`
> - cómo analizar un repositorio, leer un hallazgo y corregirlo
> - cómo decide el control de aprobado/fallido el código de salida
> - cómo añadir Cigua a su repositorio y a GitHub Actions con `cigua init`
> - cómo aceptar los hallazgos que un repositorio ya tiene

## 1. Instalar Cigua

Esta guía analiza los repositorios de ejemplo de un clon, así que compila Cigua a
partir de ese clon. La versión v0.1.0 se instala sin él (la lista de abajo).
Desde la raíz del repositorio:

```sh
make build
./bin/cigua version
```

Necesita Go 1.21 o posterior (descarga la toolchain de Go 1.27 que fija
`go.mod`) y `make`.

Debería ver la versión y el commit a partir del cual se compiló el binario (un
binario compilado fuera de un checkout de git muestra solo la versión):

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` escribe `cigua` y sus escáneres integrados en `bin/`. La toolchain
de Go descarga la versión de Go fijada si la suya es anterior.

<details markdown="1">
<summary>Instalar la versión v0.1.0</summary>

Todas proporcionan el mismo `cigua` con los dos escáneres de referencia. Si
instala de una de estas formas, use `cigua` donde esta guía dice `./bin/cigua`.

| Instalación | Comando | Necesita |
|---|---|---|
| Instalador (Linux, macOS) | `CIGUA_VERSION=0.1.0 sh install-cigua.sh`, tras descargarlo de la etiqueta de la versión | `curl`, `cosign` |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.0 scan .` | Docker |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.0` | Go 1.21 o posterior (descarga la toolchain de Go 1.27 que fija `go.mod`), Python 3.10 o posterior |
| Homebrew | `brew install Ayege/tap/cigua` | Homebrew |

El [README](../../README.es.md#start-here-scan-a-repository) tiene los comandos
exactos del instalador. El instalador no instala nada a menos que la descarga
coincida con las sumas de verificación que firmó el workflow de la versión. La
imagen de Docker se ejecuta como usuario 65532: en Linux, pase a `docker run` su
usuario (`--user "$(id -u):$(id -g)"`) para `cigua ci`, que escribe
`cigua.sarif` en la carpeta montada.

</details>

## 2. Comprobar que Cigua puede ejecutarse

```sh
./bin/cigua doctor
```

`cigua doctor` ejecuta cada escáner sobre una carpeta vacía, carga el perfil e
intenta escribir los archivos que escribe `cigua ci`. No hace ninguna llamada de
red y elimina lo que creó; un `cigua` de `go install` escribe su escáner de
pickle integrado en su carpeta de caché, como haría en su primer análisis
(ADR-0078). Una máquina sana se ve así (sus rutas y versiones difieren; un
`cigua` de `go install` no tiene archivos de escáner a su lado y dice
`built into cigua`):

```text
ok    version        cigua 0.0.0-dev (go1.27.5, linux/amd64, commit 1a2b3c4d5e6f)
ok    agent-config   /home/you/Cigua/bin/cigua-agent-config-scanner
ok    pickle         /home/you/Cigua/bin/cigua-pickle-scanner, Python 3.13.1
ok    profile        built-in default loads (profile default, fail on high)
ok    output         can write cigua.sarif in /home/you/Cigua
ok    network        not needed: a scan reads files and calls no service

All checks passed. Next: cigua scan .
```

Cuando algo falla, la línea dice `FAIL` y la siguiente explica cómo corregirlo.
Sin `python3`, por ejemplo (un `python3` anterior a 3.10 da
`python3 is Python 3.9.6` y la misma corrección):

```text
FAIL  pickle         /home/you/Cigua/bin/cigua-pickle-scanner: python3 not found
      fix: install Python 3.10 or later (Debian 12 or Ubuntu 22.04 and later: apt install python3; macOS: brew install python; ...)
```

El código de salida es `0` cuando no hay nada que corregir y `1` en caso
contrario.

## 3. Analizar un repositorio vulnerable

[`examples/vulnerable-agent-repo`](../../examples/vulnerable-agent-repo)
parece un proyecto típico de agentes de IA: una configuración de cliente MCP, un
manifiesto de herramientas MCP, una Agent Skill, un `AGENTS.md`, un system prompt
y un archivo de modelo. Cada uno esconde un problema. Analícelo:

```sh
./bin/cigua scan examples/vulnerable-agent-repo
```

Debería ver 22 hallazgos, ordenados por severidad, y un control fallido:

![Salida de terminal de cigua scan: una tabla de 22 hallazgos de crítico a bajo y después "Gate FAILED (profile default, fail on high)" con ocho causas](../assets/guides/01-scan.png)

Cada fila es un hallazgo:

| Columna | Significado |
|---|---|
| `SEVERITY` | `critical`, `high`, `medium` o `low` |
| `DETECTION` | El id de detección, como `CG-SC-001`. Todas las superficies de Cigua (CLI, CI, guard en tiempo de ejecución, consola) usan los mismos ids |
| `LOCATION` | Archivo y línea |
| `SOURCE` | El escáner que lo encontró: `pickle` para archivos de modelo, `agent-config` para configuraciones MCP, skills, `AGENTS.md` y prompts |
| `MESSAGE` | Qué está mal, en lenguaje llano |

Por ejemplo, esta fila dice que el archivo de modelo ejecuta un comando de shell
en cuanto alguien lo carga:

```text
critical  CG-SC-001  examples/vulnerable-agent-repo/models/classifier.pkl  pickle  pickle imports os.system: arbitrary code execution when loaded
```

## 4. Consultar un id de detección

Los ids de detección vienen de un único catálogo. Consulte los dos ids críticos
del análisis:

```sh
./bin/cigua catalog | grep -E 'CG-SC-001|CG-SC-008'
```

Debería ver:

```text
CG-SC-001   critical  supply_chain     Unsafe deserialization in model file  [LLM03:2025 LLM04:2025 LLM04:2026 LLM05:2026 ASI04 AML.T0011.000 AML.T0010 AML.T0148]
CG-SC-008   critical  supply_chain     MCP tool poisoning (instructions hidden in tool metadata)  [LLM01:2025 LLM01:2026 ASI04 AML.T0110.000]
```

Los corchetes relacionan cada detección con marcos públicos:

- `LLM01:2025`: el OWASP Top 10 for LLM Applications 2025, que se mantiene para
  los informes existentes
- `LLM01:2026`: el mismo riesgo en el OWASP Top 10 for LLM Applications 2026
- `ASI04`: el OWASP Top 10 for Agentic Applications
- `AML.T0110.000`: una técnica de MITRE ATLAS (AI Agent Tool Poisoning:
  Definition and Instructions)

Use estos ids cuando informe de un hallazgo a su equipo de seguridad o lo asocie
a un control. Ejecute `./bin/cigua catalog` sin `grep` para listar los 77 ids.

## 5. Entender el control

Compruebe el código de salida del análisis:

```sh
./bin/cigua scan examples/vulnerable-agent-repo > /dev/null 2>&1; echo "exit code: $?"
```

Debería ver:

```text
exit code: 1
```

Las últimas líneas del análisis explican por qué:

```text
Gate FAILED (profile default, fail on high):
  - critical CG-SC-001 at examples/vulnerable-agent-repo/models/classifier.pkl (pickle)
  ...
```

Un *control* (gate) decide si un análisis pasa. El `SecurityProfile`
predeterminado falla ante cualquier hallazgo de severidad `high` o superior. Los
hallazgos medios y bajos se informan, pero no hacen fallar el análisis. Este
umbral se cambia en
[Analizar un repositorio y controlar la CI](02-scan-in-ci.es.md).

Los códigos de salida son los mismos en todos los comandos de análisis:

| Código de salida | Significado |
|---|---|
| `0` | El control pasó |
| `1` | El control falló |
| `2` | Cigua no pudo ejecutarse (ruta incorrecta, perfil incorrecto). Un escáner que falla no da `2`: un archivo sin analizar no es un archivo limpio, así que el control falla (`1`) y nombra el escáner |

## 6. Analizar un repositorio limpio

[`examples/clean-agent-repo`](../../examples/clean-agent-repo) tiene los mismos
tipos de archivos, escritos de forma segura. Analícelo:

```sh
./bin/cigua scan examples/clean-agent-repo; echo "exit code: $?"
```

Debería ver:

```text
No findings.
note: there is no skill indicator feed in the cache: skills were checked by the rules alone, not against known malicious skills (docs/threat-intel.md)
exit code: 0
```

La nota es normal y no cambia el resultado: todavía no se publica ningún feed de
[skills maliciosas conocidas](../threat-intel.md#known-malicious-skills). Cigua
la muestra una vez por análisis, en stderr, y `--no-indicators` la desactiva.

## 7. Leer un hallazgo en su propio proyecto y corregirlo

Ahora apunte Cigua a uno de sus repositorios:

```sh
./bin/cigua scan /path/to/your/project
```

Un primer hallazgo habitual es una configuración MCP que contiene un token y
lanza un servidor sin versión. Para ver cómo se ve, cree una:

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

Debería ver:

```text
SEVERITY  DETECTION  LOCATION                     SOURCE        MESSAGE
high      CG-SC-005  /tmp/my-project/.mcp.json:6  agent-config  plaintext GitHub token
medium    CG-SC-010  /tmp/my-project/.mcp.json:3  agent-config  MCP server "github": package @modelcontextprotocol/server-github is not pinned to a version (supp...

Gate FAILED (profile default, fail on high):
  - high CG-SC-005 at /tmp/my-project/.mcp.json (agent-config)
```

Dos problemas:

- `CG-SC-005`: cualquiera que pueda leer el repositorio puede usar el token.
- `CG-SC-010`: `npx -y` ejecuta la versión del servidor que sea la más nueva hoy.
  Si secuestran ese paquete, su asistente ejecuta el código secuestrado.

Corrija ambos: lea el token del entorno y fije la versión:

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

Debería ver:

```text
No findings.
```

Elimine el ejemplo cuando termine: `rm -rf /tmp/my-project`.

> **Consejo:** ¿encontró en su proyecto algo que Cigua no detectó, o un hallazgo
> erróneo? [Abra una incidencia](https://github.com/Ayege/Cigua/issues). Los
> ataques no detectados y los falsos positivos se convierten en casos de prueba
> de Bench.

## 8. Configurar Cigua en su repositorio

`cigua init` escribe los dos archivos que necesita un repositorio: un
`SecurityProfile` inicial y un workflow de GitHub Actions. Ejecútelo en la raíz
del repositorio que quiera analizar. Primero mire lo que escribiría:

```sh
cd /path/to/your/project
cigua init --dry-run
```

Debería ver el perfil, `.cigua/profile.yaml`, que es el perfil de ejemplo
`default` (hace fallar el control con `high`; use `--profile strict` para que
falle con `medium` y con archivos de modelo que ningún escáner pudo leer), y el
workflow, `.github/workflows/cigua.yml`:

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

El job pide `contents: read` y `security-events: write` (para subir hallazgos a
code scanning), hace el checkout sin conservar el token y fija ambas actions a un
commit completo. Una compilación publicada de Cigua nombra su propio commit de la
versión; pase `--action-ref <40-character SHA>` para indicar otro. Una etiqueta o
un SHA corto se rechazan, porque una etiqueta se puede mover. Después escriba los
archivos:

```sh
cigua init
```

`cigua init` nunca sobrescribe un archivo: uno que ya existe se informa como
`kept`, y `--force` lo reemplaza. Comprueba todas las carpetas antes de escribir
nada, y no escribe nada cuando `.github` o `.cigua` es un enlace fuera del
repositorio o no es una carpeta. Muestra lo que escribió y el siguiente comando:

```text
wrote .cigua/profile.yaml
wrote .github/workflows/cigua.yml

Next: cigua scan --profile .cigua/profile.yaml .
```

`cigua scan .` por sí solo usa el perfil predeterminado integrado, que es el
mismo archivo; pase `--profile` para usar el suyo. La Action lee
`.cigua/profile.yaml`.
[Analizar un repositorio y controlar la CI](02-scan-in-ci.es.md) continúa a partir
de aquí.

## 9. Aceptar los hallazgos que un repositorio ya tiene

Un repositorio que lleva un año en marcha ya tiene hallazgos, y un control que
falla por todos ellos acaba desactivado. `cigua baseline` escribe en un archivo
los hallazgos que tiene hoy, y `cigua ci --baseline` falla entonces solo por lo
nuevo:

```sh
./bin/cigua baseline examples/vulnerable-agent-repo -o /tmp/cigua-baseline.json
./bin/cigua ci examples/vulnerable-agent-repo --baseline /tmp/cigua-baseline.json --sarif ''
```

El segundo comando termina con:

```text
RESULT: PASS
```

Haga commit del archivo de línea base para adoptarlo. Las excepciones con un
responsable y una fecha de caducidad, y un modo que hace fallar un pull request
solo por lo que añade, están en
[Analizar un repositorio y controlar la CI](02-scan-in-ci.es.md#10-turn-the-gate-on-in-an-existing-repository).

## 10. Ejecutar la versión de CI del análisis

`cigua ci` ejecuta el mismo análisis, más lo que necesita un job de CI: una
cabecera con el perfil, un archivo SARIF para code scanning y una línea `RESULT`
clara.

```sh
./bin/cigua ci examples/clean-agent-repo --sarif /tmp/cigua.sarif
```

Debería ver:

```text
Cigua 0.0.0-dev | profile default | plugins built-in | fail on high

No findings.
note: there is no skill indicator feed in the cache: skills were checked by the rules alone, not against known malicious skills (docs/threat-intel.md)

RESULT: PASS
```

El informe SARIF está en `/tmp/cigua.sarif`. Sin `--sarif`, `cigua ci` escribe
`cigua.sarif` en el directorio actual. En GitHub Actions, el workflow que
escribió `cigua init` (paso 8) ejecuta este análisis en cada pull request, sube
el SARIF a code scanning y hace fallar la comprobación cuando el control falla.

## 11. Comprobar qué cubre Cigua

Que un escáner no encuentre nada solo tranquiliza si busca las cosas correctas.
`cigua coverage` enumera cada id de detección y dice cómo está cubierto:

```sh
./bin/cigua coverage
```

Las últimas líneas resumen el resultado:

```text
3 deterministic, 10 covered, 10 below target, 27 not covered. Nothing is shown as protected without evidence (ADR-0018).
```

Sin configuración, muchos ids están en `not-covered`. La mayoría son amenazas en
tiempo de ejecución, como la inyección de prompts, que necesitan el guard en
tiempo de ejecución y sus políticas. Apunte `coverage` a la configuración de
ejemplo del guard para ver la diferencia:

```sh
./bin/cigua coverage --config examples/guard/config --plugins examples/guard/plugins.yaml
```

![Salida de terminal de cigua coverage con la configuración de ejemplo del guard: una fila por id de detección con estado deterministic, covered, below-target o not-covered, y un resumen de 7 deterministic, 10 covered, 12 below target, 18 not covered](../assets/guides/01-coverage.png)

Aquí nada ejecuta los dos plugins de ese archivo, así que sus ids figuran solo
como configurados:

```text
7 deterministic, 10 covered, 12 below target, 18 not covered. Nothing is shown as protected without evidence (ADR-0018).
3 more are configured only: a plugin that is not known to answer is no coverage (pass --probe to ask the Detector plugins).
```

Cada estado significa:

| Estado | Significado |
|---|---|
| `deterministic` | Una regla lo aplica, como una `AgentPolicy`. No depende de un clasificador |
| `covered` | Un detector o escáner se ocupa de él y cumple su objetivo medido |
| `below-target` | Existe un detector, pero no está medido o no alcanza su objetivo. La columna `NOTE` dice cuál de las dos cosas |
| `configured` | Un plugin de `--plugins` cumpliría su objetivo, pero nada demostró que responda. Pase `--probe` para preguntar a cada plugin detector; el que responde se califica como `covered` |
| `not-covered` | Nada se ocupa de él en esta configuración |

La última línea cuenta hallazgos de postura sobre la propia configuración. Por
ejemplo, `CG-POS-020` significa que una detección crítica depende solo de un
clasificador, sin ningún control determinista detrás.

> **Nota:** «Medido solo en baterías internas» significa que Cigua probó el
> detector con sus propios datos semilla, no con un conjunto de datos externo.
> Consulte [Cigua Bench](../bench.md) para saber cómo se miden los detectores.

## Solución de problemas

| Síntoma | Solución |
|---|---|
| `make build` falla con `go: command not found` | Instale Go 1.21 o posterior desde [go.dev/dl](https://go.dev/dl/) |
| `stat <path>: no such file or directory` y código de salida `2` | Ejecute los comandos desde la raíz del repositorio, o pase una ruta absoluta |
| Una línea `scanner ... failed` en las causas del control | Un escáner no pudo ejecutarse, así que Cigua hace fallar el control: un archivo sin analizar no es un archivo limpio. Ejecute `cigua doctor`: nombra el escáner y la corrección. Sin `python3` la línea dice `python3 not found: the pickle scanner ... needs it`, con un `python3` anterior a 3.10 `python3 is Python 3.9.6: the pickle scanner ... needs Python 3.10 or later`, y los archivos de modelo que no pudo comprobar se enumeran como hallazgos `CG-SC-011` |
| `cigua: command not found` | Use `./bin/cigua`, o añada `bin/` a su `PATH`: `export PATH="$PWD/bin:$PATH"`. El instalador muestra la ruta donde instaló (`./.cigua/bin/cigua`) |
| `cigua init` dice `kept` para un archivo | El archivo existe, e `init` nunca sobrescribe. Revíselo, o ejecute `cigua init --force` para reemplazarlo |

## Lo que ha aprendido

- `cigua scan` encuentra configuraciones MCP de riesgo, herramientas y skills
  envenenadas, claves filtradas y archivos de modelo maliciosos, e informa de
  cada uno con un id de detección.
- `cigua doctor` comprueba la instalación y dice cómo corregir cada problema.
- El control del `SecurityProfile` convierte los hallazgos en un código de
  salida: `0` pasa, `1` falla, `2` Cigua no pudo ejecutarse.
- `cigua init` prepara un repositorio para el control y para GitHub Actions, y
  `cigua baseline` acepta los hallazgos que ya tiene.
- `cigua coverage` muestra qué está protegido y qué no, con evidencias.

## Siguientes pasos

| Guía | Qué hará |
|---|---|
| [Analizar un repositorio y controlar la CI](02-scan-in-ci.es.md) | Ajustar el control, añadir sus propias reglas y ejecutar Cigua en pre-commit y GitHub Actions |
| [Proteger una aplicación LLM](03-protect-an-llm-app.es.md) | Poner el guard en tiempo de ejecución delante de un LLM |
| [Asegurar un agente](04-secure-an-agent.es.md) | Controlar qué herramientas puede llamar un agente |
| [Red teaming de su aplicación](05-red-team.es.md) | Atacar su aplicación y obtener una puntuación de riesgo de 0 a 100 |
| [Inventario y postura](06-inventory-and-posture.es.md) | Encontrar los activos de IA de un código base y comprobar su postura |
| [Usar la consola](07-console.es.md) | Abrir la consola web |
| [Generar evidencias de cumplimiento](08-compliance-evidence.es.md) | Generar un informe de evidencias firmado |

Referencia: [mapa de funciones](../feature-map.md) · [arquitectura](../architecture.md).
