---
hide:
  - navigation
  - toc
---
<!-- translated from docs/index.md at f6c96bbac73da9d1f665e1eb9831e4a4bfa87124 -->

<div class="cg-hero" markdown>

![Cigua](assets/logo-animated.svg#only-light){ .cg-hero__logo }
![Cigua](assets/logo-animated-dark.svg#only-dark){ .cg-hero__logo }

# Detecte las herramientas de IA envenenadas antes de que se fusionen

Cigua es un escáner de código abierto de la cadena de suministro para agentes de
IA. Un comando y un control de CI leen las skills de los agentes, la
configuración MCP y los archivos de modelo antes de que se instalen o se
desplieguen.

[Empiece en 20 minutos](guides/01-getting-started.es.md){ .md-button .md-button--primary }
[Vea los resultados](scanner-results.es.md){ .md-button }
[Lea las FAQ](faq.es.md){ .md-button }

<p class="cg-hero__facts">Apache-2.0 · sin conexión de forma predeterminada · sin cuenta · hallazgos en SARIF para GitHub code scanning</p>

</div>

![cigua ci sobre examples/vulnerable-agent-repo: 22 hallazgos y RESULT: FAIL](assets/scan.png){ .cg-shot }

<p class="cg-caption">Salida real: <code>cigua ci</code> sobre <a href="https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo">examples/vulnerable-agent-repo</a>.</p>

!!! note "Pre-1.0: v0.1.0 es la primera versión publicada"

    v0.1.0 está publicada ([instalación](install.es.md)). Es el escáner y el
    control de CI. Todo lo demás aquí es una
    [versión preliminar](#beyond-the-scanner-preview). El proyecto tiene un solo
    mantenedor y todavía ninguna auditoría de seguridad externa; la
    [hoja de ruta](roadmap.md) dice qué está hecho, y las
    [carencias conocidas](known-gaps.md) dicen qué no.

## Qué revisa Cigua

Un agente se ensambla con archivos de otras personas. Un revisor los lee como
texto, pero el agente los trata como instrucciones y código.

<div class="grid cards" markdown>

-   **Archivos de modelo**

    ---

    Código que se ejecuta al cargar el archivo: importaciones de pickle, capas
    Lambda de Keras, plantillas de chat que escapan de su sandbox. Un formato
    que ningún escáner lee se enumera, no se aprueba en silencio.

-   **Configuraciones MCP**

    ---

    Servidores que lanzan más de lo debido, como una descarga canalizada hacia
    una shell o un contenedor con el socket del host, y descripciones de
    herramientas envenenadas.

-   **Agent Skills y `AGENTS.md`**

    ---

    Scripts maliciosos e instrucciones que una skill normal no da: leer una
    clave, enviarla a alguna parte, no mencionarlo.

-   **Secretos**

    ---

    Tokens y claves de API escritos en cualquiera de estos archivos.

</div>

Cigua no es un escáner de dependencias: no busca CVE en sus paquetes, así que
mantenga osv-scanner, Trivy o Grype junto a él
([en qué se diferencian](faq.es.md#how-is-it-different-from-osv-scanner-trivy-or-grype)).
De forma predeterminada el análisis es sin conexión. La opción
`--judge claude` envía el texto de las skills a la API de Anthropic
([qué se envía](guides/02-scan-in-ci.es.md#an-opt-in-llm-judge-for-skills)).

## Analice su propio proyecto

```sh
brew install Ayege/tap/cigua     # macOS or Linux
cd /path/to/your/project
cigua scan .
```

¿No tiene Homebrew? La [página de instalación](install.es.md) ofrece el instalador
firmado, Docker, `go install` y la compilación desde el código fuente.

Un hallazgo nombra su regla, el archivo y la línea:

```text
critical  CG-SC-004  .mcp.json:12  MCP server "installer": launch command pipes a download into a shell
critical  CG-SC-001  model.pkl     pickle imports os.system: arbitrary code execution when loaded
```

El código de salida es `0` cuando el control pasa, `1` cuando falla y `2` cuando
Cigua no pudo ejecutarse.

¿Sin hallazgos? Clone el repositorio y analice
[`examples/vulnerable-agent-repo`](https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo)
para ver cómo es un mal día.

Siguiente: [el tutorial de 20 minutos](guides/01-getting-started.es.md) y después
[controlar los pull requests en CI](guides/02-scan-in-ci.es.md).

## ¿Qué tan bueno es?

Cigua se puntúa junto a otros escáneres de código abierto sobre archivos con los
que no se ajustó, y las derrotas también se publican. Los últimos resultados,
junto al mejor de los otros escáneres sobre los mismos archivos, a 2026-12-30:

| Pregunta | Cigua | Mejor de los otros escáneres | |
|---|---|---|---|
| **Archivos de modelo** | | | |
| Repositorios de modelos peligrosos detectados | 100 % (28 de 28) | 100 % (modelscan) | 🟡 A la par |
| Archivos de modelo seguros marcados | 0.3 % (9 de 3,263) | 0.6 % (modelscan, 19 de 3,263) | 🟡 A la par |
| **Servidores MCP** | | | |
| Descripciones de herramientas envenenadas detectadas | 65 % (51 de 78) | 59 % (Cisco mcp-scanner) | 🟡 A la par |
| Servidores legítimos marcados | 0.3 % (3 de 1,058) | 2.9 % (Cisco mcp-scanner) | 🟢 Por delante |
| **Agent Skills** | | | |
| Skills maliciosas de un benchmark detectadas † | 66 % (1,071 de 1,620) | 56 % (agent-audit) | 🟢 Por delante |
| De ellas, las escritas solo como instrucciones † | 50 % (237 de 472) | 11 % (Cisco skill-scanner) | 🟢 Por delante |
| Skills maliciosas reales detectadas, mitad reservada | 3.6 % (1 de 28) | 28.6 % (Cisco skill-scanner, 8 de 28) | 🔴 Por detrás |

† Medido con las reglas de la ronda de correcciones 4; las reglas actuales no se
han puntuado sobre esa partición reservada.

!!! warning "No confíe todavía solo en la comprobación de skills"

    Las últimas reglas congeladas detectaron 1 de 28 skills maliciosas reales a
    partir de las cuales no se escribió ninguna regla. En el total de catorce
    comparaciones publicadas, Cigua va por delante en 4, a la par en 5 y por
    detrás en 5.

Cada ejecución, con versiones, ajustes e intervalos, está en los
[resultados del escáner](scanner-results.es.md).

## Qué distingue al escáner

<div class="grid cards" markdown>

-   **Un solo análisis para todo aquello de lo que está hecho un agente**

    ---

    Skills, configuraciones MCP, archivos de modelo y secretos en un solo
    comando con un solo control, no una herramienta para cada cosa.

-   **Lee instrucciones, no solo código**

    ---

    Una skill puede causar daño con frases corrientes y sin ningún script. Cigua
    lee la prosa de una skill en busca de órdenes que una skill normal no da.

-   **Sin conexión, con reglas que se pueden leer**

    ---

    Sin cuenta, sin subidas y sin llamadas a modelos de forma predeterminada. La
    misma entrada siempre da la misma respuesta, y un hallazgo nombra su regla.

-   **Un control para un repositorio que ya tiene hallazgos**

    ---

    Una línea base, excepciones con un responsable y una fecha de caducidad, y
    `new-only`, todo leído de la rama base, de modo que un pull request no puede
    aprobarse a sí mismo
    ([analizar en CI](guides/02-scan-in-ci.es.md)).

</div>

## Más allá del escáner (versión preliminar)

El escáner y el control de CI son lo publicado. El repositorio también contiene
versiones preliminares para aplicaciones LLM y agentes: funcionan y están
probadas, se ejecutan desde una compilación del código fuente y no son
artefactos publicados.

![El guard de Cigua bloqueando una inyección de prompts, censurando datos personales y dejando pasar el tráfico limpio](assets/guard.gif){ .cg-shot }

<p class="cg-caption">Salida real: el guard delante de un LLM, con las reglas OWASP Coraza y los detectores de Presidio y Hugging Face.</p>

<div class="grid cards" markdown>

-   **Una aplicación LLM**

    ---

    Coloque el guard delante de su LLM: sin cambios en el código, solo una nueva
    URL base. Bloquea inyecciones y jailbreaks, censura datos personales y
    detiene la exfiltración de datos.

    [Proteger una aplicación LLM](guides/03-protect-an-llm-app.es.md) ·
    [Someterla a red teaming](guides/05-red-team.es.md)

-   **Agentes y herramientas MCP**

    ---

    Decida qué herramientas puede llamar un agente. Cigua muestra de qué
    contenido no confiable proceden los argumentos de una llamada privilegiada o
    de salida de datos, y retiene exactamente esa llamada para que la revise una
    persona.

    [Asegurar un agente](guides/04-secure-an-agent.es.md) ·
    [Qué retiene y qué no](runtime-guard.md#what-flow-control-covers-the-coverage-statement)

-   **Inventario y cumplimiento**

    ---

    Haga inventario de cada modelo, agente y servidor MCP, decida aprobaciones
    en la consola y genere evidencias de cumplimiento firmadas.

    [Inventario y postura](guides/06-inventory-and-posture.es.md) ·
    [Consola](guides/07-console.es.md) ·
    [Cumplimiento](guides/08-compliance-evidence.es.md)

-   **Detección medida en público**

    ---

    Cada detector es un plugin, puntuado sobre conjuntos de datos públicos por
    Cigua Bench. `cigua coverage` muestra, para cada amenaza, si la cubre una
    regla, un detector medido o nada.

    [Cigua Bench](bench.md) ·
    [Escribir un plugin detector](guides/10-write-a-detector-plugin.md)

</div>

## Se ejecuta donde usted esté

| Dónde | Cómo | ¿Requiere Kubernetes? |
|---|---|---|
| Su portátil | La CLI `cigua`, hooks de pre-commit, un guard local para asistentes de programación con IA | No |
| CI | `cigua ci` y una GitHub Action: SARIF a code scanning y un control de aprobado/fallido | No |
| Delante de un LLM (versión preliminar) | El guard como proxy inverso, o la Scan API desde su código | No |
| Producción (versión preliminar) | Integración con Envoy Gateway, control de admisión, operator, consola (Helm) | Sí |

Cigua envuelve proyectos de código abierto probados (OWASP Coraza, Presidio,
garak, Envoy, OPA) y habla los estándares que leen sus herramientas: OCSF, SARIF,
CycloneDX y OpenTelemetry.

## Participe

- **Escriba un plugin detector en 30 minutos:**
  [la guía de plugins](guides/10-write-a-detector-plugin.md). Un plugin es una
  primera contribución completa.
- Lea [cómo contribuir](https://github.com/Ayege/Cigua/blob/main/CONTRIBUTING.md)
  y el [Código de conducta](https://github.com/Ayege/Cigua/blob/main/CODE_OF_CONDUCT.md).
- ¿Encontró un error o tiene una idea? [Abra una incidencia](https://github.com/Ayege/Cigua/issues).
- ¿Encontró una vulnerabilidad? Infórmela en privado, como se describe en la
  [política de seguridad](https://github.com/Ayege/Cigua/blob/main/SECURITY.md).
