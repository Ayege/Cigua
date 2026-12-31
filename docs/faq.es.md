<!-- translated from docs/faq.md at 31dfebd9aec377848401a9ab89e5c8cbf8e77f2b -->
# Preguntas frecuentes

Respuestas breves a lo que se pregunta primero, con enlaces a los detalles.

## Primeros pasos

### ¿Qué hace Cigua, en una frase?

Analiza un repositorio en busca de herramientas de IA que puedan ejecutar código
en su máquina (archivos de modelo, servidores MCP, Agent Skills) y hace fallar
el pull request que las añade. El mismo motor y la misma política también
inspeccionan en tiempo de ejecución lo que entra y sale de sus LLM y agentes; esa
parte es una versión preliminar.

### ¿Qué incluye la v0.1 y qué es versión preliminar?

La v0.1 es el escáner y el control de CI: el comando `cigua` y la GitHub Action.
Está publicada como v0.1.0 ([instalación](install.es.md)). El guard en tiempo de
ejecución, la seguridad de agentes, el red teaming, la postura y la consola
funcionan y están probados, pero son una versión preliminar que se ejecuta desde
una compilación del código fuente.

### ¿Necesito Kubernetes?

No. La CLI, el control de CI, el guard local y la Scan API se ejecutan en
cualquier lugar donde se ejecuten binarios de Go. Kubernetes añade funciones de
producción: la integración con Envoy Gateway, el control de admisión de modelos,
el operator y el estado compartido entre réplicas del guard. Empiece por
[Primeros pasos](guides/01-getting-started.es.md); nada en las nueve primeras guías
requiere un clúster.

### ¿Cuánto se tarda en ver resultados útiles?

Unos quince minutos desde el clonado hasta tener hallazgos en su propio
repositorio ([Primeros pasos](guides/01-getting-started.es.md)), y quince para poner
el guard delante de un LLM
([Proteger una aplicación LLM](guides/03-protect-an-llm-app.es.md)).

### ¿Tengo que cambiar el código de mi aplicación?

No, si enruta el tráfico a través del guard: apunte la URL base de su cliente
hacia él, igual que añadiría un proxy. Si no puede añadir un proxy, llame a la
Scan API desde su código. Ambas opciones están en
[Proteger una aplicación LLM](guides/03-protect-an-llm-app.es.md).

### ¿Qué proveedores y protocolos de LLM admite?

OpenAI Chat Completions, Open Responses, Anthropic Messages, Gemini y cualquier
endpoint compatible con OpenAI, incluidas las respuestas en streaming. Para
agentes: Model Context Protocol (MCP), Agent2Agent (A2A), Agent Skills y
`AGENTS.md`.

## Confianza y datos

### ¿Envía Cigua mis prompts o datos a alguna parte?

No de forma predeterminada. La inspección ocurre en su entorno, con detectores
que usted ejecuta, y un análisis no hace ninguna llamada de red. El contenido
sale de su red solo cuando usted activa algo que lo envía, como:

- **El juez LLM para skills**, desactivado de forma predeterminada.
  `--judge claude` envía a la API de Anthropic los archivos de texto de cada
  skill que califica, con lo que parezca un secreto censurado, y los hallazgos de
  las reglas
  ([qué se envía y qué no](guides/02-scan-in-ci.es.md#an-opt-in-llm-judge-for-skills)).
- **Un perfil** que habilite explícitamente un detector fuera de su red.

Aparte del contenido, la sincronización de inteligencia de amenazas envía nombres
y versiones de paquetes a OSV.dev cuando usted la ejecuta, y descarga las listas
y los feeds que usted pida
([cómo se mantiene al día Cigua](threat-intel.md)). El guard en tiempo de
ejecución además reenvía su tráfico al LLM de destino al que usted ya llama.

### ¿Es gratuito? ¿Hay una versión de pago a la que me van a empujar?

Cigua se puede ejecutar gratis en su propia organización, sin cuenta y sin
límites de uso. Toda detección, todo punto de aplicación y todo tipo de plugin
que existe hoy está en el proyecto de código abierto, y la plataforma completa se
ejecuta en su propia infraestructura. Consulte la [hoja de ruta](roadmap.md) para
ver qué existe hoy.

Hay ofertas de pago planificadas junto a él, no en su lugar: un servicio alojado,
funciones para equipos y auditores, un feed de detección más rápido y soporte
([estrategia](strategy.md#commercial-plan)). Ninguna existe todavía.

### ¿Es Cigua de código abierto? ¿Puedo incluirlo en mi producto?

Sí a ambas. La licencia es la Apache License, version 2.0
([ADR-0095](adr/0095-apache-license-with-attribution.md)).

- Puede ejecutar Cigua, modificarlo, distribuirlo dentro de un producto u
  ofrecerlo como servicio, sin coste y sin publicar su código fuente.
- La condición es dar crédito. Si distribuye Cigua o algo construido a partir de
  él, conserve los avisos de copyright, incluya el archivo `NOTICE`, que nombra a
  Cigua y a su autor, y marque los archivos que haya modificado.
- Los SDK de `sdk/` y los plugins llevan la misma licencia.
- La licencia no cubre el nombre Cigua ni su logotipo.

### ¿Está listo para producción?

Todavía no. Cigua está en fase pre-1.0: se prueba de extremo a extremo contra
Envoy, Kubernetes y plugins detectores reales, pero no está endurecido para
producción y las interfaces pueden cambiar antes de la 1.0. La
[hoja de ruta](roadmap.md) muestra qué está hecho con sus evidencias, las
[carencias conocidas](known-gaps.md) dicen qué no funciona todavía, y el
[backlog](backlog.md) enumera cada defecto abierto.

## Detección

### ¿Qué tan buena es la detección?

Depende de la comprobación, así que Cigua mide cada una y publica las cifras,
derrotas incluidas.

- **Escáneres.** Puntuados junto a otros escáneres de código abierto sobre
  archivos con los que Cigua no se ajustó. En archivos de modelo está a la par de
  los mejores. En servidores MCP detecta aproximadamente las mismas descripciones
  de herramientas envenenadas, con menos falsas alarmas. La comprobación de Agent
  Skills da resultados mixtos: por delante en los ataques generados de un
  benchmark y en falsas alarmas, por detrás en daño en el código y en skills
  encontradas en circulación real (16 % detectadas, frente a 32 %), así que
  todavía no confíe solo en ella ([resultados del escáner](scanner-results.es.md)).
- **Detectores en tiempo de ejecución.** [Cigua Bench](bench.md) puntúa cada
  detector sobre conjuntos de datos públicos, y `cigua coverage` muestra para
  cada amenaza si cumple su objetivo, queda por debajo o no está cubierta.
  Algunas hoy están por debajo del objetivo, y se etiquetan así.

Las [carencias conocidas](known-gaps.md) enumeran qué no funciona todavía.

### ¿Qué pasa cuando un detector no detecta un ataque?

Para los agentes, dos controles no dependen de la detección. Una `AgentPolicy`
decide qué herramientas puede llamar un agente. El control de flujo de
información muestra de qué contenido no confiable (el resultado de una
herramienta, una página web) proceden los argumentos de una llamada a
herramienta privilegiada o de salida de datos, y retiene exactamente esa llamada
para su revisión. Ambos son reglas, así que funcionan con todos los detectores
desactivados.

Tienen límites. El control de flujo rastrea de dónde vinieron los valores de los
argumentos y si una sesión leyó contenido marcado; no infiere todas las formas en
que el contenido puede influir en un modelo, y un valor que el modelo reescribió
de modo que el guard ya no lo reconoce se le escapa. Una llamada cuyos argumentos
no toman nada de contenido no confiable queda fuera del control de flujo, así que
la lista de permitidos tiene que cerrar esa vía. El tráfico que esquiva el guard
no está protegido
([qué retiene](runtime-guard.md#what-flow-control-covers-the-coverage-statement),
[Asegurar un agente](guides/04-secure-an-agent.es.md)). La idea es un trabajo
anterior: CaMeL, FIDES, FORGE/SASY, Progent, MetaGrail y DP-Bits.

### ¿Cuánta latencia añade el guard?

Con el detector basado en reglas (OWASP Coraza), unos 17 ms en p95 para un
mensaje de chat, a más de 1,600 peticiones por segundo en un solo proceso en un
portátil. Los detectores de ML en CPU son mucho más lentos (cientos de
milisegundos), así que para producción sírvalos en GPU. Las cifras medidas y el
método están en [operaciones](operations.md#load-baseline).

### ¿Qué pasa si un detector está caído o va lento?

Cada ruta tiene un modo de fallo. De forma predeterminada, las llamadas a
herramientas y sus resultados fallan en cerrado (se bloquean) y el chat falla en
abierto (se permite y se marca). El contenido que el guard no puede leer, como
una compresión desconocida o un cuerpo demasiado grande, se rechaza. Consulte la
[referencia del guard en tiempo de ejecución](runtime-guard.md).

### ¿Cómo se entera Cigua de nuevas vulnerabilidades y ataques?

Los datos de amenazas, como avisos e informes de paquetes maliciosos, se
actualizan a diario con `cigua intel sync`, sin actualizar Cigua. La lógica de
detección mejora mediante actualizaciones que deben superar el control de calidad
de Bench. Véase [cómo se mantiene al día Cigua](threat-intel.md).

## Comparado con otras herramientas

### ¿En qué se diferencia Cigua de LLM Guard, NeMo Guardrails o Presidio?

Cigua no los reemplaza; los ejecuta. Los detectores son plugins, así que
Presidio, los clasificadores de Hugging Face y las reglas de OWASP Coraza ya se
ejecutan detrás de la misma política, y se pueden añadir otros. Lo que Cigua
añade a su alrededor: controles deterministas de agentes, aplicación en el
gateway, en CI y en la admisión, medición pública de cada detector y salidas
estándar.

### ¿En qué se diferencia de garak o PyRIT?

garak y PyRIT generan ataques. El red teaming de Cigua ejecuta ataques contra su
endpoint, puntúa el riesgo de 0 a 100, controla los pull requests ante
regresiones y juzga los ataques con los mismos detectores que usa su guard en
tiempo de ejecución. garak se ejecuta como plugin escáner de Cigua
([Red teaming de su aplicación](guides/05-red-team.es.md)).

### ¿En qué se diferencia de osv-scanner, Trivy o Grype?

Esas analizan todas sus dependencias, y debe seguir usándolas. Cigua cubre lo que
ellas no ven: paquetes lanzados desde configuraciones de clientes MCP,
herramientas MCP envenenadas, Agent Skills y archivos de modelo maliciosos, y
paquetes de IA que un asistente intenta instalar en tiempo de ejecución. Cigua
lee el SARIF de esas herramientas en lugar de competir con ellas.

### ¿Cómo se compara con las plataformas comerciales de seguridad de IA?

Cubre las mismas áreas: un gateway de IA, protección en tiempo de ejecución,
seguridad de agentes, cadena de suministro, red teaming, postura y evidencias de
cumplimiento. Las diferencias son que es de código abierto, se ejecuta por
completo en su entorno, publica sus cifras de detección y usa estándares abiertos
(OCSF, SARIF, CycloneDX, OSCAL), de modo que sus hallazgos van a las
herramientas que usted ya tiene.

## Contribuir

### ¿Cómo puedo ayudar?

La primera contribución más rápida es un plugin detector:
[Escribir un plugin detector](guides/10-write-a-detector-plugin.md) lleva unos
30 minutos. Los informes de un ataque no detectado o de un falso positivo son
igual de valiosos:
[abra una incidencia](https://github.com/Ayege/Cigua/issues). Lea antes
[CONTRIBUTING.md](https://github.com/Ayege/Cigua/blob/main/CONTRIBUTING.md).

### ¿Dónde informo de un problema de seguridad en Cigua?

En privado, como se describe en la
[política de seguridad](https://github.com/Ayege/Cigua/blob/main/SECURITY.md). No
abra una incidencia pública.
