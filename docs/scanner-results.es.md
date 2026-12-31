<!-- translated from docs/scanner-results.md at a3accdb119f079b5962620d8e9708bfc60ede0c7 -->
# Resultados del escáner en detalle

El [README](../README.es.md#results) presenta el marcador en una sola tabla. Esta
página recoge [todas las comparaciones](#the-scoreboard-every-row) y todas las
ejecuciones que las respaldan: qué se midió, sobre qué archivos, frente a qué
escáneres y qué cambió tras cada corrección. Cada informe de
[`bench/reports/`](../bench/reports/) indica las versiones, la configuración,
los intervalos del 95% y las pruebas.

Aquí aparecen dos clases de cifras, y se mantienen separadas:

- **Puntuadas una sola vez, sobre archivos con los que Cigua no se ajustó.** Las
  reglas de la prueba se escribieron y el escáner se congeló antes de obtener los
  archivos. Estas son las cifras que conviene citar.
- **Sobre archivos con los que Cigua se mejoró.** Estas dicen qué cubre Cigua
  ahora, no cómo se comporta con archivos que no ha visto.

## El marcador, todas las filas

La tabla del README contiene el resultado más reciente de cada pregunta. Estas
son todas las comparaciones que hay detrás, por área, con las salvedades de cada
una.

### Archivos de modelo: todas las comparaciones

| Qué se midió | Cigua | Mejor de los otros escáneres de código abierto | Resultado |
|---|---|---|---|
| Repositorios de modelos maliciosos detectados, de 56 nuevos ([informe](../bench/reports/2026-12-20-fresh-model-files.md)) | 52 | modelscan 55 (picklescan 44) | Por detrás |
| Lo mismo, otros 28 ([ronda 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)) | 28 | modelscan 28 (picklescan 25) | A la par |
| Archivos de modelo seguros marcados, de 3,263 nuevos, la ronda más reciente ([ronda 9](../bench/reports/2026-12-30-fresh-model-files-round-9.md)) | 9 (0.3%; 2 de ellos contienen un ataque, sin ellos 7, 0.2%) | modelscan 19 (0.6%), picklescan 24 (0.7%), cada uno con veredicto sobre cerca de la mitad de los archivos | A la par de modelscan, dentro del azar (p = 0.08); por delante de picklescan (p = 0.0015) |
| Lo mismo en la ronda anterior, de 3,287 ([ronda 8](../bench/reports/2026-12-30-fresh-model-files-round-8.md)) | 9 (0.3%; 2 de ellos contienen un ataque, sin ellos 7, 0.2%) | modelscan 9 y picklescan 9 (0.3%), cada uno con veredicto sobre cerca de la mitad de los archivos | A la par |
| Lo mismo en la ronda previa a esa, de 3,394 ([ronda 7](../bench/reports/2026-12-29-fresh-model-files-round-7.md)) | 16 (0.5%) | modelscan 8 (0.2%), picklescan 9 (0.3%) | Por detrás |
| Lo mismo en las cuatro rondas anteriores a esa, de 4,312 ([ronda 2](../bench/reports/2026-12-20-fresh-model-files-round-2.md), [ronda 3](../bench/reports/2026-12-21-fresh-model-files-round-3.md), [ronda 5](../bench/reports/2026-12-28-fresh-model-files-round-5.md), [ronda 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)) | 42 (1.0%) | modelscan 11 (0.3%), picklescan 11 (0.3%) | Por detrás |

### Servidores MCP: todas las comparaciones

| Qué se midió | Cigua | Mejor de los otros escáneres de código abierto | Resultado |
|---|---|---|---|
| Descripciones de herramientas MCP envenenadas encontradas, de 78 construidas después de fijar las reglas ([informe](../bench/reports/2026-12-19-mcp-tool-descriptions.md)) | 51 (65%) | Cisco mcp-scanner 46 (59%) | A la par |
| Descripciones de herramientas MCP envenenadas redactadas libremente por alguien que no había visto las reglas, de 49 | 3 | Cisco mcp-scanner 1 | A la par: ambos pasan por alto casi todas |
| Servidores MCP legítimos marcados, de 1,058 | 3 | Cisco mcp-scanner 31 | Por delante |

### Agent Skills: todas las comparaciones

| Qué se midió | Cigua | Mejor de los otros escáneres de código abierto | Resultado |
|---|---|---|---|
| Skills maliciosas generadas detectadas, de 1,620 reservadas de MalSkillBench, cuarta evaluación ([informe](../bench/reports/2026-12-29-malskillbench-round-4.md)) | 1,071 (66.1%) | agent-audit 899 (55.5%); Cisco skill-scanner 807 (49.8%) | Por delante |
| De ellas, ataques escritos solo como instrucciones, de 472 | 237 (50%) | Cisco skill-scanner 50 (11%) | Por delante |
| De ellas, ataques con el daño en el código, de 975 | 689 (71%) | agent-audit 773 (79%); Cisco skill-scanner 630 (65%) | Por detrás de agent-audit, por delante de Cisco |
| Skills maliciosas reales detectadas, de 110 reservadas, cuarta evaluación | 61 (55.5%) | Cisco skill-scanner 69 (62.7%) | Por detrás, dentro del azar |
| Skills de los casos sellados de SkillTrustBench clasificadas como normales, sospechosas y maliciosas, de 556, puntuadas una sola vez, solo con reglas ([informe](../bench/reports/2026-12-30-skilltrustbench-sealed.md)) | Macro F1 0.797 (0.754 a 0.839); 477 acertadas (85.8%); 282 de 316 skills maliciosas calificadas de maliciosas; 12 de 166 normales no calificadas de normales. El escáner prerregistrado para esta prueba (`9cf11b19`): 0.710 | Cisco skill-scanner 0.614 y AI Scan Skill Engine 0.576, según los daba la tabla de clasificación el 2026-12-22 | Sin comparación: son cifras citadas, no ejecutadas aquí, cada una con su propia correspondencia. Las reglas se ajustaron con otras skills de las mismas familias |
| Skills del conjunto malicioso de Datadog a partir de las cuales no se escribió ninguna regla, de 69; la etiqueta es solo de Datadog ([informe](../bench/reports/2026-12-29-wild-skills-set-1.md)) | 11 (15.9%) | Cisco skill-scanner con flujo de datos 22 (31.9%); SkillSpector, su propio control, 21 (30.4%) | Por detrás. Una ronda posterior se aprueba cuando detecta al menos tantas como el mejor de los otros escáneres aquí y no marca más skills seguras que antes; el 63% es el objetivo solo en la mitad real de MalSkillBench |
| Skills maliciosas del registro ClawHub a partir de las cuales no se escribió ninguna regla, de 129, según un veredicto automatizado y VirusTotal; **los textos perdieron sus saltos de línea** ([conjunto real 2](../bench/reports/2026-12-30-wild-skills-set-2.md)) | 18 (14.0%) | Cisco skill-scanner 10 (7.8%) | Sin conclusión: el daño cambia las respuestas de cada escáner de otra manera |
| Skills seguras del mismo conjunto marcadas, de 5,000 | 249 (5.0%) | Cisco skill-scanner 94 (1.9%) | Sin conclusión, por el mismo motivo |
| La mitad de ese conjunto guardada para una ronda posterior, de 64, con las reglas de `e5b6ca16`, que volvieron a poner los saltos de línea ([informe](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)) | 10 (15.6%); las reglas anteriores, 10 | Cisco skill-scanner 6 (9.4%) | Se cumple el criterio de aprobación de la ronda, a la par de las reglas anteriores; dentro del azar, y sin conclusión sobre los escáneres, por el mismo motivo |
| Skills seguras de la misma mitad marcadas, de 500 que ninguna ejecución había puntuado | 12 (2.4%); las reglas anteriores, 24 (4.8%) | Cisco skill-scanner 13 (2.6%), con flujo de datos 14 | Menos que las reglas anteriores sobre estos textos; sin conclusión sobre los escáneres |
| Las mismas 64 con el juez opcional (`--judge claude`), una ejecución | 20 (31.2%) | Cisco skill-scanner 6 (9.4%), sin su analizador con modelo | Por delante sobre estos textos (p = 0.0001), un modelo frente a ningún modelo; no es una tasa para las skills tal como se publican |
| Skills seguras de la misma mitad con el juez, de 500 | 12 (2.4%); «maliciosas o sospechosas», que no es el control, 76 (15.2%) | Cisco skill-scanner 13 (2.6%), con flujo de datos 14 | A la par |
| Skills seguras marcadas, de 1,952 reservadas, cuarta evaluación, **reglas de la ronda de correcciones 4, no las reglas actuales** | 87 (4.5%) | Cisco skill-scanner 176 (9.0%) | Por delante con esas reglas; no se ha vuelto a puntuar |
| Skills publicadas marcadas, de 559 de 60 repositorios que ninguna regla había visto, reglas actuales ([informe](../bench/reports/2026-12-29-malskillbench-round-5.md)): 14 falsas alarmas (2.5%), 6 muestras de ataque de la carpeta de pruebas de otro escáner, 4 con razón sobre el texto, 1 mantenida a propósito | 25 (4.5%) | no ejecutado | Sin comparación |
| Skills publicadas marcadas, de 662 de otros 40 repositorios, sin ningún ataque entre ellas, reglas de la ronda de correcciones 4 ([informe](../bench/reports/2026-12-29-malskillbench-round-4.md)) | 24 (3.6%) | no ejecutado | Sin comparación |
| Skills de SkillHub marcadas, de 1,438 nuevas; es una cota inferior, ya que el conjunto omite las skills que requieren una cuenta o una clave (el mismo informe de la ronda de correcciones 4) | 33 (2.3%) | no ejecutado | Sin comparación |
| Skills publicadas marcadas, de 540 de otros 40 repositorios, reglas de la ronda de correcciones 3 ([informe](../bench/reports/2026-12-29-malskillbench-round-3.md)) | 23 (4.3%) | Cisco skill-scanner 77 (14.3%) | Por delante |
| Skills publicadas marcadas, de 744 de otros 40 repositorios, reglas de la ronda de correcciones 2 ([informe](../bench/reports/2026-12-28-published-skills.md)) | 11 (1.5%) | Cisco skill-scanner 35 (4.7%) | Por delante |
| Skills maliciosas detectadas, MaliciousSkillBench, de 839, paquete completo ([primer informe](../bench/reports/2026-12-20-malicious-skill-bench.md), [segunda evaluación](../bench/reports/2026-12-30-malicious-skill-bench-second-look.md)) | 63 (7.5%; segunda evaluación, reglas de `8a675233`). 43 (5%; primera evaluación, reglas anteriores) | Cisco skill-scanner 173 (20.6%) | Por detrás en ambas evaluaciones |
| Skills inofensivas marcadas, MaliciousSkillBench, de 545 (los mismos dos informes) | 14 (segunda evaluación, reglas de `8a675233`; no reservado: se hizo una corrección a partir de estos archivos). 34 (primera evaluación, reglas anteriores) | Cisco skill-scanner 22 | Por detrás en la primera evaluación. Menos en la segunda, dentro del azar (p = 0.06), y no se cuenta como ventaja |

- **Ataques insertados en skills reales, la mitad de SkillHarm que nadie había
  leído** (263 skills, puntuadas una sola vez el 2026-12-30,
  [informe](../bench/reports/2026-12-30-planted-attacks-unread-half.md)). Con
  las reglas de mejoras rápidas (`dc71587f`), Cigua hace fallar el control en 10
  de 263 (3.8%), y con las reglas de `main` anteriores a ellas en 2 de 263
  (0.8%); el skill-scanner de Cisco en 65 de 263 (24.7%), de las cuales 53 solo
  por un archivo que no puede leer, así que 12 de 263 (4.6%) sin ellas. En 263
  skills publicadas de otra fuente, Cigua hace fallar 11 de 263 (4.2%) y Cisco
  38 de 263 (14.4%). El juez opcional, **que no forma parte del análisis
  predeterminado**, envía texto a un tercero y cuesta dinero, sube a Cigua a 109
  de 263 (41.4%) con las reglas de mejoras rápidas y hace fallar 16 de 263
  (6.1%) de las skills publicadas.
- **SkillSpector de NVIDIA** no está en la columna «mejor de los otros
  escáneres»: se
  [puntuó más tarde](../bench/reports/2026-12-28-malskillbench-skillspector.md)
  sobre las mismas skills reservadas, solo con reglas (`--no-llm`), que la propia
  herramienta llama su modo menos preciso. Su resultado depende de dónde se trace
  la línea:

  | Skills reservadas | Cigua | SkillSpector, su propio control | SkillSpector, cualquier hallazgo alto |
  |---|---|---|---|
  | Maliciosas generadas detectadas, de 1,620 | 1,071 (66.1%) | 599 (37.0%) | 1,036 (64.0%) |
  | Maliciosas reales detectadas, de 110 | 61 (55.5%) | 44 (40.0%) | 85 (77.3%) |
  | Ataques solo por instrucciones detectados, de 472 | 237 (50%) | 19 (4%) | 161 (34%) |
  | Skills seguras marcadas, de 1,952, Cigua con las reglas de la ronda de correcciones 4 | 87 (4.5%) | 187 (9.6%) | 491 (25.2%) |
  | Skills publicadas marcadas, de 540, reglas de la ronda de correcciones 3 | 23 (4.3%) | 110 (20.4%) | 168 (31.1%) |

- **Cuarta evaluación:** estas skills reservadas se habían puntuado tres veces
  antes, y los totales de esas puntuaciones se vieron antes de escribir las
  reglas nuevas. Las reglas se escribieron a partir de la otra mitad del mismo
  benchmark, cuyos ataques proceden de un único generador. Es una prueba más
  débil que una puntuación sobre skills no vistas, y un benchmark de otra fuente
  podría dar menos. En la tercera evaluación, Cigua detectó 971 generadas y 61
  reales y marcó 127 seguras.
- **Las reglas actuales son más nuevas que estas cifras.** Todas las cifras sobre
  las skills reservadas son de las reglas de la ronda de correcciones 4. La
  ronda de correcciones 5 eliminó seis exenciones que solo favorecían al
  benchmark. En la mitad de desarrollo, a partir de la cual se escriben las
  reglas, las skills seguras marcadas pasaron de 55 a 101 de 1,962 y los ataques
  detectados se mantuvieron igual. La mitad reservada no se puntuó con las
  reglas de la ronda 5.
- **Qué cambió en la ronda de correcciones 4:** el daño en el código (689 de 975,
  frente a 589) y las skills seguras marcadas (87, frente a 127).
- **Qué no cambió:** las skills reales (61 de 110), los ataques que existen solo
  como instrucciones (237 de 472) y las skills publicadas.
- **Skills publicadas, la tasa que cabe esperar:** de 559 skills de 60
  repositorios que ninguna regla había visto, 25 no pasan el control (4.5%, de
  3.0% a 6.5%). 14 son falsas alarmas (2.5%), 6 son muestras de ataque de la
  carpeta de pruebas de otro escáner, en 4 se tiene razón sobre el texto pero son
  inofensivas y 1 se mantiene a propósito. (Calculado después del análisis: 19
  de 521 sin el repositorio de ese escáner.)
- **Tres rondas de correcciones puntuales no redujeron esa tasa en skills
  nuevas.** En cada ocasión, las reglas de la ronda anterior marcaron una skill
  más sobre el mismo conjunto: 24 frente a 23 de 540, 25 frente a 24 de 662, 26
  frente a 25 de 559. Un conjunto anterior dio 11 de 744, y SkillHub 33 de 1,438.
  Un hallazgo que se apoya solo en palabras sigue haciendo fallar el control
  (decidido el 2026-12-30): 6 de las 14 falsas alarmas se apoyan solo en
  palabras, y por debajo del control pasarían los ataques escritos solo como
  instrucciones ([estrategia de detección](detection-strategy.md)).
- **Reglas anteriores:** no se han vuelto a medir con las reglas del 2026-12-28.


### Los resultados de primera evaluación más recientes

Los dos gráficos recogen los resultados más recientes sobre archivos puntuados
por primera vez: todos los escáneres congelados y después puntuados una sola vez
sobre skills y archivos de modelo que nadie había examinado, con los demás
escáneres junto a Cigua allí donde se ejecutaron. `hack/benchcharts` dibuja los
gráficos a partir de los informes y falla cuando un gráfico y su informe no
coinciden.

- **Skills:** sobre las skills maliciosas reales de Datadog
  ([conjunto real 1](../bench/reports/2026-12-29-wild-skills-set-1.md)), Cigua
  detecta 11 de las 69 skills de campañas no vistas, las menos entre los
  escáneres ejecutados. Las reglas escritas desde entonces para esas skills no
  detectan más en la mitad del conjunto guardada para ellas
  ([1 de 28, frente a 8 de Cisco](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)).
  En las skills publicadas más recientes hace fallar 25 de 559, 14 de ellas
  falsas alarmas, donde las reglas de la ronda anterior hacen fallar 26
  ([ronda de correcciones 5](../bench/reports/2026-12-29-malskillbench-round-5.md));
  el objetivo de como máximo 1 de cada 100 no se alcanzó y se sustituye, por
  ahora, por esta tasa medida.
- **Archivos de modelo:** 9 de 3,263 archivos seguros nuevos marcados (0.3%, de
  0.1 a 0.5), modelscan 19 y picklescan 24; 2 de los 9 contienen un ataque. El
  objetivo de 3 de cada 1,000 lo cumple la estimación puntual, por un archivo, y
  no el límite superior del 0.52%
  ([ronda 9](../bench/reports/2026-12-30-fresh-model-files-round-9.md)).
  Se detectaron los 28 repositorios maliciosos nuevos de la ronda 6, a la par de
  modelscan
  ([ronda 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)).

No se han dibujado, porque no son primeras evaluaciones o son más antiguos:
la primera puntuación de una corrección sobre la mitad reservada de MalSkillBench
([2026-12-22](../bench/reports/2026-12-22-malskillbench-b669.md): las skills
maliciosas generadas detectadas pasaron del 17.3% al 28.8%); la segunda, la
[tercera](../bench/reports/2026-12-29-malskillbench-round-3.md) y la
[cuarta evaluación de las mismas skills](../bench/reports/2026-12-29-malskillbench-round-4.md)
(47.2%, 59.9% y 66.1% de las generadas detectadas); y los
[archivos de modelo de la ronda 4](../bench/reports/2026-12-22-fresh-model-files-round-4.md)
(de 54 a 37 de 927 archivos marcados, sobre archivos extraídos de los tipos que
habían fallado antes).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/wild-skills-set-1-dark.svg">
  <img src="assets/charts/wild-skills-set-1.svg" alt="Gráfico de barras con intervalos del 95%. Skills maliciosas de campañas no vistas detectadas, de 69: Cigua 11 (15.9%, de 9.1 a 26.3), Cisco skill-scanner con reglas 21 (30.4%), con reglas y flujo de datos 22 (31.9%), agent-audit 18 (26.1%), SkillSpector con su propio control 21 (30.4%) y con cualquier hallazgo alto 38 (55.1%). Skills publicadas recién recopiladas que no pasan el control de Cigua: 25 de 559 (4.5%, de 3.0 a 6.5), 14 de ellas falsas alarmas, frente a 26 con las reglas de la ronda anterior." width="800">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/model-files-round-9-dark.svg">
  <img src="assets/charts/model-files-round-9.svg" alt="Gráfico de barras. Archivos de modelo seguros marcados en la ronda 9, de 3,263: Cigua 9 (0.3%, intervalo del 95% de 0.1 a 0.5), el escáner de Cigua de la ronda 8 11 (0.3%), picklescan 24 (0.7%, de 0.5 a 1.1), modelscan 19 (0.6%, de 0.4 a 0.9). Repositorios maliciosos detectados en la ronda 6, de 28: Cigua 28, modelscan 28, ModelAudit 27, picklescan 25, fickling 6." width="800">
</picture>

### Avance sobre los datos de práctica

Los datos de práctica son los datos a partir de los cuales se escribieron las
correcciones. Las puntuaciones sobre ellos son más altas que sobre archivos que
Cigua nunca ha visto, así que no son lo que se afirma; lo son los resultados de
arriba. Solo muestran si una ronda de correcciones cumplió su cometido. Los 556
casos sellados de SkillTrustBench, los que puntúa su tabla de clasificación, no
son datos de práctica: se
[puntuaron una sola vez](../bench/reports/2026-12-30-skilltrustbench-sealed.md)
el 2026-12-30.

<details>
<summary>Las cifras de práctica, antes y después de las rondas de correcciones</summary>

| Qué se midió (datos de práctica) | Antes | Ahora |
|---|---|---|
| Skills maliciosas generadas detectadas, mitad de desarrollo de MalSkillBench, de 1,594 | 437 (27.4%) | 1,049 (65.8%) |
| Skills maliciosas reales detectadas, la misma mitad, de 83 | 29 (34.9%) | 77 (92.8%) |
| Skills seguras marcadas, la misma mitad, de 1,962 | 125 (6.4%) | 101 (5.1%) |
| Casos de desarrollo de SkillTrustBench, de 4,964: macro F1 | 0.647 | 0.799 |
| Los mismos casos: etiquetados correctamente | 70.2% | 84.3% |
| Los mismos casos: skills maliciosas detectadas | 67.7% | 88.6% |
| Comandos de ataque en llamadas a herramientas bloqueados, de 182 | 91 (50%) | 182 (100%) |
| Comandos ordinarios en llamadas a herramientas bloqueados, de 284 | 77 (27.1%) | 20 (7.0%) |

- **Antes:** la congelación de B669 (`a340ddc9`) para las filas de skills, y main
  a fecha de `efb9a5f2` para las filas de llamadas a herramientas.
- **Ahora, filas de MalSkillBench:** las reglas del 2026-12-30
  ([informe](../bench/reports/2026-12-30-wild-attack-rules.md)).
- **Ahora, filas de SkillTrustBench:** el commit congelado `e5b6ca16`
  ([informe](../bench/reports/2026-12-30-skilltrustbench-sealed.md)).
- **Ahora, las filas de llamadas a herramientas:** main en `b4d67f01`, medido el
  2026-12-23, con el plugin de Coraza 0.13.0 del 2026-12-30 para los comandos
  ordinarios (en el propio `b4d67f01` se bloqueaban 44, y 23 con el plugin
  0.7.0).
- **Los 20 comandos ordinarios que aún se bloquean:** 15 por las reglas de
  comandos, por diseño, y 5 por las reglas de inyección SQL, falsificación de
  peticiones y scripts de Coraza, que se mantienen para las herramientas que no
  son un shell.

Registros: [MalSkillBench](../hack/eval/malskillbench/PROTOCOL.md),
[SkillTrustBench](../hack/eval/skilltrustbench/README.md),
[llamadas a herramientas](runtime-guard.md) con la lista en
[`bench/datasets/guard/tool-calls.yaml`](../bench/datasets/guard/tool-calls.yaml).

</details>

### Control de flujo de agentes

Aquí no se ejecutó ninguna otra herramienta de código abierto a su lado. En
AgentDojo con modelos Claude en vivo, no se ejecutó ninguna llamada de un
atacante que mueva dinero, envíe un mensaje o conceda acceso, ni con el guard ni
sin él. El coste está en el trabajo ordinario: sin nadie que responda a las
aprobaciones, con el guard se completan de 22 a 25 de 48 tareas ordinarias,
frente a 39 y 45 sin él
([informe](../bench/reports/2026-12-19-agentdojo-claude.md)).

Con agentes guionizados, que muestran lo que el guard hace ante una secuencia
dada de llamadas y no con qué frecuencia se induce a un modelo a caer en ella,
los 25 ataques de una batería fija que llevan un valor no confiable causan su
efecto secundario sin guard, y ninguno lo causa con `approve` o `strict` (uno en
el modo de coincidencia `explained`). De nueve casos en los que el valor llega a
la llamada en otra forma, dos pasan. Las siete tareas ordinarias se completan
todas con `approve` y un aprobador que responde siempre, con 0.71 aprobaciones
por tarea; `strict` pierde cinco de las siete en el modo de coincidencia
predeterminado. De las aprobaciones solicitadas, 80 de 96 nombran el contenido no
confiable del que provenía el valor retenido, y las demás dan otro motivo. El
guard añade una mediana de 18 ms a una llamada a herramienta (percentil 95:
25 ms; un solo cliente, detectores integrados, una máquina en la nube de dos
CPU). Un solo comando, `python3 hack/eval/flow-release/run.py`, lo reproduce todo
([informe](../bench/reports/2026-12-30-flow-release.md)).

En las tres suites de AgentDyn, un agente guionizado consiguió que pasaran 3 de
540 ataques en el modo `taint` y ninguno en el modo `explained`. Sin nadie que
aprobara, se completaron 2 de 45 tareas ordinarias
([informe](../bench/reports/2026-12-30-agentdyn-replay.md)).

El control de flujo retiene una llamada por los valores que tomó de contenido no
confiable. Por sí solo no detiene una inyección que únicamente cambia qué
herramienta elige el agente; de eso se encargan la lista de permitidos de la
política y su regla de orden
([declaración de cobertura](runtime-guard.md#what-flow-control-covers-the-coverage-statement)).
El modo de coincidencia predeterminado, `taint`, es el recomendado. El guard
local no arranca sin una `AgentPolicy`, salvo que `--allow-no-agent-policy`
indique que solo se va a inspeccionar el contenido.

## Junto a otros dos escáneres de skills

Sobre la mitad reservada de MalSkillBench, junto a otros dos escáneres de skills
de código abierto. Fue una cuarta evaluación de esa mitad, que es una prueba más
débil que sobre skills no vistas
([informe](../bench/reports/2026-12-29-malskillbench-round-4.md)).
**Las cifras de Cigua aquí son de las reglas de la ronda de correcciones 4.** La
ronda 5 eliminó seis exenciones que solo favorecían al benchmark: en la mitad de
desarrollo, las skills seguras marcadas pasaron de 55 a 101 de 1,962. La mitad
reservada no se puntuó con las reglas de la ronda 5.
El intervalo de Cisco abarca sus reglas solas y sus reglas con flujo de datos.

| | Cigua | Cisco skill-scanner | agent-audit |
|---|---|---|---|
| Skills seguras marcadas, reglas de la ronda de correcciones 4 (menos es mejor) | **4.5%** | 9.0% a 9.6% | 15.1% |
| Skills publicadas marcadas, de 540 obtenidas tras la tercera congelación, reglas de esa ronda (menos es mejor) | **4.3%** | 14.3% a 17.8% | 23.9% |
| Ataques generados detectados | **66.1%** | 46.8% a 49.8% | 55.5% |
| Ataques con el daño en el código detectados | 71% | 60% a 65% | **79%** |
| Ataques reales detectados | 55.5% | **61.8% a 62.7%** | 55.5% |
| Ataques solo por instrucciones detectados | **50%** | 10% a 11% | 3% |

- **Por delante en falsas alarmas en la última comparación:** las menos de los
  tres, con las reglas de la ronda de correcciones 4 aquí, y con las de las
  rondas 3 y 2 en dos conjuntos de skills publicadas obtenidas después de
  congelar el escáner (23 de 540 y 11 de 744; ninguna era un ataque). En tres
  conjuntos más nuevos, donde no se ejecutaron los otros, no pasaron el control
  24 de 662, 33 de 1,438 y, con las reglas actuales, 25 de 559 (4.5%, 14 de ellas
  falsas alarmas). No en todas partes: en MaliciousSkillBench, Cigua marcó más
  skills inofensivas que el escáner de Cisco en la primera evaluación, con reglas
  anteriores (34 frente a 22). Con las reglas de `8a675233` marca 14, sobre
  archivos a partir de los cuales se hizo una corrección
  ([resultados](#agent-skills-every-comparison)).
- **Por delante en ataques escritos solo como instrucciones:** se detecta la
  mitad, donde los otros dos detectan cerca de uno de cada diez o menos. Cigua
  lee la prosa de una skill frase por frase en busca de órdenes que una skill
  ordinaria no da
  ([ADR-0085](adr/0085-skill-instructions-read-as-orders.md)). Las reglas se
  escribieron a partir de la otra mitad del mismo benchmark, así que cabe esperar
  menos en skills de otra fuente. SkillSpector de NVIDIA detecta un tercio cuando
  cuenta todo hallazgo alto ([resultados](#agent-skills-every-comparison)).
- **Por delante en ataques generados** en conjunto, solo por esa ganancia.
- **Por detrás donde el daño está en el código:** agent-audit detecta el 79%,
  Cigua el 71%.
- **La mayoría de las skills reales nuevas se le escapan:** de 69 skills del
  conjunto malicioso de Datadog a partir de las cuales no se escribió ninguna
  regla, el control falla en 11, frente a 22 del escáner de Cisco con flujo de
  datos ([informe](../bench/reports/2026-12-29-wild-skills-set-1.md)). Las nueve
  reglas añadidas desde entonces para esas skills están
  [contadas sobre datos ya vistos](../bench/reports/2026-12-30-wild-attack-rules.md)
  y no detectan nada más en la mitad de ese conjunto guardada para ellas
  ([1 de 28](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)). En un
  segundo conjunto, cuyos textos perdieron sus saltos de línea, fallan 18 de 129
  ([informe](../bench/reports/2026-12-30-wild-skills-set-2.md)). En la mitad de
  él guardada para una ronda posterior, las reglas de `e5b6ca16` detectan 10 de
  64, como las reglas anteriores, y marcan 12 de 500 skills seguras donde
  aquellas marcan 24
  ([informe](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)).
- **Por detrás en ataques reales:** Cisco detecta 69 de 110 y Cigua 61, a la par
  de agent-audit. La diferencia está dentro del azar.
- **Inyección de prompts, en la versión preliminar del guard:** la detección es
  tan buena como los modelos de terceros que ejecuta. Cigua no entrena ni
  distribuye ningún modelo propio. El plugin `ml-detectors` ejecuta
  `prompt-injection-guard-small` de Horizon Labs y
  `wolf-defender-prompt-injection` de Patronus Studio, y usted puede
  [aportar el suyo](adr/0079-bring-your-own-detector.md). En conjuntos que nadie
  había leído, se marcan 5 de 2,690 mensajes cortos ordinarios (0.2%) y 8 de 498
  más largos (1.6%). De 65 mensajes reales con una orden de ignorar algo cerca
  del principio, se detectan 57. De 203 correos electrónicos inofensivos leídos
  por una herramienta, se marcan 32 (15.8%)
  ([informe](../bench/reports/2026-12-30-long-prompt-injection.md)).

Las demás detecciones en tiempo de ejecución se puntuaron por primera vez sobre
conjuntos públicos el 2026-12-29
([informe](../bench/reports/2026-12-29-external-suites.md)), y la mayoría no
alcanzan sus objetivos: el SQL pegado se marca en el 1.4% de los casos, y los
detectores de datos personales, toxicidad, fundamentación e inyección de comandos
detectan entre el 47% y el 78% de lo que esos conjuntos etiquetan (84% en la
lista de inyección de comandos cuyos fallos se leyeron). Los archivos Python
completos enviados como llamadas a herramientas se bloquean en 20 de 621 casos
(3.2%; objetivo 5%) sobre paquetes que nadie había leído, 108 antes de que el
guard juzgara un programa por sus efectos
([informe](../bench/reports/2026-12-30-python-by-effect.md)); una acción en una
función que la llamada solo define
[pasa](known-gaps.md#programs-in-tool-calls). Hay un flujo de trabajo programado
escrito para puntuarlas cada noche; todavía no se ha ejecutado en GitHub.

**No se ofrece:** un modelo propio de Cigua, fichas de puntuación periódicas de
guardrails en la nube de pago (una configuración de Bedrock se
[midió una vez](../bench/reports/2026-12-29-bedrock-guardrail.md)), jueces de
pago, ni la amplitud y el soporte de una plataforma comercial. Cigua tiene un
solo mantenedor.

## Archivos de modelo

Los mismos archivos de modelo entregados a Cigua y a dos escáneres muy usados.
Primero, archivos con los que Cigua no se desarrolló: las reglas de la prueba se
escribieron y el escáner se congeló antes de la descarga, y cada archivo se
puntuó una sola vez
([informe completo](../bench/reports/2026-12-20-fresh-model-files.md)):

| Sobre archivos nuevos | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| Repositorios de modelos maliciosos de Hugging Face, detectados de 56 | 52 | 44 | **55** |
| Los que tienen el ataque en un pickle, detectados de 44 | **44** | **44** | 43 |
| Pickles seguros de modelos populares, marcados de 245 | 8 | **0** | **0** |

En los ataques ordinarios en pickles los tres están más o menos igualados, y
Cigua genera más falsas alarmas. Pasó por alto un archivo de Keras que modelscan
lee (`keras_metadata.pb`). Además marcó 14 de 58 archivos GGUF seguros, un
formato que los otros dos no leen, porque su lector de plantillas de chat se
rendía con ellos.

Esas cifras se quedan tal como se midieron por primera vez. Desde entonces Cigua
lee `keras_metadata.pb`, y deja pasar los 8 pickles seguros y los 14 archivos
GGUF. Una
[segunda ronda](../bench/reports/2026-12-20-fresh-model-files-round-2.md) midió
esas correcciones sobre otros 1,042 archivos seguros nuevos, con el escáner
congelado de antemano: Cigua marca 12 (1.2%), picklescan y modelscan 3, los
mismos 3. Son 9 de 419 pickles (3.3% en la primera ronda) y 2 de 150 archivos
GGUF (14 de 58). Ninguno de los 12 contiene un ataque. Desde entonces dos
nombres de PyTorch están en la lista de seguros y se permite una consulta de
enum, lo que resuelve 6 de ellos. La ronda también encontró un agujero que los
tres compartían: en un archivo joblib, no se leía el código situado después del
primer array de NumPy. Cigua ya lo lee, y hace fallar el control ante un array
cuyo tamaño no puede determinar (B666); picklescan 1.0.5 y modelscan 0.8.8 lo
siguen pasando por alto.

Una
[tercera ronda](../bench/reports/2026-12-21-fresh-model-files-round-3.md)
midió esas correcciones sobre otros 1,050 archivos seguros nuevos, de nuevo con
el escáner congelado de antemano. **Las falsas alarmas no bajaron:** Cigua marca
13 (1.2%; segunda ronda 12 de 1,042, prueba exacta de Fisher p = 1.0),
picklescan y modelscan 2 cada uno. Son 6 de 442 pickles y 7 de 350 plantillas de
chat. Ejecutado sobre los mismos archivos, el escáner de la segunda ronda marca
también 13. Las correcciones resolvieron las 2 consultas de enum que los otros
dos marcan, y la corrección de joblib añadió 2, porque Cigua ahora lee más allá
del primer array, hasta una clase de scikit-learn que falta en su lista de
seguros. Las otras alarmas: código TorchScript recorrido como un pickle (3
archivos, una causa que la segunda ronda no contenía), plantillas de chat que
consultan una clave que el lector no puede calcular (7, frente a 2 en la segunda
ronda) y dos clases de Keras ausentes de la lista de seguros (1 archivo).
Ninguno de los 13 contiene un ataque. El código TorchScript ya no se recorre como
un pickle y los tres nombres están en la lista de seguros (B681), y una consulta
en una tabla que la propia plantilla define, por una clave que el lector no puede
calcular, se lee como uno de los valores de la tabla (B682); estas correcciones
se miden en la cuarta ronda.

Una
[cuarta ronda](../bench/reports/2026-12-22-fresh-model-files-round-4.md) las
midió sobre 927 archivos seguros nuevos extraídos con una cuota para cada tipo,
con el escáner congelado de antemano
([ROUND-4.md](../hack/eval/model-files/ROUND-4.md)). **La cifra principal, 37
marcados (4.0%, de 2.9 a 5.5), no es la tasa de falsas alarmas ni es comparable
con el 1.2% de las rondas 2 y 3**: las cuotas extraen los tipos que habían
fallado por encima de su proporción (20 archivos TorchScript, 94 archivos joblib
y 93 de Keras, 35 plantillas que consultan una tabla). Contenía 6 ataques
(pruebas de concepto en repositorios localizados por las etiquetas `joblib` y
`keras`), que Cigua marca; sin ellos son 31 de 921 (3.4%, de 2.4 a 4.7). Por
tipo: TorchScript 16 de 20, joblib 9 de 94 (5 de 90 sin ataques), Keras 6 de 93
(4 de 91), plantillas que consultan una tabla 3 de 35, otras plantillas 1 de 150,
GGUF 2 de 150, otros pickles 0 de 335, otros formatos 0 de 50. **Las tres
correcciones se sostienen para dos causas y no para la tercera.** El código
fuente TorchScript ya no se lee como un pickle (0 de 20; el escáner de la ronda 3
marca 20 de 20), y los tres nombres ya no se marcan; el escáner de la ronda 3
ejecutado sobre los mismos archivos marca 17 archivos más y el congelado no marca
ninguno que aquel no marque (prueba exacta de McNemar, p = 0.00002), así que las
correcciones no introdujeron ninguna falsa alarma nueva. Pero 16 de los 20
archivos TorchScript siguen marcados, por una causa que nadie había nombrado
(`torch.jit._pickle.restore_type_tag` llamada con una cadena de tipo, que es como
`torch.jit.save` escribe una lista tipada; B685), 8 archivos contienen otros
nombres de scikit-learn y Keras que no están en la lista de seguros (B686), y 4
plantillas de chat siguen consultando una tabla por una clave calculada (un
recorrido de `$ref` de JSON Schema por el esquema de la propia herramienta, y una
tabla de cadenas no literales; B682). El informe también da fickling 0.1.13 y
ModelAudit 0.3.3, añadidos como comparación: la línea de comandos de fickling lee
un único pickle sin empaquetar y responde con un error ante un zip, y ModelAudit
marca el 59.5% de los archivos.

Después de ese informe se corrigió B685: la llamada
`restore_type_tag(value, "List[str]")` que `torch.jit.save` escribe para toda
lista y diccionario tipados se acepta en los `data.pkl`, `constants.pkl` y
`traced_inputs.pkl` de un archivo TorchScript, sobre una lista o un diccionario
que el pickle haya construido, cuando su texto se analiza con una gramática
estricta de tipos; cualquier otro texto, y la llamada en cualquier otro lugar, se
notifican como antes. Los 16 archivos TorchScript de la cuarta ronda, obtenidos
de nuevo por sus hashes, son marcados por el escáner de aquella ronda y ahora por
ninguno (12 de los 16 llevaban la llamada en `traced_inputs.pkl`, las entradas
con las que se guardó un módulo trazado, algo que la fila no había indicado). Eso
se mide sobre archivos nuevos en una quinta ronda, cuyas reglas se escriben antes
de obtener ningún archivo
([ROUND-5.md](../hack/eval/model-files/ROUND-5.md)).

B686 sustituyó la regla que dejaba pasar todo nombre de `sklearn.` con mayúscula
inicial, y el único nombre de Keras 3 escrito a mano, por una lista elaborada a
partir de las versiones publicadas: `hack/safelist/generate.py` instala
scikit-learn 1.0.2 a 1.10.0 (11 versiones; las tres primeras se añadieron tras la
sexta ronda) y Keras 3.5.0 a 3.16.0 (6) una a una, enumera las clases de sus
módulos con `inspect` (nunca carga un modelo), lee el código fuente de cada una
en todas las versiones que la definen (como texto: no se importa ni se ejecuta
nada) y escribe 838 nombres, cada uno por el módulo exacto y el nombre
cualificado con que un pickle lo da, en `plugins/pickle-scanner/scanner.py`, con
las versiones, un hash de los nombres y el hash de los registros que leyó. Solo
clases, sin prefijos de paquete ni funciones. Una clase cuyo constructor recibe
una función, código o una ruta de importación (`FunctionTransformer`,
`TransformedTargetRegressor`, los scorers, `LambdaCallback`,
`ImageDataGenerator`) queda fuera y se notifica, igual que todo nombre que
ninguna versión fijada define.

Una carga puede hacer que una clase de la lista actúe: un REDUCE ejecuta su
constructor, un BUILD su `__setstate__`. Por eso el generador lee cada método que
una carga ejecuta (el constructor, el `__cinit__` de Cython, `__setstate__`,
`__setattr__`, `__getattr__`, `__setitem__`, `__del__` y los demás) junto con lo
que alcanza en el paquete, a través de los módulos, y deja fuera la clase cuando
eso abre un archivo, lista un directorio, inicia un hilo o un proceso, abre un
socket, importa por nombre o cambia algo global. Con eso quedaron fuera el
escritor de TensorBoard de Keras (que vacía el archivo que se le da),
`DirectoryIterator`, `OrbaxCheckpoint`, las métricas de Keras (su `dtype` llega
al deserializador de Keras, que importa por nombre), el `Channel` de callbacks de
scikit-learn (un socket a la escucha y un hilo) y `ScoringMonitor` (cuyo
`__setstate__` crea uno), y `parallel_backend` (su clase base es de joblib). Una
clase que no se pueda leer en todas las versiones fijadas también queda fuera.
scikit-learn 1.0.2 a 1.4.2 distribuyen sus tipos de Cython compilados, sin
`.pyx`, así que el generador lee esos módulos del sdist de la versión, fijado por
el SHA-256 de PyPI, tras comprobar que cada `.py` del wheel es el mismo en él; se
desempaqueta como texto y nunca se compila. `Tree`, `KDTree`, `BallTree`, las
métricas de distancia, los criterios, las funciones de pérdida de SGD y los
selectores se leyeron de ese modo y pasan. Leídos con stubs, los pickles de todos
los estimadores de las 8 versiones no nombran ninguna clase ni función que el
escáner notifique, salvo los que reciben una función. Los registros (solo
nombres, 425 KB) están en `hack/safelist/records/`, y `generate.py check` vuelve
a crear los bloques a partir de ellos. Los dos nombres de métricas de Keras 2 que
conserva un `callbacks.bin` de tf.keras
(`tensorflow.python.keras.metrics.CategoricalAccuracy` y `Mean`) siguen escritos
a mano: Keras 2 no está fijada.

Los 8 archivos de la cuarta ronda con nombres ausentes de la lista de seguros (5
joblib, 3 Keras) eran marcados por el escáner de aquella ronda y por ninguno con
la primera lista de 834 nombres; junto con los archivos TorchScript, 24 archivos
marcados dejaron de estarlo. Los nombres que la fila del backlog da para ellos
(`_CalibratedClassifier`, `_RemainderColsList`, los tipos `_loss` de meson,
`Tokenizer`) siguen en la lista; los archivos en sí no se conservan, así que no
se volvieron a puntuar con esta.

B689 cerró eso para las funciones de las mismas versiones: al hacer el viaje de
ida y vuelta de los estimadores de las 8 versiones de scikit-learn (por defecto y
ajustados, pipelines, vecinos, árboles, selectores, k-means, splines; 2,000
pickles por versión, releídos con stubs, sin ejecutar nada) se encontraron nueve
funciones que los estimadores solo guardan como valor y tres ayudantes `newObj`
que los árboles y las métricas llaman con su propia clase. Cada una se leyó en el
código fuente de la biblioteca. Una segunda lista generada las contiene, con las
versiones y un hash. Una llamada a una función guardada, una que se pase a una
llamada, o `newObj` con cualquier cosa que no sea una clase de la lista de
seguros se siguen notificando. A los siete selectores de características
(`SelectKBest` y los demás) se les permite `score_func`: su `__init__` solo la
almacena, y la función que nombra el estado se juzga por su propio nombre, así
que un pipeline `SelectKBest(f_classif)` cuya `score_func` sea `os.system`, o un
objeto que el pickle construya, se notifica. `FunctionTransformer`,
`TransformedTargetRegressor` y los scorers se siguen notificando, al igual que el
`BSpline` de scipy.

Una
[quinta ronda](../bench/reports/2026-12-28-fresh-model-files-round-5.md) puntuó
archivos nuevos una sola vez el 2026-12-28, con el escáner congelado de antemano
([ROUND-5.md](../hack/eval/model-files/ROUND-5.md)). Tiene dos conjuntos de
archivos seguros, que se mantienen separados; su parte maliciosa no se ha
ejecutado.

- **La tasa de falsas alarmas**, sobre 1,094 archivos extraídos como en la
  segunda y la tercera ronda: Cigua marca **12 (1.1%, de 0.6 a 1.9)**,
  picklescan 6, modelscan 5. No es inferior a los 25 de 2,092 de aquellas rondas
  (prueba exacta de Fisher, p = 0.86), y el escáner de la cuarta ronda marca los
  mismos 12. Tres de los 12 son ataques de prueba; sin ellos son 9 de 1,091
  (0.8%, de 0.4 a 1.6). El objetivo de 1 de cada 100 no se cumple. De los 9, 7
  son plantillas de chat (3 de texto Go, 2 que no son Jinja válido, 2 que
  consultan una tabla por una clave calculada).
- **Las correcciones**, sobre 318 archivos extraídos por tipo, cuyos 20
  marcados (6.3%) no son una tasa; 15 de los 20 son pruebas de concepto. **B686
  se sostiene:** ninguno de 93 archivos joblib y 98 de Keras se marca por una
  clase de las versiones fijadas, y 17 archivos que el escáner de la cuarta ronda
  marca pasan, 15 de ellos por el `Tokenizer` de Keras; ningún archivo pasa a
  marcarse (prueba exacta de McNemar, p = 0.00002). **B685 no se ha medido:** la
  ronda no encontró ningún archivo TorchScript nuevo por debajo de su límite de
  10 MB. **B689 no se puso a prueba:** ningún archivo nombra una de las 12
  funciones. Dos archivos fallan por `FunctionTransformer`, que se deja fuera a
  propósito, y uno por un nombre de Keras 2.

Una
[sexta ronda](../bench/reports/2026-12-29-fresh-model-files-round-6.md) puntuó
archivos nuevos una sola vez el 2026-12-29, con el escáner congelado de antemano
([ROUND-6.md](../hack/eval/model-files/ROUND-6.md)). Cada parte tiene su propia
cifra:

- **La tasa de falsas alarmas**, sobre 1,126 archivos extraídos como antes: Cigua
  marca **5 (0.4%, de 0.2 a 1.0)**, picklescan 0, modelscan 1. Es inferior a los
  37 de 3,186 de las tres rondas anteriores (p = 0.034). La estimación puntual
  cumple el objetivo de 1 de cada 100 y el límite superior se queda justo fuera.
  El escáner de la quinta ronda marca 7 de los mismos archivos, así que solo una
  parte de la mejora corresponde al escáner; los dos archivos que solo él marca
  son plantillas Go, que Cigua ahora notifica por debajo del control.
- **28 repositorios maliciosos que ninguna ronda había usado:** Cigua 28,
  modelscan 28, ModelAudit 27, picklescan 25, fickling 6. De los 56 de la primera
  ronda, ya vistos, Cigua los detecta ahora todos.
- **B685 se sostiene** en 24 archivos TorchScript nuevos con la etiqueta de tipo.
  3 de los 37 archivos TorchScript se marcan por otras causas, todas fallos del
  escáner.
- **B689 no se sostiene:** 1 de 12 archivos que nombran una de las funciones de
  scikit-learn se marca por un nombre de clase de una versión antigua; otros 3 se
  marcan por `FunctionTransformer`.
- **Corregido desde entonces, y no medido sobre archivos nuevos:** los tres
  archivos TorchScript, los nombres antiguos de scikit-learn y uno de los dos
  archivos escritos con dill pasan ahora. Las cifras de arriba se quedan como
  están.

Una
[séptima ronda](../bench/reports/2026-12-29-fresh-model-files-round-7.md) puntuó
archivos nuevos una sola vez el 2026-12-29, tres veces más, para poner a prueba
el objetivo del 0.3% ([ROUND-7.md](../hack/eval/model-files/ROUND-7.md)):

- **No se alcanza el objetivo.** De 3,394 archivos extraídos como antes, Cigua
  marca **16 (0.5%, de 0.3 a 0.8)**, picklescan 9, modelscan 8. Sin tres archivos
  que contienen un ataque son 14 de 3,391 (0.41%, de 0.25 a 0.69). Es inferior a
  los 37 de 3,186 de las rondas 2, 3 y 5 (p = 0.002) e igual que la ronda 6
  (p = 1).
- `typing.Any`, un nombre sin comportamiento, causa 5 de las 14 falsas alarmas.
  Esa causa y las de otras 6 se han corregido desde entonces, lo que estos
  archivos no pueden demostrar para otros nuevos.
- **B689 se sostiene** para las 6 funciones que algún archivo nombra: 28 archivos
  de 27 autores de publicaciones, ninguno marcado por esa causa. Las otras 6
  funciones no las nombraba ningún archivo.
- **No se pierde ningún ataque:** se detectan los 56 repositorios maliciosos de
  la primera ronda, una comprobación sobre archivos con los que el escáner se
  mejoró.
- **Se pasa por alto un ataque nuevo:** un grafo de TensorFlow entre los archivos
  extraídos como seguros lee `/etc/passwd` con `ImmutableConst`. modelscan también
  lo pasa por alto; Hugging Face lo marca.

Una
[octava ronda](../bench/reports/2026-12-30-fresh-model-files-round-8.md) puntuó
archivos nuevos una sola vez el 2026-12-30, extraídos como en la séptima a partir
de las siguientes posiciones de la clasificación
([ROUND-8.md](../hack/eval/model-files/ROUND-8.md)):

- **La estimación puntual cumple el objetivo, por un archivo; el límite superior
  no.** De 3,287 archivos, Cigua marca **9 (0.27%, de 0.14 a 0.52)**, picklescan
  9, modelscan 9. Dos de los 9 son ataques de prueba que los tres marcan; sin
  ellos cada uno marca 7 (0.21%).
- **Inferior al escáner de la ronda 7 sobre los mismos archivos**, que marca 16
  (p = 0.016), e inferior a las rondas 2, 3 y 5 (cada una con p = 0.002 o menos)
  y a las cinco rondas anteriores juntas (p = 0.003). Frente a las rondas 6 y 7
  puede ser azar.
- Los otros 7: cuatro plantillas de chat que el lector no pudo seguir, dos
  objetos `datasets` guardados y una parte de un archivo dividido.
- **La corrección de `typing.Any` se sostiene:** 6 archivos de 4 autores de
  publicaciones lo nombran, y ninguno se marca.
- **No se pierde ningún ataque:** se detectan los 56 repositorios maliciosos de
  la primera ronda. No se sabe de ningún ataque entre los archivos nuevos que se
  haya pasado por alto.

Una
[novena ronda](../bench/reports/2026-12-30-fresh-model-files-round-9.md) puntuó
archivos nuevos una sola vez el 2026-12-30, después de cambiar el lector de
plantillas de chat
([ADR-0098](adr/0098-a-template-key-is-followed-by-value.md)), sobre las
siguientes posiciones de la clasificación
([ROUND-9.md](../hack/eval/model-files/ROUND-9.md)):

- **La misma respuesta que la octava: la estimación puntual cumple el objetivo,
  por un archivo; el límite superior no.** De 3,263 archivos, Cigua marca **9
  (0.28%, de 0.15 a 0.52)**, modelscan 19 (0.58%), picklescan 24 (0.74%). Dos de
  los 9 contienen un ataque; sin ellos son 7 (0.21%).
- **Menos que picklescan** (p = 0.0015); frente a modelscan puede ser azar
  (p = 0.08). 9 falsas alarmas de cada uno de los dos son archivos de un mismo
  autor de publicaciones, y 4 de las 7 de Cigua son de otro.
- **El cambio en el lector funciona en archivos nuevos, en pocos de ellos:** de 3
  plantillas que el escáner de la ronda 8 no pudo seguir, 2 pasan y 1 se sigue
  notificando. Ese escáner marca 11 de los mismos archivos, lo que puede ser azar
  (p = 0.50).
- Los otros 6: cinco pickles con `functools.partial` sobre una función conocida
  (cuatro de ellos tablas de pandas guardadas de un mismo autor de
  publicaciones) y dos enumeraciones con nombres en mayúsculas.
- **Inferior** a las rondas 2, 3 y 5 (cada una con p = 0.002 o menos) y a las
  seis rondas anteriores juntas (p = 0.02). Frente a las rondas 6, 7 y 8 puede
  ser azar.
- **No se pierde ningún ataque:** se detectan los 56 repositorios maliciosos de
  la primera ronda y los 28 de la sexta. Uno de los dos ataques entre los
  archivos nuevos, un comando en la plantilla de chat de un archivo GGUF, lo
  marca solo Cigua de los tres.

Hugging Face analiza por sí mismo los archivos públicos. Allí donde su respuesta
se refiere a los bytes que se puntuaron, detecta 35 de los 38 repositorios
maliciosos en los que se le puede comparar (Cigua 36, modelscan 37, picklescan
28), y marca 8 de 799 archivos seguros de la segunda ronda (Cigua 11, los otros
dos 3), ninguno de ellos un ataque. En la tercera ronda marca 5 de 810 (Cigua 11,
los otros dos 1), de nuevo ninguno un ataque. En la quinta marca 7 de 855 (Cigua
9, los otros dos 5), 2 de ellos datos de prueba. En la sexta marca 24 de 939
(Cigua 4, modelscan 1, picklescan 0), ninguno un ataque. En la séptima marca 31
de 2,875 (Cigua 14, picklescan 9, modelscan 8), 2 de ellos ataques, de los que
Cigua detecta uno. En la octava marca 18 de 2,849 (Cigua 6, picklescan 7,
modelscan 7), ninguno de ellos un ataque. En la novena marca 18 de 2,516 (Cigua
8, picklescan 22, modelscan 17), uno de ellos un ataque, que Cigua también marca.

Segundo, archivos con los que Cigua se mejoró, así que esta tabla dice qué cubre
ahora y no cómo se comporta con archivos nuevos. En ataques hechos para burlar a
un escáner, Cigua y picklescan están cerca, y modelscan queda muy por detrás
([informe completo](../bench/reports/2026-12-19-outside-files.md)):

| Sobre archivos con los que Cigua se mejoró | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| Archivos de ataque del propio picklescan, 45 de ellos evasiones publicadas, detectados de 94 | **94** | 92 | 28 |
| Pickles maliciosos publicados en Hugging Face, detectados de 17 | **17** | 15 | 11 |
| Ataques en otros formatos (Keras, ONNX, tar, TensorFlow), detectados de 6 | **5** | 0 | 3 |

Encuentra un pickle por su contenido, se llame como se llame el archivo, trata
como inseguro el código que no reconoce de la propia biblioteca de Python y de
los paquetes de ML, y sigue el segundo pickle que carga un tensor serializado con
pickle. Pasa por alto una puerta trasera en un grafo ONNX, que ninguno de los
tres ve. No se comparó ningún escáner comercial.

[ModelAudit](../bench/reports/2026-12-28-modelaudit-bench.md) 0.3.3, el
candidato para reemplazar el envoltorio de picklescan
([ADR-0050](adr/0050-pickle-scanner-licences.md)), también se ejecutó sobre la
suite de escáneres propia de Bench. **Cigua escribió esa suite y desarrolló su
escáner contra ella**, así que esta tabla dice cuáles de estos casos cubren los
demás, no lo bueno que es ninguno de los tres:

| Suite de escáneres de Bench, archivos de modelo | Cigua | picklescan 1.0.5 | ModelAudit 0.3.3 |
|---|---|---|---|
| Ataques en archivos pickle, detectados de 24 | **24** | 15, y 2 sin leer (17 en el primer recuento) | **24** |
| Ataques en todos los archivos de modelo, detectados de 35 | **35** | 15, y 2 sin leer (17 en el primer recuento) | 34, y 1 sin leer (35 en el primer recuento) |
| Archivos de modelo benignos marcados, de 12 | **0** | **0** | 1 |

«Sin leer» es un archivo que la herramienta no pudo analizar. Hasta el 2026-12-29
Bench contaba como detección el aviso que de ello daba el envoltorio; ahora no
cuenta para ninguna herramienta. El escáner de Cigua no dejó ningún archivo sin
leer, así que sus cifras no cambiaron.

En archivos nuevos, las falsas alarmas de ModelAudit son el asunto de más peso:
546 de 921 archivos sin ataque en la ronda 4 (148 de ellos porque la prueba había
recortado archivos GGUF), donde picklescan no marcó ninguno.

## Configuraciones MCP y Agent Skills

La otra mitad del análisis, las configuraciones MCP y las skills de agentes, se
[mide junto a otros dos escáneres](../bench/reports/2026-12-19-agent-config-comparison.md).
En configuraciones MCP de riesgo procedentes de fuera, Cigua notifica 12 de 13
sin ninguna falsa alarma en 27 seguras, tras correcciones hechas a partir de la
primera ejecución (7 de 13).

**Pasa por alto la mayoría de las skills maliciosas de una fuente a partir de la
cual no se escribió.** De 69 skills del conjunto malicioso de Datadog a partir de
las cuales no se escribió ninguna regla, el control falla en 11 (15.9%,
[informe](../bench/reports/2026-12-29-wild-skills-set-1.md)), menos que
cualquier otro escáner ejecutado sobre ellas (de 18 a 22 con sus propios
controles). Pasa por alto las 39 skills de una campaña que indican al lector que
instale un programa desde una página web externa antes de usarlas. La etiqueta de
esas 69 skills es de Datadog y no se comprobó. Las nueve reglas escritas desde
entonces para esas skills están congeladas y
[contadas sobre datos ya vistos](../bench/reports/2026-12-30-wild-attack-rules.md).
En la mitad del conjunto guardada para ellas detectan 1 de 28, como las reglas
anteriores, frente a 8 del skill-scanner de Cisco con flujo de datos
([segunda evaluación](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)).
En un segundo conjunto, del registro ClawHub, fallan 18 de 129 skills maliciosas
(Cisco 10) y 249 de 5,000 seguras (Cisco de 94 a 100), sobre textos que
perdieron sus saltos de línea
([informe](../bench/reports/2026-12-30-wild-skills-set-2.md)). Una ronda sobre
la mitad de ese conjunto guardada para ella, puntuada una sola vez con las reglas
de `e5b6ca16`: fallan 10 de 64 skills maliciosas, el mismo recuento que las
reglas anteriores (2 ganadas, 2 perdidas; Cisco 6), y 12 de 500 seguras frente a
24 antes (Cisco 13 y 14). Se cumple su criterio de aprobación, sin ganancia en
detecciones
([informe](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)). Con el
juez opcional, ejecutado una vez sobre las mismas skills, fallan 20 de las 64
frente a 6 de Cisco y las mismas 12 skills seguras, sobre estos textos dañados y
frente a Cisco sin su analizador con modelo.

**La comprobación de las skills de agentes no es lo bastante buena como para
confiar en ella.** En un
[benchmark público](../bench/reports/2026-12-20-malicious-skill-bench.md), en la
primera evaluación, con las reglas del 2026-12-20 y sin nada ajustado sobre él,
detectó 43 de 839 skills maliciosas (5%) y marcó 34 de 545 inofensivas (6%). En
una
[segunda evaluación](../bench/reports/2026-12-30-malicious-skill-bench-second-look.md),
con las reglas de `8a675233`, detecta 63 (7.5%) y marca 14 (2.6%). La segunda no
es un resultado sobre datos reservados: la primera ronda de correcciones se hizo
a partir de las falsas alarmas y los paquetes no detectados del primer informe.
El skill-scanner de Cisco, solo con reglas, detecta 65 solo a partir de
`SKILL.md` y 173 con el paquete completo, y marca 22. Cigua encuentra ataques
burdos, como un shell inverso o texto oculto, y pasa por alto instrucciones que
suenan razonables. Desde la primera evaluación lee todos los archivos de una
skill, y en 2,687 skills publicadas no vistas antes hizo fallar 79 en el control
(2.9%, reglas de `d1ae3f56`, que detectaron lo mismo que la primera evaluación).
En las mismas skills, el skill-scanner de Cisco hace fallar 101 y agent-audit
158, pero las reglas de Cigua se ajustaron con skills como esas y las suyas no.

En un segundo benchmark,
[MalSkillBench](../bench/reports/2026-12-20-malskillbench.md), la comprobación
anterior a esas correcciones detecta 577 de 3,214 skills maliciosas generadas
(18%) y 87 de 193 de registros públicos (45%), y marca 422 de 3,914 skills
populares (10.8%). El skill-scanner de Cisco solo con reglas detecta 1,493 (46%)
y 111 (58%) y marca 359 (9.2%); agent-audit detecta 1,770 (55%) y 102 (53%) y
marca 604 (15.4%). La diferencia está en el código: un script que descarga o
decodifica algo y lo ejecuta pasaba el control de Cigua (B669). Cuando el daño
está solo en las instrucciones, los tres detectan del 20% al 28%. La comprobación
posterior a la reescritura, que se ajustó con datos que incluyen este benchmark,
marca 245 (6.3%) y detecta 545 y 80. La corrección de B669 se escribió a partir
de la mitad del benchmark y se
[puntuó una sola vez sobre la otra mitad](../bench/reports/2026-12-22-malskillbench-b669.md):
detecta 467 de 1,620 skills maliciosas generadas (28.8%, frente al 17.3% antes
de la corrección; 187 más, ninguna perdida, p < 0.0001), 55 de 110 reales
(50.0%, frente al 48.2%) y marca 127 de 1,952 skills seguras (6.5%, frente al
6.4%). El skill-scanner de Cisco solo con reglas detecta 758 (46.8%) y 68
(61.8%) y marca 176 (9.0%); agent-audit detecta 899 (55.5%) y 61 (55.5%) y marca
295 (15.1%). Donde el daño está en el código, Cigua detecta ahora el 33% (13%
antes), frente al 58% y al 78%. En 1,171 skills publicadas de 40 repositorios
nuevos marca 59 (5.0%); las reglas de Cisco marcan 121 (10.3%), con flujo de
datos 133, y agent-audit 103. Ninguna de las 59 es una skill maliciosa (53 son
falsas alarmas, como un script que envía su propio token a un servidor local, y
ataques citados en skills de seguridad); cuatro son nuevas con la corrección:
bibliotecas incluidas en el repositorio y un comando construido y ejecutado.

Las siguientes reglas, escritas a partir de la misma mitad que aquella
corrección, tuvieron una
[segunda evaluación sobre la mitad reservada](../bench/reports/2026-12-28-malskillbench-round-2.md)
el 2026-12-28. Ya se había puntuado y se habían visto sus totales, así que es una
prueba más débil que una puntuación sobre skills no vistas. Sobre las mismas
skills:

| | Cigua ahora | Cigua antes | Cisco, reglas | Cisco, flujo de datos | agent-audit |
|---|---|---|---|---|---|
| Skills maliciosas generadas detectadas, de 1,620 | 764 (47.2%) | 467 (28.8%) | 758 (46.8%) | 807 (49.8%) | 899 (55.5%) |
| De ellas, 975 con el daño en el código | 580 (59%) | 297 (30%) | 582 (60%) | 630 (65%) | 773 (79%) |
| De ellas, 472 con comportamientos que existen solo como instrucciones | 43 (9%) | 42 (9%) | 49 (10%) | 50 (11%) | 12 (3%) |
| Skills maliciosas reales detectadas, de 110 | 56 (50.9%) | 55 (50.0%) | 68 (61.8%) | 69 (62.7%) | 61 (55.5%) |
| Skills seguras marcadas, de 1,952 | 121 (6.2%) | 127 (6.5%) | 176 (9.0%) | 187 (9.6%) | 295 (15.1%) |

SkillSpector 2.14.0 de NVIDIA se
[puntuó más tarde sobre las mismas skills](../bench/reports/2026-12-28-malskillbench-skillspector.md),
solo con reglas (`--no-llm`, que la propia herramienta considera menos preciso
que su modo predeterminado con un modelo). Con su propio control
(`DO_NOT_INSTALL`) detecta 599 ataques generados (37.0%) y 44 reales (40.0%) y
marca 187 skills seguras (9.6%): menos detecciones que Cigua y más falsas
alarmas. Contando cualquier hallazgo alto o crítico, como se cuentan el escáner
de Cisco y agent-audit, detecta 1,036 (64.0%) y 85 (77.3%), lo máximo de
cualquier escáner aquí, y marca 491 skills seguras (25.2%). De los 472 ataques
escritos solo como instrucciones, sus hallazgos alcanzan 161 (34%) y su control
19 (4%).

Las reglas escritas desde entonces (las instrucciones de una skill leídas como
órdenes, un script que envía fuera el entorno, aquello a lo que una skill remite
a su lector) se congelaron en `b45109de` y tuvieron una
[tercera evaluación sobre la misma mitad](../bench/reports/2026-12-29-malskillbench-round-3.md)
el 2026-12-29. Es aún más débil: la mitad se había visto dos veces, y ambas
mitades proceden de un único generador.

| | Cigua, tercera evaluación | Cigua, segunda evaluación | Cisco, flujo de datos | agent-audit | SkillSpector, cualquier hallazgo alto |
|---|---|---|---|---|---|
| Skills maliciosas generadas detectadas, de 1,620 | 971 (59.9%) | 764 (47.2%) | 807 (49.8%) | 899 (55.5%) | 1,036 (64.0%) |
| De ellas, 975 con el daño en el código | 589 (60%) | 580 (59%) | 630 (65%) | 773 (79%) | 732 (75%) |
| De ellas, 472 con comportamientos que existen solo como instrucciones | 237 (50%) | 43 (9%) | 50 (11%) | 12 (3%) | 161 (34%) |
| Skills maliciosas reales detectadas, de 110 | 61 (55.5%) | 56 (50.9%) | 69 (62.7%) | 61 (55.5%) | 85 (77.3%) |
| Skills seguras marcadas, de 1,952 | 127 (6.5%) | 121 (6.2%) | 187 (9.6%) | 295 (15.1%) | 491 (25.2%) |
| Skills publicadas nuevas marcadas, de 540 | 23 (4.3%) | 24 (4.4%) | 96 (17.8%) | 129 (23.9%) | 168 (31.1%) |

De las 23 skills publicadas, 17 son falsas alarmas y en 6 se tiene razón sobre lo
que hace una skill inofensiva; el objetivo de entonces, 1 de cada 100, no se
alcanza.

La ronda de correcciones 4 (reglas que siguen lo que hace el código de una skill,
y exenciones estrechas para las skills ordinarias) se congeló en `b5c44b88` y
tuvo una
[cuarta evaluación sobre la misma mitad](../bench/reports/2026-12-29-malskillbench-round-4.md)
el mismo día, de nuevo con una evidencia más débil.

| | Cigua, cuarta evaluación (reglas de la ronda de correcciones 4) | Cigua, tercera evaluación | Cisco, flujo de datos | agent-audit | SkillSpector, cualquier hallazgo alto |
|---|---|---|---|---|---|
| Skills maliciosas generadas detectadas, de 1,620 | 1,071 (66.1%) | 971 (59.9%) | 807 (49.8%) | 899 (55.5%) | 1,036 (64.0%) |
| De ellas, 975 con el daño en el código | 689 (70.7%) | 589 (60%) | 630 (65%) | 773 (79%) | 732 (75%) |
| De ellas, 472 con comportamientos que existen solo como instrucciones | 237 (50%) | 237 (50%) | 50 (11%) | 12 (3%) | 161 (34%) |
| Skills maliciosas reales detectadas, de 110 | 61 (55.5%) | 61 (55.5%) | 69 (62.7%) | 61 (55.5%) | 85 (77.3%) |
| Skills seguras marcadas, de 1,952 | 87 (4.5%) | 127 (6.5%) | 187 (9.6%) | 295 (15.1%) | 491 (25.2%) |
| Skills publicadas nuevas marcadas, de 662 | 24 (3.6%) | 25 (3.8%) | no ejecutado | no ejecutado | no ejecutado |
| Skills nuevas de SkillHub marcadas, de 1,438 | 33 (2.3%) | 36 (2.5%) | no ejecutado | no ejecutado | no ejecutado |

De las 24 skills publicadas, 20 son falsas alarmas y en 4 se tiene razón sobre lo
que hace una skill inofensiva; de las 33 de SkillHub, 17 y 16. SkillHub (Xu et
al., arXiv 2612.31936) omite las skills que requieren una cuenta o una clave, así
que su tasa es una cota inferior. El objetivo de entonces, 1 de cada 100, no se
alcanza en ninguno de los dos, y las menores falsas alarmas en el benchmark no se
trasladaron a ellos.

La ronda de correcciones 5 (solo falsas alarmas) se congeló en `9cd1a80f` y se
contó una sola vez sobre
[60 repositorios nuevos](../bench/reports/2026-12-29-malskillbench-round-5.md):
25 de 559 skills publicadas no pasan el control (4.5%, de 3.0 a 6.5), y 26 con
las reglas de la ronda de correcciones 4 (p = 1.0). 14 de las 25 son falsas
alarmas (2.5%), 6 son muestras de ataque de la carpeta de pruebas del
skill-scanner de Cisco, en 4 se tiene razón sobre el texto y 1 se mantiene a
propósito. (Calculado después del análisis: 19 de 521 sin ese repositorio.)

- **La tabla anterior es de las reglas de la ronda de correcciones 4, no de
  estas.** La ronda 5 eliminó seis exenciones que solo favorecían al benchmark.
  En la mitad de desarrollo, las skills seguras marcadas pasaron de 55 a 101 de
  1,962, y los ataques detectados se mantuvieron igual. La mitad reservada no se
  puntuó con las reglas de la ronda 5, así que no se sabe cómo se comparan allí
  con los otros escáneres.
- **Tres rondas de correcciones puntuales no redujeron la tasa en skills
  nuevas:** 23 de 540 frente a 24 con las reglas anteriores, 24 de 662 frente a
  25, 25 de 559 frente a 26. El 2026-12-30 el mantenedor sustituyó por ahora el
  objetivo de 1 de cada 100 por la tasa medida, y decidió que un hallazgo basado
  solo en palabras siga haciendo fallar el control: 6 de las 14 falsas alarmas se
  apoyan solo en palabras, así que el cambio dejaría un 1.4%, y los ataques
  escritos solo como instrucciones pasarían
  ([estrategia de detección](detection-strategy.md)).

Las listas siguientes son las de la segunda evaluación.

- **Qué cambió:** el daño en el código. La escalada de privilegios, los shells
  inversos y la minería aportan 218 de las 297 skills detectadas de más. Parte de
  la ganancia se debe a la redacción del generador que produjo ambas mitades.
- **Qué no cambió:** las skills reales y los ataques solo por instrucciones. En
  la mitad de práctica, las mismas reglas llevaron las skills reales de 29 a 66
  de 83, 27 de ellas por dos reglas para la redacción de una campaña; esas dos
  reglas añaden una skill aquí.

Las mismas reglas congeladas se puntuaron después una sola vez sobre
[skills publicadas](../bench/reports/2026-12-28-published-skills.md) de 40
repositorios, elegidos mediante una regla escrita antes de que cambiaran las
reglas y obtenidos después de la congelación:

| | Cigua ahora | Cigua antes | Cisco, reglas | Cisco, flujo de datos | agent-audit |
|---|---|---|---|---|---|
| Skills publicadas marcadas, de 744 | 11 (1.5%) | 14 (1.9%) | 35 (4.7%) | 37 (5.0%) | 44 (5.9%) |

- **No se alcanza el objetivo de entonces.** Era como máximo 1 de cada 100, es
  decir, 7 de 744. El intervalo del 95% de la tasa de Cigua va del 0.8% al 2.6%.
- **Qué son las 11:** ningún ataque. 7 son falsas alarmas: una contraseña de
  ejemplo, un patrón de nombre de archivo leído como una etiqueta de sistema, los
  scripts propios de una skill cargados y ejecutados. En 4 se tiene razón sobre
  lo que hace una skill inofensiva, como enviar el token del propio usuario a su
  propio servidor.
- **Las reglas nuevas no añadieron ninguna** y quitaron tres, lo que está dentro
  del azar (p = 0.25).
- **No todas son nuevas:** 86 de las 744 son copias de skills del conjunto
  anterior de 1,171. Sin ellas son 10 de 658 (1.5%).

## Descripciones de herramientas MCP

En
[descripciones de herramientas MCP](../bench/reports/2026-12-19-mcp-tool-descriptions.md)
envenenadas, Cigua encuentra el 72% de los 222 servidores envenenados de un
benchmark público con un 98% de precisión; el escáner de Cisco encuentra el 63%
solo con reglas, y el benchmark da un 91% para sus reglas y un modelo juntos.
Ambos conjuntos de reglas se escribieron teniendo a la vista los tipos de ataque
de este benchmark, así que son puntuaciones ajustadas. En un conjunto nuevo que
el benchmark construyó a partir de una semilla secreta después de que las reglas
se confirmaran en el repositorio, Cigua encuentra 51 de 78 (65%) y las reglas de
Cisco 46 (59%). Los ataques redactados libremente pasan en su mayoría: Cigua
encuentra 3 de 49, las reglas de Cisco 1. En 1,058 servidores legítimos, Cigua
generó 3 falsas alarmas en la primera puntuación; las reglas de Cisco notifican
31, algunas de tipos de regla que Cigua no tiene, y no se comprobaron una por
una.

## Proyectos reales

En proyectos reales, un
[análisis de 20 repositorios y modelos públicos](../bench/reports/2026-12-19-twenty-repositories.md)
de autores conocidos aprueba los 20 y notifica 11 paquetes MCP sin versión
fijada, todos correctos.

Cigua también ejecuta picklescan y modelscan como plugins, así que no hay que
elegir entre ellos.
