<!-- translated from docs/guides/README.md at 803c050c552771267a650410064e4bd67a0b632b -->
# Guías de Cigua

Guías paso a paso para quienes usan Cigua para proteger aplicaciones y agentes de
IA, e instrucciones prácticas para quienes lo modifican. Cada guía cubre una
tarea, de principio a fin, en su propia máquina.

¿Es nuevo en Cigua? Empiece por [Primeros pasos](01-getting-started.es.md). Las
guías siguientes son independientes, así que puede ir directamente a la que
necesite:

- **Publica una aplicación LLM:** guías 3, 5 y 13.
- **Construye agentes o herramientas MCP:** guías 4, 9, 13 y 21.
- **Se ocupa de la CI o de la cadena de suministro:** guías 2, 6, 9 y 11.
- **Gestiona un equipo de plataforma o de seguridad:** guías 6, 7, 8 y 12.
- **Quiere contribuir:** la guía 10 y después las demás [instrucciones prácticas](#how-tos-for-contributors-and-maintainers), guías 14 a 20.

### Guías para usuarios

Tareas para quienes ejecutan Cigua. La **v0.1** es el escáner y el control de CI:
guías 1 y 2. Todas las demás guías cubren una **versión preliminar**, compilada
desde el código fuente y que no forma parte de la v0.1.

| # | Guía | Usted hará | Tiempo | Estado |
|---|---|---|---|---|
| 1 | [Primeros pasos](01-getting-started.es.md) | Compilar Cigua, leer un hallazgo, comprobar la cobertura y después analizar y corregir su propio proyecto | 20 min | v0.1 |
| 2 | [Analizar un repositorio en CI](02-scan-in-ci.es.md) | Controlar pull requests según los resultados del análisis, subir SARIF y escribir su propio perfil | 20 min | v0.1 |
| 3 | [Proteger una aplicación LLM](03-protect-an-llm-app.es.md) | Poner el guard delante de un LLM y ver cómo bloquea inyecciones y censura datos personales | 15 min | Preliminar |
| 4 | [Asegurar un agente](04-secure-an-agent.es.md) | Controlar las llamadas a herramientas de un agente con una `AgentPolicy`, aprobaciones y el botón de apagado | 20 min | Preliminar |
| 5 | [Red teaming de su aplicación](05-red-team.es.md) | Atacar su propio endpoint, leer la puntuación de riesgo y controlar las regresiones | 15 min | Preliminar |
| 6 | [Inventario y postura](06-inventory-and-posture.es.md) | Encontrar los activos de IA de su código, escribir un AI-BOM y comprobar reglas de postura | 10 min | Preliminar |
| 7 | [Usar la consola web](07-console.es.md) | Abrir la consola: actuar sobre lo que requiere atención, decidir aprobaciones, revisar llamadas a herramientas, rutas y la cadena de suministro | 20 min | Preliminar |
| 8 | [Generar evidencias de cumplimiento](08-compliance-evidence.es.md) | Escribir un informe de evidencias firmado, fichas de sistema y un registro de auditoría a prueba de manipulaciones | 15 min | Preliminar |
| 9 | [Mantener al día la inteligencia de amenazas](09-keep-threat-intel-current.es.md) | Actualizar avisos, ver cómo el guard detiene instalaciones maliciosas, con typosquatting o alucinadas, ejecutar sin conexión y de forma programada | 15 min | Preliminar |
| 11 | [Firmar y verificar un modelo](11-sign-and-verify-a-model.es.md) | Firmar el directorio de un modelo, verificarlo y ver cómo un archivo modificado, añadido o eliminado, una clave no confiable y una firma falsificada fallan como CG-SC-003 | 10 min | Preliminar |
| 12 | [Buscar hallazgos y decisiones](12-search-findings-and-decisions.es.md) | Almacenar los hallazgos y decisiones de un guard y después buscarlos, explicarlos, contarlos y exportarlos con `cigua findings` y `cigua decisions` | 15 min | Preliminar |
| 13 | [Inspeccionar imágenes, documentos y audio](13-inspect-images-documents-and-audio.es.md) | Adjuntar PDF e imágenes a prompts y respuestas MCP, ver bloqueadas las instrucciones ocultas y los datos personales en archivos, y manejar partes que ningún extractor puede leer | 15 min | Preliminar |
| 21 | [Probar el control de flujo](21-try-flow-control.es.md) | Ver cómo el guard local deja pasar una llamada limpia, retiene una que eligió una página web y libera una tras una aprobación | 5 min | Preliminar |
| 22 | [Seguir un incidente desde un activo](22-follow-an-incident.md) | Agrupar una llamada retenida con el contenido del que tomó un argumento, leer por qué el incidente tiene su prioridad e ir de un activo a sus hallazgos e incidentes y volver | 10 min | Preliminar |

### Instrucciones prácticas para colaboradores y mantenedores

Tareas para quienes modifican Cigua: un plugin, el catálogo, una regla, un
proveedor, una versión. Las guías 10, 14, 16, 17 y 20 amplían una versión
preliminar.

| # | Guía | Usted hará | Tiempo |
|---|---|---|---|
| 10 | [Escribir un plugin detector](10-write-a-detector-plugin.md) | Añadir su propia detección en Python, verificarla, ejecutarla detrás del guard y medirla con Bench | 30 min |
| 14 | [Escribir un plugin detector en Go](14-write-a-go-detector-plugin.md) | Construir un detector de IBAN en su propio módulo de Go, superar `cigua plugin verify`, censurar con él detrás del guard y probarlo con tests unitarios | 30 min |
| 15 | [Añadir un id de detección](15-add-a-detection-id.md) | Añadir una entrada al catálogo, satisfacer las pruebas de mapeo del catálogo, añadir muestras de conformidad y verlo en `cigua catalog` y en la cobertura | 20 min |
| 16 | [Escribir una regla de postura](16-write-a-posture-rule.md) | Escribir una regla de postura en Rego sobre el inventario, probar sus dos lados y verla dispararse con `cigua posture` | 20 min |
| 17 | [Añadir un proveedor de LLM](17-add-an-llm-provider.md) | Encontrar los archivos, funciones y pruebas que hay que cambiar para una nueva ruta de proveedor, formato de protocolo o objetivo de red teaming | 30 min |
| 18 | [Publicar una versión](18-cut-a-release.md) | Subir las versiones, ensayar el chart, etiquetar y verificar los binarios firmados, las imágenes, el chart y el SDK como lo hacen los usuarios | 1 hora |
| 19 | [Escribir un ADR](19-write-an-adr.md) | Decidir si un cambio necesita un ADR y después numerarlo, escribirlo, indexarlo, comprobarlo y enmendarlo | 15 min |
| 20 | [Añadir un canal de alertas](20-add-an-alert-channel.md) | Añadir primero la prueba de un canal de Discord y después ver cómo un almacén en ejecución entrega una alerta a un sustituto de Discord | 30 min |

## Antes de empezar

Todas las guías se ejecutan en local. Necesita:

- Go 1.21 o posterior (la compilación descarga la toolchain fijada), `git`,
  `make` y `curl`.
- Un clon de este repositorio. Ejecute todos los comandos desde su raíz.
- Los binarios, compilados una vez:

  ```sh
  make build
  go build -o bin/cigua-guard ./cmd/cigua-guard
  go build -o bin/mockllm ./hack/mockllm
  go build -o bin/mockmcp ./hack/mockmcp
  (cd plugins/coraza-detector && go build -o ../../bin/coraza-detector .)
  ```

  `make build` basta para las guías 1, 2, 6, 8, 11 y 15 a 21; también compila `toy-detector` y `toy-extractor`, que ejecutan las guías 12 y 13. Las demás usan además:
  - `cigua-guard`, el guard del clúster, ejecutado en local (guías 3, 4, 7, 12 y
    13);
  - `mockllm` y `mockmcp`, pequeños sustitutos de una API de LLM y de un
    servidor MCP, para que no necesite claves de API (guías 3, 4, 5, 9, 10 y 14);
  - `coraza-detector`, el plugin detector de OWASP Coraza + Core Rule Set
    (guía 3).
- `jq` para las guías 3, 4, 9, 11, 12, 13, 14 y 20, y [`uv`](https://docs.astral.sh/uv/) para la guía 10.
- Para la guía 18 (una versión): permisos de mantenedor, `helm` y `cosign`. Su
  prueba ejecuta solo los pasos locales: el ensayo del chart y los datos que
  cita.

Ninguna guía necesita Docker, Kubernetes ni acceso a la red salvo que lo diga.
Los pasos que requieren un clúster están marcados como **Para ir más lejos** y
enlazan a la documentación de referencia.

## Cómo se mantienen correctas estas guías

Cada comando y cada salida de estas guías proviene de una ejecución real, y lo
mismo cada imagen. Un script de prueba por guía en
[`hack/docs/guides/`](../../hack/docs/guides/) ejecuta los mismos comandos en el
mismo orden y comprueba la salida que muestra la guía. Ejecútelos todos con:

```sh
make docs-test
```

Los ids, las horas, las rutas y los hashes difieren entre ejecuciones, y `...` o
`…` marca algo omitido o abreviado, así que su salida no coincidirá con un bloque
carácter por carácter: las pruebas comprueban las partes que no cambian.

## Actualizar o añadir una guía

Los archivos Markdown de esta carpeta son la única fuente. Los mismos archivos se
muestran en GitHub y en el sitio de documentación, así que nunca edita nada dos
veces.

Para cambiar una guía:

1. Edite `docs/guides/NN-name.md`. En el sitio, el icono del lápiz en la parte
   superior de cada página abre este archivo en GitHub.
2. Si cambió un comando o su salida, cambie el mismo paso en
   `hack/docs/guides/NN-name.sh` y ejecútelo:
   `bash hack/docs/guides/NN-name.sh`.
3. Si una imagen muestra una salida que cambió, vuelva a generarla desde la raíz
   del repositorio: `vhs hack/docs/guides/tapes/NN-name.tape`. Abra el PNG y
   revíselo antes de hacer commit. Cada tape carga el aspecto de
   `hack/demo/theme.tape` (la paleta Palm canopy,
   [guía de marca](../brand.md#recordings-and-charts)); un tape solo define su
   tamaño y velocidad de escritura.
4. Previsualice el sitio con `make docs-serve` y abra
   <http://127.0.0.1:8000>. Las páginas se recargan al guardar.

Para añadir una guía, además:

- copie la forma de una guía existente: el recuadro de Tiempo, Necesita y
  Aprenderá, pasos numerados, un bloque «Debería ver» después de cada comando y
  después Solución de problemas, Lo que ha aprendido y Siguientes pasos;
- añada un script de prueba `hack/docs/guides/NN-name.sh` que empiece con
  `source "$(dirname "$0")/lib.sh"` y termine con `pass`;
- añada la guía a su tabla de arriba y a `nav` en
  [`mkdocs.yml`](../../mkdocs.yml).

## Publicar

El sitio se compila desde `docs/` con MkDocs
([ADR-0034](../adr/0034-documentation-site.md)). No se publica a mano. En cada
pull request, el workflow `docs` compila el sitio con comprobaciones estrictas de
enlaces y ejecuta `make docs-test`. Cuando el cambio se fusiona en `main`, el
workflow publica el sitio en GitHub Pages, pero solo si ambas comprobaciones
pasan.

Para compilar el sitio en local, como lo hace la CI, ejecute `make docs-site`. La
salida va a `site/`, que git ignora.

## Referencia

Las guías muestran cómo hacer una tarea. Para saber cómo funciona cada parte y
conocer todas las opciones, consulte la documentación de referencia:
[guard en tiempo de ejecución](../runtime-guard.md) ·
[seguridad de agentes](../agent-security.md) ·
[red teaming](../red-teaming.md) ·
[inventario y postura](../inventory-posture.md) ·
[cómo se mantiene al día Cigua](../threat-intel.md) ·
[consola](../console.md) ·
[cumplimiento](../compliance.md) ·
[búsqueda](../query.md) ·
[operaciones](../operations.md).
