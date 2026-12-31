<!-- translated from docs/guides/08-compliance-evidence.md at 964debc799a5253c098e804ecc8b9774c7186d75 -->
# Generar evidencias de cumplimiento

Los auditores y los equipos de riesgos preguntan qué protege sus sistemas de IA
y cómo lo sabe. En esta guía convertirá lo que Cigua ya registra en un informe
de evidencias firmado para la EU AI Act: políticas, tarjetas de puntuación de
detectores, un AI-BOM, un registro de sistemas de IA y un registro de auditoría
que delata manipulaciones. Comprobará la firma, hará que Cigua haga fallar un
trabajo de CI cuando un control tenga una carencia, escribirá fichas de sistema
y verá cómo se detecta una manipulación.

> **Nota:** un informe de Cigua enumera **evidencias y carencias nombradas**. No
> es una certificación, una opinión de auditoría ni una declaración de
> conformidad. Un evaluador cualificado revisa las evidencias y su alcance.
> Cigua nunca dice «cumple».

> **Estado:** versión preliminar. Se compila desde el código fuente y no forma parte de la v0.1, que es el escáner y el control de CI.
>
> **Tiempo:** 15 minutos
>
> **Necesita:** un clon del repositorio y `make build` ejecutado una vez. Sin red, Docker ni clúster
>
> **Aprenderá:**
> - cómo escribir y verificar un informe de evidencias OSCAL firmado
> - cómo cerrar una carencia y controlar las carencias en CI
> - cómo detecta manipulaciones el registro de auditoría

Todos los comandos se ejecutan desde la raíz del repositorio. Escriben en un
único directorio temporal, así que defínalo una vez en su shell:

```sh
export D=/tmp/cigua-evidence
mkdir -p $D
```

## 1. Listar los marcos

```sh
./bin/cigua compliance frameworks
```

Debería ver:

```
owasp-llm-2025  OWASP Top 10 for LLM Applications                   2025                                                      10 controls
owasp-llm-2026  OWASP Top 10 for LLM Applications                   2026                                                      10 controls
owasp-agentic   OWASP Top 10 for Agentic Applications               2026                                                      8 controls
mitre-atlas     MITRE ATLAS                                         2026.11 (techniques referenced by the detection catalog)  27 controls
nist-ai-rmf     NIST AI Risk Management Framework                   AI RMF 1.0 (AI 100-1)                                     9 controls
nist-ai-600-1   NIST AI RMF Generative AI Profile                   NIST AI 600-1                                             5 controls
iso-42001       ISO/IEC 42001 AI management system (Annex A)        2023                                                      6 controls
eu-ai-act       EU Artificial Intelligence Act                      Regulation (EU) 2024/1689                                 11 controls
soc2            SOC 2 Trust Services Criteria (AI-relevant subset)  2017 (revised points of focus 2022)                       6 controls
```

La primera columna es el id que se pasa a `--framework`. Añada `--controls` para
ver cada control y cuántas detecciones lo atienden:

```sh
./bin/cigua compliance frameworks --controls
```

```
owasp-llm-2025              OWASP Top 10 for LLM Applications                                                        2025                                                      10 controls
  owasp-llm-01              LLM01:2025 Prompt injection                                                              13 detection(s)
  owasp-llm-02              LLM02:2025 Sensitive information disclosure                                              10 detection(s)
...
```

## 2. Crear una clave de firma

El informe y el registro de auditoría se firman para que nadie pueda editarlos
sin que se note. Cree un par de claves ECDSA P-256:

```sh
./bin/cigua keygen --out $D/signer
```

Debería ver:

```
wrote /tmp/cigua-evidence/signer.key (keep secret) and /tmp/cigua-evidence/signer.pub
```

Mantenga `signer.key` en privado. Entregue `signer.pub` a quien verifique sus
evidencias. La clave sirve también con cosign y Kyverno.

## 3. Iniciar un registro de auditoría

La conservación de registros (EU AI Act Art. 12) necesita un registro de quién
hizo qué. En producción, el guard escribe este registro para cada aprobación,
concesión y cuarentena (`cigua-guard -audit-log`). Aquí añade dos registros a
mano y después firma un checkpoint sobre ellos:

```sh
./bin/cigua audit append --log $D/audit --actor alice --action approve --subject refund-42 --detail amount=500
./bin/cigua audit append --log $D/audit --actor bob --action quarantine --subject spiffe://acme.dev/ns/support/bot-7 --detail reason=exfil-attempt
./bin/cigua audit checkpoint --log $D/audit --key $D/signer.key
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

Debería ver:

```
appended entry 1 (a98e5eb6b0260677)
appended entry 2 (27be141152bc63c0)
signed checkpoint at entry 2 (27be141152bc63c0)
OK /tmp/cigua-evidence/audit: 2 entries, 1 signed checkpoint(s), signed up to entry 2
```

Sus hashes serán distintos, porque cada entrada incluye su hora. Cada entrada
calcula el hash de la anterior, así que el registro es una cadena. El checkpoint
firma la cabeza de la cadena.

## 4. Escribir el primer informe de evidencias

Apunte Cigua a las evidencias que tiene y pida la EU AI Act:

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

Debería ver:

```
eu-ai-act: 3 evidence, 5 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

Lo que demuestra cada entrada:

| Opción | Evidencia |
|---|---|
| `--register` | Su registro de sistemas de IA: propietario, finalidad, nivel de riesgo, aprobación y controles de cada sistema |
| `--config` | SecurityProfiles y AgentPolicies: las reglas que aplica el guard, incluidas las aprobaciones humanas |
| `--plugins` | Qué detectores ejecuta el despliegue |
| `--bench` | Tarjetas de puntuación de Bench: cómo de bien están medidos esos detectores |
| `--audit`, `--audit-key` | El registro de auditoría verificado del paso 3 |
| `--key` | Firma el informe |

El directorio de salida contiene tres archivos:

| Archivo | Para |
|---|---|
| `assessment-results.json` | Máquinas: OSCAL 1.1.3, comprobado contra el esquema de NIST antes de escribirse |
| `assessment-results.intoto.json` | Verificadores: una declaración in-toto firmada con DSSE sobre el archivo OSCAL |
| `report.md` | Personas: los mismos resultados en forma de tabla |

Abra `$D/eu-ai-act/report.md`. Cada control es **evidence**, **gap** o
**not-applicable**, y cada carencia dice exactamente qué falta:

```
| eu-ai-act-art-9 | Art. 9 Risk management system | gap | posture: CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness [examples/compliance/register.yaml]; no redteam evidence |
| eu-ai-act-art-10 | Art. 10 Data and data governance | gap | no detection evidence for CG-DLP-003 |
| eu-ai-act-art-11 | Art. 11 Technical documentation | gap | no aibom evidence |
| eu-ai-act-art-12 | Art. 12 Record-keeping (automatic event logs) | evidence | 1 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | gap | no aibom evidence |
| eu-ai-act-art-14 | Art. 14 Human oversight | evidence | 2 evidence item(s) |
...
```

La carencia del Art. 9 es real y deliberada: el registro de ejemplo marca
`support-bot` como de alto riesgo, pero omite el control `accuracy_robustness`
que exige ese nivel. Corrija carencias así en su registro o en su despliegue,
nunca ocultándolas.

## 5. Cerrar una carencia con un AI-BOM

El Art. 11 y el Art. 13 necesitan un inventario de los componentes de IA.
Escriba un AI-BOM CycloneDX y añádalo al informe. Aquí el repositorio de agente
de ejemplo hace las veces de su sistema:

```sh
./bin/cigua bom --path examples/clean-agent-repo > $D/aibom.json
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

Debería ver dos controles más con evidencia:

```
eu-ai-act: 5 evidence, 3 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

```
| eu-ai-act-art-11 | Art. 11 Technical documentation | evidence | 2 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | evidence | 2 evidence item(s) |
```

Las demás entradas funcionan igual: `--redteam` recibe un informe de
`cigua redteam run --out` ([guía de red teaming](05-red-team.es.md)), y
`--signed-model` recibe un modelo firmado con `cigua sign`.

## 6. Verificar el informe

Quien reciba el informe lo comprueba con su clave pública:

```sh
./bin/cigua compliance verify $D/eu-ai-act --key $D/signer.pub
```

Debería ver:

```
OK /tmp/cigua-evidence/eu-ai-act: signature, digest and OSCAL 1.1.3 schema verified (framework eu-ai-act: 5 evidence, 3 gap, 3 not applicable)
```

![Terminal: el informe de evidencias se escribe, se firma y se verifica, y se enumeran las tres carencias restantes](../assets/guides/08-report.png)

Vea ahora qué ocurre si alguien convierte una carencia en un aprobado. Edite una
copia del informe:

```sh
cp -r $D/eu-ai-act $D/tampered
sed -i.bak 's/"not-satisfied"/"satisfied"/' $D/tampered/assessment-results.json
./bin/cigua compliance verify $D/tampered --key $D/signer.pub
```

Debería ver:

```
FAIL /tmp/cigua-evidence/tampered: assessment-results.json was modified after signing (digest mismatch)
```

El comando termina con el código 1.

## 7. Hacer fallar un trabajo de CI cuando un control tiene una carencia

Añada `--fail-on-gap` para convertir el informe en un control. Sin `-o`, el
informe Markdown va a la salida estándar:

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --fail-on-gap > $D/ci-report.md
echo "exit code: $?"
```

Debería ver:

```
exit code: 1
```

`$D/ci-report.md` empieza con el descargo de responsabilidad y los recuentos:

```
# Evidence report: EU Artificial Intelligence Act (Regulation (EU) 2024/1689)

> This report lists evidence collected by Cigua and the gaps it found. It is not a certification, an audit opinion or a statement of conformity with any framework or law. A qualified assessor must review the evidence and the scope.
...
| evidence | 5 |
| gap | 3 |
| not-applicable | 3 |
```

Publique el archivo como artefacto de CI para que los revisores vean qué
carencia hizo fallar el trabajo.

## 8. Escribir fichas de sistema

Una ficha de sistema describe un sistema de IA para las personas que son sus
propietarias, lo aprueban o lo usan. Escriba una por cada sistema del registro:

```sh
./bin/cigua compliance cards --register examples/compliance/register.yaml \
  --bom $D/aibom.json --bench bench/scorecards -o $D/cards
```

Debería ver:

```
2 system card(s) written to /tmp/cigua-evidence/cards
```

`$D/cards` contiene una ficha en Markdown y otra en JSON para `support-bot` y
para `code-review-agent`. Cada ficha tiene los campos del registro, los
componentes del AI-BOM, los resultados de Bench, las campañas de red teaming, los
hallazgos de postura abiertos y las carencias de documentación. El final de
`support-bot.md`:

```
## Red teaming

No campaign.

## Open posture findings

- CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness

## Documentation gaps

- no red-team campaign
```

## 9. Detectar un registro de auditoría manipulado

Cambie la aprobación de Alice de 500 a 5000, como podría hacer alguien que
intenta borrar su rastro:

```sh
sed -i.bak 's/"amount":"500"/"amount":"5000"/' $D/audit/entries.jsonl
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

Debería ver:

```
FAIL /tmp/cigua-evidence/audit:
  - entry 1 was modified (hash mismatch)
```

`audit verify` también detecta entradas insertadas, reordenadas y eliminadas,
una cadena reescrita y un checkpoint firmado con una clave en la que usted no
confía.

> **Advertencia:** en un archivo local, las entradas añadidas después del último
> checkpoint se pueden recortar sin dejar rastro. En producción, guarde el
> registro en S3 Object Lock (`--log s3://...`) o ancle los checkpoints en un
> registro de transparencia (`--rekor`). Consulte
> [Registro de auditoría](../compliance.md#audit-log).

## Limpiar

```sh
rm -rf /tmp/cigua-evidence
```

## Solución de problemas

| Síntoma | Solución |
|---|---|
| `flag provided but not defined: -o` de `cigua bom` | `bom` escribe en la salida estándar. Rediríjala: `cigua bom --path DIR > aibom.json` |
| El Art. 12 muestra `no audit evidence` | Pase tanto `--audit` como `--audit-key` |
| El Art. 12 muestra `audit log has N entries but no valid signed checkpoint` | Firme primero un checkpoint: `cigua audit checkpoint --log DIR --key signer.key`. Un registro sin firmar no es evidencia |
| `compliance verify` falla con `digest mismatch` | El archivo OSCAL cambió después de firmarse. Escriba de nuevo el informe con `--key` |
| `compliance verify` falla en la firma | Pasó la clave pública equivocada. Use el `.pub` que corresponde al `.key` que firmó |
| Todos los controles de detección son carencias | Pase `--plugins` con el archivo de plugins de su despliegue, y `--config` con sus perfiles. Las detecciones que un perfil desactiva no cuentan |

## Lo que ha aprendido

- Un informe de evidencias de Cigua asigna a cada control una evidencia, una
  carencia nombrada o un motivo por el que no aplica. Es OSCAL firmado y válido
  según el esquema, no una afirmación de conformidad.
- Las carencias se cierran añadiendo evidencias reales (`--bom`, `--redteam`, un
  registro completo), y `--fail-on-gap` convierte el informe en un control de CI.
- Tanto el registro de auditoría como el informe detectan manipulaciones con su
  clave pública.

## Siguientes pasos

- Vea el mismo informe y el registro de auditoría en la consola web:
  [Usar la consola web](07-console.es.md).
- Mantenga actualizados los datos de amenazas en los que se basan sus evidencias
  de postura:
  [Mantener actualizada la inteligencia de amenazas](09-keep-threat-intel-current.es.md).
- Referencia: [Gobernanza, riesgo y cumplimiento](../compliance.md) cubre todos
  los tipos de evidencia, los campos del registro, las reglas de niveles y el
  almacenamiento del registro de auditoría.
- Diseño: [ADR-0021](../adr/0021-oscal-compliance-evidence.md).
