<!-- translated from docs/guides/11-sign-and-verify-a-model.md at 7f668b7d6d7c2c44cd54b393cf05856da650c602 -->
# Firmar y verificar un modelo

Un archivo de modelo es código que está a punto de ejecutar. Si alguien cambia un
archivo de pesos, añade un pickle o edita una configuración entre el
entrenamiento y el despliegue, conviene saberlo antes de que se cargue. En esta
guía firmará un directorio de modelo con su propia clave, lo verificará y luego
verá cómo Cigua detecta un archivo modificado, un archivo añadido, un archivo
eliminado, una firma hecha con la clave de otra persona y una firma falsificada.
Cada uno de ellos falla con `CG-SC-003`, «Unsigned or unverified model».

> **Estado:** versión preliminar. Se compila desde el código fuente y no forma parte de la v0.1, que es el escáner y el control de CI.
>
> **Tiempo:** 10 minutos
>
> **Necesita:** los binarios de [Before you start](README.es.md#before-you-start)
> (basta con `make build`), `jq` y `python3`. Sin red, Docker ni clúster.
>
> **Aprenderá:**
> - cómo `cigua sign` registra cada archivo de un modelo en un manifiesto
>   firmado;
> - cómo `cigua verify` comprueba la firma y los archivos, y qué significa cada
>   fallo;
> - cómo rotar claves y dejar archivos fuera de la firma a propósito.

Todos los comandos se ejecutan desde la raíz del repositorio. Escriben en un
único directorio temporal, así que defínalo una vez en su shell:

```sh
export M=/tmp/cigua-model
mkdir -p $M/model
```

## Cómo funciona la firma

`cigua sign` sigue el esquema de
[OpenSSF model-signing](https://github.com/sigstore/model-transparency)
(OMS v1.0). Calcula el hash SHA-256 de cada archivo del modelo, escribe la lista
de nombres y resúmenes en una declaración in-toto y firma esa declaración con su
clave ECDSA P-256 en un sobre DSSE. El resumen del sujeto cubre toda la lista
ordenada, así que un byte cambiado, un archivo de más o un archivo de menos lo
cambian.

`cigua verify` hace lo contrario. Comprueba el sobre contra las claves públicas
en las que usted confía, después calcula de nuevo el hash de los archivos del
disco y los compara con la lista firmada. Cualquiera de las dos comprobaciones
puede fallar; ambas notifican `CG-SC-003`.

## 1. Crear un modelo

Use un pequeño sustituto de un directorio de modelo real: una configuración, un
archivo de pesos y un tokenizador.

```sh
cat > $M/model/config.json <<'EOF'
{"model_type": "bert", "hidden_size": 768, "num_labels": 2}
EOF
printf 'fake weights for the guide\n' > $M/model/model.safetensors
cat > $M/model/tokenizer.json <<'EOF'
{"version": "1.0", "model": {"type": "WordPiece"}}
EOF
ls $M/model
```

Debería ver:

```text
config.json
model.safetensors
tokenizer.json
```

Un modelo real funciona igual, sea cual sea su tamaño o formato.

## 2. Crear una clave de firma

```sh
./bin/cigua keygen --out $M/signer
```

Debería ver:

```text
wrote /tmp/cigua-model/signer.key (keep secret) and /tmp/cigua-model/signer.pub
```

`signer.key` es la clave privada (modo de archivo 0600). Guárdela en el almacén
de secretos de su CI o en un gestor de claves. `signer.pub` es la clave pública
que entrega a todos los que verifican. Ambas son archivos PEM que cosign y
Kyverno también leen.

## 3. Firmar el modelo

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

Debería ver:

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

La firma queda junto al modelo como `<path>.sig.json`. Use `-o` para escribirla
en otro sitio. `cigua sign` rechaza un directorio que contenga un enlace
simbólico, porque un enlace podría apuntar a un archivo fuera del árbol firmado.
Omite `.git`.

## 4. Mirar dentro de la firma

El payload del sobre es la declaración firmada, codificada en base64. Decodifíquelo
para ver lo que firmó:

```sh
jq -r .payload $M/model.sig.json | base64 -d |
  jq '{subject, resources: [.predicate.resources[] | {name, digest}]}'
```

Debería ver:

```text
{
  "subject": [
    {
      "name": "model",
      "digest": {
        "sha256": "40bd70c718474a334f4b3875ff8f34a3e8f8c619b001cb221345120b4222f3ae"
      }
    }
  ],
  "resources": [
    {
      "name": "config.json",
      "digest": "679a93de747d7d6b7916882e2b045f78b96884f4bbff094a6fac5e1e5c388a2c"
    },
    {
      "name": "model.safetensors",
      "digest": "3f76e1eaab82f5bb93a3cc492f9005f5fcd7cdefb953ddc645c6f16a753989d9"
    },
    {
      "name": "tokenizer.json",
      "digest": "57e581c3649293a7eace115171ac0e4ea5fa44ca2d0eef5f6504cc5c9970ce18"
    }
  ]
}
```

Cada archivo figura con su propio resumen. El resumen del sujeto es el hash de
esa lista, y es el valor que `cigua sign` imprimió en forma abreviada.

## 5. Verificar el modelo

```sh
./bin/cigua verify $M/model --key $M/signer.pub
```

Debería ver:

```text
OK /tmp/cigua-model/model: signature and contents verified
```

Esta es la comprobación que hay que ejecutar antes de cargar o desplegar un
modelo.

## 6. Cambiar un archivo

Edite un valor de la configuración, como podría hacer un atacante que quiera un
comportamiento distinto:

```sh
cp $M/model/config.json $M/config.json.orig
sed -i.bak 's/"num_labels": 2/"num_labels": 3/' $M/model/config.json && rm $M/model/config.json.bak
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

Debería ver:

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: modified "config.json" (CG-SC-003)
exit 1
```

![Terminal: cigua verify imprime OK para el modelo firmado; tras cambiar un valor en config.json imprime FAIL, nombra el archivo modificado con CG-SC-003 y termina con el código 1](../assets/guides/11-verify.png)

El mensaje nombra cada archivo que difiere de los recursos firmados, entre
comillas, hasta ocho de cada tipo. Restituya el original y el modelo vuelve a
verificarse:

```sh
cp $M/config.json.orig $M/model/config.json
./bin/cigua verify $M/model --key $M/signer.pub
```

```text
OK /tmp/cigua-model/model: signature and contents verified
```

## 7. Añadir o eliminar un archivo

Un archivo nuevo se detecta con la misma seguridad que uno modificado. Deje caer
un pickle en el directorio del modelo, compruebe y sáquelo de nuevo:

```sh
printf 'not really a pickle\n' > $M/model/extra.pkl
./bin/cigua verify $M/model --key $M/signer.pub
rm $M/model/extra.pkl
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: added "extra.pkl" (CG-SC-003)
```

Ahora saque un archivo del directorio, compruebe y devuélvalo:

```sh
mv $M/model/tokenizer.json $M/tokenizer.json
./bin/cigua verify $M/model --key $M/signer.pub
mv $M/tokenizer.json $M/model/tokenizer.json
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: removed "tokenizer.json" (CG-SC-003)
```

Los nombres proceden de los recursos de la firma, que la firma cubre, así que
solo se leen después de que la firma se haya verificado. El resumen del
manifiesto sigue decidiendo: una lista de archivos que coincide con un resumen
que no coincide también falla.

## 8. Volver a firmar con otra clave

Un atacante que puede cambiar los archivos también puede ejecutar `cigua sign`.
Cambia los pesos y sustituye la firma por una hecha con su propia clave:

```sh
./bin/cigua keygen --out $M/attacker
printf 'poisoned weights\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/attacker.key -o $M/model.sig.json
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

Debería ver:

```text
wrote /tmp/cigua-model/attacker.key (keep secret) and /tmp/cigua-model/attacker.pub
signed /tmp/cigua-model/model (3 files, manifest sha256:35f4cf6ded26) -> /tmp/cigua-model/model.sig.json
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

La firma en sí es válida, pero solo para la clave del atacante. La verificación
solo confía en las claves que usted pasa con `--key`, así que el cambio falla.
Por eso la clave pública debe venir de una fuente que usted controle, nunca de al
lado del modelo.

Restaure los pesos y fírmelos de nuevo con su propia clave:

```sh
printf 'fake weights for the guide\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/signer.key
```

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

## 9. Falsificar la firma

Sin la clave privada, la otra opción del atacante es editar la declaración
firmada para que enumere los resúmenes que quiere. Cambie un resumen del payload
y conserve los bytes de la firma anterior:

```sh
python3 - $M/model.sig.json <<'EOF'
import base64, json, sys
path = sys.argv[1]
env = json.load(open(path))
st = json.loads(base64.b64decode(env["payload"]))
st["predicate"]["resources"][1]["digest"] = "0" * 64
env["payload"] = base64.b64encode(json.dumps(st).encode()).decode()
json.dump(env, open(path, "w"))
EOF
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

Debería ver:

```text
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

La firma cubre el payload, así que cualquier edición en él rompe la firma. Firme
el modelo de nuevo para continuar:

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

## 10. Rotar claves

`--key` se puede repetir. Una firma se verifica cuando cualquier clave de
confianza coincide, así que durante una rotación se confía a la vez en la clave
antigua y en la nueva:

```sh
./bin/cigua keygen --out $M/signer-2026
./bin/cigua verify $M/model --key $M/signer-2026.pub --key $M/signer.pub
```

Debería ver:

```text
wrote /tmp/cigua-model/signer-2026.key (keep secret) and /tmp/cigua-model/signer-2026.pub
OK /tmp/cigua-model/model: signature and contents verified
```

Firme los modelos nuevos con la clave nueva, y retire la clave pública antigua
cuando ningún modelo que siga desplegando lleve una firma antigua.

## 11. Dejar fuera archivos que pueden cambiar

Algunos archivos, como una ficha de modelo, cambian después de firmar sin cambiar
lo que hace el modelo. Déjelos fuera con `--ignore`, que admite un nombre de
archivo o un patrón y se puede repetir:

```sh
cat > $M/model/README.md <<'EOF'
# fraud-classifier
Fine-tuned BERT. Owner: ml-platform.
EOF
./bin/cigua sign $M/model --key $M/signer.key --ignore README.md
echo "Evaluation: F1 0.91 on the 2026-12 holdout." >> $M/model/README.md
./bin/cigua verify $M/model --key $M/signer.pub
```

Debería ver:

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
OK /tmp/cigua-model/model: signature and contents verified
```

La lista de ignorados forma parte de la declaración firmada, así que quien
verifica no puede ampliarla, y tampoco un atacante:

```sh
jq -r .payload $M/model.sig.json | base64 -d | jq -c .predicate.serialization
```

```text
{"allow_symlinks":false,"hash_type":"sha256","ignore_paths":["README.md"],"method":"files"}
```

Ignore lo menos posible. Un archivo ignorado no se comprueba nunca, así que no
ignore nunca nada que el modelo cargue.

## 12. Usarlo en CI y antes del despliegue

`cigua verify` termina con un código sobre el que su pipeline puede actuar:

| Código de salida | Significado |
|---|---|
| 0 | La firma se verificó con una clave de confianza y todos los archivos coinciden |
| 1 | `FAIL ... (CG-SC-003)`: una firma no fiable o rota, o archivos modificados |
| 2 | Un error de uso, como la falta de `--key` o un archivo de firma ilegible |

```sh
./bin/cigua verify $M/model; echo "exit $?"
```

```text
usage: cigua verify MODEL_PATH --key signer.pub [--signature model.sig.json]
exit 2
```

Así, un paso de despliegue es una línea: `cigua verify MODEL --key signer.pub`
antes de subir o cargar el modelo. Firme en el trabajo de entrenamiento o de
release, donde vive la clave privada, y verifique en todos los demás sitios solo
con la clave pública.

## Para profundizar

- **Modelos en un registro.** `cigua verify` también admite una referencia de
  registro (`hf://`, `mlflow://`, `kfmr://`, `oci://` o una URL https). El
  modelo se descarga en un directorio temporal y se comprueba como uno local.
  Pase el archivo de firma con `--signature`, ya que no hay ningún
  `<path>.sig.json` local. Consulte
  [Registros de modelos](../integrations.md#model-registries).
- **Admisión en Kubernetes.** En un clúster, un modelo suele distribuirse como
  una imagen modelcar. Un `ScanPolicy` se renderiza en una
  `ImageValidatingPolicy` de Kyverno que comprueba la firma cosign y la
  atestación de análisis de la imagen antes de que arranque un pod
  ([ADR-0005](../adr/0005-kyverno-imagevalidatingpolicy.md)). El par de claves
  del paso 2 está en el formato que lee cosign.

## Limpiar

```sh
rm -rf /tmp/cigua-model
```

## Solución de problemas

| Síntoma | Solución |
|---|---|
| `no signature verified against a trusted key` | La firma se hizo con una clave que no pasó, o se editó el payload. Compruebe que `--key` nombra la mitad pública de la clave que firmó |
| `model contents do not match the signature: modified ...` (o `added`, `removed`) | Los archivos nombrados se modificaron, añadieron o eliminaron desde la firma. Restáurelos, o vuelva a firmar si el cambio es suyo |
| `symlink ... is not allowed in a signed model` | Sustituya el enlace por el archivo al que apunta, o sáquelo del directorio del modelo |
| `open .../model.sig.json: no such file or directory` | La firma no está junto al modelo. Pásela con `--signature FILE` |
| `--signature is required for a registry reference` | Un modelo de registro no tiene ruta de firma local. Indique explícitamente el archivo de firma |
| `base64: invalid option -- d` | macOS antiguo: use `base64 -D` |

## Lo que ha aprendido

- `cigua sign` calcula el hash de cada archivo de un modelo en un manifiesto OMS
  y lo firma, así que un archivo modificado, añadido o eliminado rompe la
  verificación.
- `cigua verify` confía solo en las claves que usted pasa. Una firma hecha con
  otra clave, o un payload editado, falla como `CG-SC-003`.
- La rotación de claves es un `--key` repetido, y `--ignore` deja archivos fuera
  de la firma de una forma que está a su vez firmada.

## Siguientes pasos

- Controle los pull requests con análisis y suba SARIF:
  [Analizar un repositorio en CI](02-scan-in-ci.es.md).
- Firme evidencias y mantenga un registro de auditoría que delate
  manipulaciones:
  [Generar evidencias de cumplimiento](08-compliance-evidence.es.md).
- Qué más cubre la cadena de suministro (análisis, atestaciones, admisión):
  [arquitectura](../architecture.md) y el [mapa de funciones](../feature-map.md).
