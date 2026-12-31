<!-- translated from docs/guides/11-sign-and-verify-a-model.md at 7f668b7d6d7c2c44cd54b393cf05856da650c602 -->
# Ein Modell signieren und verifizieren

Eine Modelldatei ist Code, den Sie gleich ausführen werden. Wenn jemand
zwischen Training und Deployment eine Gewichtsdatei austauscht, eine
pickle-Datei hinzufügt oder eine Konfiguration ändert, wollen Sie das wissen,
bevor sie geladen wird. In dieser Anleitung signieren Sie ein Modellverzeichnis
mit Ihrem eigenen Schlüssel, verifizieren es und sehen dann zu, wie Cigua eine
geänderte Datei, eine hinzugefügte Datei, eine entfernte Datei, eine mit dem
Schlüssel einer anderen Person erstellte Signatur und eine gefälschte Signatur
erkennt. Jeder dieser Fälle scheitert mit `CG-SC-003`, „Unsigned or unverified
model“.

> **Status:** Preview. Aus dem Quellcode gebaut und nicht Teil von v0.1; v0.1 umfasst den Scanner und das CI-Gate.
>
> **Dauer:** 10 Minuten
>
> **Sie benötigen:** die Binärdateien aus [Bevor Sie beginnen](README.de.md#before-you-start)
> (`make build` genügt), `jq` und `python3`. Kein Netzwerk, kein Docker, kein
> Cluster.
>
> **Sie lernen:**
> - wie `cigua sign` jede Datei eines Modells in einem signierten Manifest
>   festhält;
> - wie `cigua verify` die Signatur und die Dateien prüft und was jeder Fehler
>   bedeutet;
> - wie Sie Schlüssel rotieren und Dateien bewusst von der Signatur ausnehmen.

Alle Befehle werden im Wurzelverzeichnis des Repositorys ausgeführt. Sie
schreiben in ein Arbeitsverzeichnis, also setzen Sie es einmal in Ihrer Shell:

```sh
export M=/tmp/cigua-model
mkdir -p $M/model
```

## So funktioniert das Signieren

`cigua sign` folgt dem Aufbau von
[OpenSSF model-signing](https://github.com/sigstore/model-transparency)
(OMS v1.0). Es hasht jede Datei des Modells mit SHA-256, schreibt die Liste der
Namen und Digests in eine in-toto-Aussage und signiert diese Aussage mit Ihrem
ECDSA-P-256-Schlüssel in einem DSSE-Umschlag. Der Digest des Subjekts deckt die
gesamte geordnete Liste ab, sodass ein geändertes Byte, eine zusätzliche Datei
oder eine fehlende Datei ihn ändert.

`cigua verify` macht das Umgekehrte. Es prüft den Umschlag gegen die
öffentlichen Schlüssel, denen Sie vertrauen, hasht dann die Dateien auf der
Festplatte erneut und vergleicht sie mit der signierten Liste. Jede der beiden
Prüfungen kann scheitern; beide melden `CG-SC-003`.

## 1. Ein Modell anlegen

Verwenden Sie einen kleinen Ersatz für ein echtes Modellverzeichnis: eine
Konfiguration, eine Gewichtsdatei und einen Tokenizer.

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

Sie sollten Folgendes sehen:

```text
config.json
model.safetensors
tokenizer.json
```

Ein echtes Modell funktioniert genauso, unabhängig von Größe oder Format.

## 2. Einen Signaturschlüssel erzeugen

```sh
./bin/cigua keygen --out $M/signer
```

Sie sollten Folgendes sehen:

```text
wrote /tmp/cigua-model/signer.key (keep secret) and /tmp/cigua-model/signer.pub
```

`signer.key` ist der private Schlüssel (Dateimodus 0600). Bewahren Sie ihn im
Secret Store Ihrer CI oder in einem Schlüsselverwaltungssystem auf.
`signer.pub` ist der öffentliche Schlüssel, den Sie allen geben, die
verifizieren. Beides sind PEM-Dateien, die auch cosign und Kyverno lesen.

## 3. Das Modell signieren

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

Sie sollten Folgendes sehen:

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

Die Signatur liegt neben dem Modell als `<path>.sig.json`. Mit `-o` schreiben
Sie sie an einen anderen Ort. `cigua sign` lehnt ein Verzeichnis ab, das einen
Symlink enthält, weil ein Link auf eine Datei außerhalb des signierten Baums
zeigen könnte. `.git` wird übersprungen.

## 4. In die Signatur hineinsehen

Die Nutzlast des Umschlags ist die signierte Aussage, Base64-kodiert. Dekodieren
Sie sie, um zu sehen, was Sie signiert haben:

```sh
jq -r .payload $M/model.sig.json | base64 -d |
  jq '{subject, resources: [.predicate.resources[] | {name, digest}]}'
```

Sie sollten Folgendes sehen:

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

Jede Datei ist mit ihrem eigenen Digest aufgeführt. Der Digest des Subjekts ist
der Hash dieser Liste, und es ist der Wert, den `cigua sign` in Kurzform
ausgegeben hat.

## 5. Das Modell verifizieren

```sh
./bin/cigua verify $M/model --key $M/signer.pub
```

Sie sollten Folgendes sehen:

```text
OK /tmp/cigua-model/model: signature and contents verified
```

Diese Prüfung führen Sie aus, bevor Sie ein Modell laden oder bereitstellen.

## 6. Eine Datei ändern

Ändern Sie einen Wert in der Konfiguration, wie es ein Angreifer tun könnte, der
ein anderes Verhalten will:

```sh
cp $M/model/config.json $M/config.json.orig
sed -i.bak 's/"num_labels": 2/"num_labels": 3/' $M/model/config.json && rm $M/model/config.json.bak
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

Sie sollten Folgendes sehen:

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: modified "config.json" (CG-SC-003)
exit 1
```

![Terminal: cigua verify gibt für das signierte Modell OK aus; nach der Änderung eines Werts in config.json gibt es FAIL aus, nennt die geänderte Datei mit CG-SC-003 und endet mit Code 1](../assets/guides/11-verify.png)

Die Meldung nennt jede Datei, die von den signierten Ressourcen abweicht, in
Anführungszeichen, bis zu acht je Art. Stellen Sie das Original wieder her, und
das Modell lässt sich erneut verifizieren:

```sh
cp $M/config.json.orig $M/model/config.json
./bin/cigua verify $M/model --key $M/signer.pub
```

```text
OK /tmp/cigua-model/model: signature and contents verified
```

## 7. Eine Datei hinzufügen oder entfernen

Eine neue Datei wird ebenso sicher erkannt wie eine geänderte. Legen Sie eine
pickle-Datei in das Modellverzeichnis, prüfen Sie und nehmen Sie sie wieder
heraus:

```sh
printf 'not really a pickle\n' > $M/model/extra.pkl
./bin/cigua verify $M/model --key $M/signer.pub
rm $M/model/extra.pkl
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: added "extra.pkl" (CG-SC-003)
```

Verschieben Sie nun eine Datei aus dem Verzeichnis, prüfen Sie und verschieben
Sie sie zurück:

```sh
mv $M/model/tokenizer.json $M/tokenizer.json
./bin/cigua verify $M/model --key $M/signer.pub
mv $M/tokenizer.json $M/model/tokenizer.json
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: removed "tokenizer.json" (CG-SC-003)
```

Die Namen stammen aus den Ressourcen der Signatur, die von der Signatur
abgedeckt sind; sie werden daher erst gelesen, nachdem die Signatur verifiziert
wurde. Der Manifest-Digest entscheidet weiterhin: Auch eine passende
Dateiliste mit nicht passendem Digest scheitert.

## 8. Mit einem anderen Schlüssel neu signieren

Ein Angreifer, der die Dateien ändern kann, kann auch `cigua sign` ausführen.
Er tauscht die Gewichte aus und ersetzt die Signatur durch eine mit seinem
eigenen Schlüssel erstellte:

```sh
./bin/cigua keygen --out $M/attacker
printf 'poisoned weights\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/attacker.key -o $M/model.sig.json
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

Sie sollten Folgendes sehen:

```text
wrote /tmp/cigua-model/attacker.key (keep secret) and /tmp/cigua-model/attacker.pub
signed /tmp/cigua-model/model (3 files, manifest sha256:35f4cf6ded26) -> /tmp/cigua-model/model.sig.json
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

Die Signatur selbst ist gültig, aber nur für den Schlüssel des Angreifers. Die
Verifikation vertraut nur den Schlüsseln, die Sie mit `--key` übergeben, daher
scheitert der Austausch. Deshalb muss der öffentliche Schlüssel aus einer
Quelle kommen, die Sie kontrollieren, niemals von neben dem Modell.

Stellen Sie die Gewichte wieder her und signieren Sie sie erneut mit Ihrem
eigenen Schlüssel:

```sh
printf 'fake weights for the guide\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/signer.key
```

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

## 9. Die Signatur fälschen

Ohne den privaten Schlüssel bleibt dem Angreifer nur, die signierte Aussage so
zu bearbeiten, dass sie die gewünschten Digests aufführt. Ändern Sie einen
Digest in der Nutzlast und behalten Sie die alten Signaturbytes:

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

Sie sollten Folgendes sehen:

```text
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

Die Signatur deckt die Nutzlast ab, daher macht jede Änderung daran die
Signatur ungültig. Signieren Sie das Modell erneut, um fortzufahren:

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

## 10. Schlüssel rotieren

`--key` kann wiederholt werden. Eine Signatur ist gültig, wenn irgendein
vertrauenswürdiger Schlüssel passt; während einer Rotation vertrauen Sie also
dem alten und dem neuen Schlüssel gemeinsam:

```sh
./bin/cigua keygen --out $M/signer-2026
./bin/cigua verify $M/model --key $M/signer-2026.pub --key $M/signer.pub
```

Sie sollten Folgendes sehen:

```text
wrote /tmp/cigua-model/signer-2026.key (keep secret) and /tmp/cigua-model/signer-2026.pub
OK /tmp/cigua-model/model: signature and contents verified
```

Signieren Sie neue Modelle mit dem neuen Schlüssel und entfernen Sie den alten
öffentlichen Schlüssel, sobald kein Modell, das Sie noch bereitstellen, eine
alte Signatur trägt.

## 11. Dateien ausnehmen, die sich ändern dürfen

Manche Dateien, etwa eine Model Card, ändern sich nach dem Signieren, ohne das
Verhalten des Modells zu ändern. Nehmen Sie sie mit `--ignore` aus, das einen
Dateinamen oder ein Muster entgegennimmt und wiederholt werden kann:

```sh
cat > $M/model/README.md <<'EOF'
# fraud-classifier
Fine-tuned BERT. Owner: ml-platform.
EOF
./bin/cigua sign $M/model --key $M/signer.key --ignore README.md
echo "Evaluation: F1 0.91 on the 2026-12 holdout." >> $M/model/README.md
./bin/cigua verify $M/model --key $M/signer.pub
```

Sie sollten Folgendes sehen:

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
OK /tmp/cigua-model/model: signature and contents verified
```

Die Ignorierliste ist Teil der signierten Aussage; wer verifiziert, kann sie
also nicht erweitern, und ein Angreifer ebenso wenig:

```sh
jq -r .payload $M/model.sig.json | base64 -d | jq -c .predicate.serialization
```

```text
{"allow_symlinks":false,"hash_type":"sha256","ignore_paths":["README.md"],"method":"files"}
```

Ignorieren Sie so wenig wie möglich. Eine ignorierte Datei wird nie geprüft,
ignorieren Sie also niemals etwas, das das Modell lädt.

## 12. In der CI und vor dem Deployment verwenden

`cigua verify` endet mit einem Code, auf den Ihre Pipeline reagieren kann:

| Exit-Code | Bedeutung |
|---|---|
| 0 | Die Signatur wurde gegen einen vertrauenswürdigen Schlüssel verifiziert, und jede Datei stimmt überein |
| 1 | `FAIL ... (CG-SC-003)`: eine nicht vertrauenswürdige oder beschädigte Signatur oder geänderte Dateien |
| 2 | Ein Aufruffehler, etwa ein fehlendes `--key` oder eine nicht lesbare Signaturdatei |

```sh
./bin/cigua verify $M/model; echo "exit $?"
```

```text
usage: cigua verify MODEL_PATH --key signer.pub [--signature model.sig.json]
exit 2
```

Ein Deployment-Schritt ist also eine Zeile: `cigua verify MODEL --key signer.pub`,
bevor das Modell gepusht oder geladen wird. Signieren Sie im Trainings- oder
Release-Job, wo der private Schlüssel liegt, und verifizieren Sie überall sonst
nur mit dem öffentlichen Schlüssel.

## Weiterführendes

- **Modelle in einer Registry.** `cigua verify` akzeptiert auch eine
  Registry-Referenz (`hf://`, `mlflow://`, `kfmr://`, `oci://` oder eine
  https-URL). Das Modell wird in ein temporäres Verzeichnis heruntergeladen und
  wie ein lokales geprüft. Übergeben Sie die Signaturdatei mit `--signature`,
  da es kein lokales `<path>.sig.json` gibt. Siehe
  [Modell-Registries](../integrations.md#model-registries).
- **Admission in Kubernetes.** In einem Cluster wird ein Modell meist als
  Modelcar-Image ausgeliefert. Eine `ScanPolicy` wird in eine
  `ImageValidatingPolicy` von Kyverno gerendert, die vor dem Start eines Pods
  die cosign-Signatur und die Scan-Attestierung des Images prüft
  ([ADR-0005](../adr/0005-kyverno-imagevalidatingpolicy.md)). Das
  Schlüsselpaar aus Schritt 2 hat das Format, das cosign liest.

## Aufräumen

```sh
rm -rf /tmp/cigua-model
```

## Fehlerbehebung

| Symptom | Abhilfe |
|---|---|
| `no signature verified against a trusted key` | Die Signatur wurde mit einem Schlüssel erstellt, den Sie nicht übergeben haben, oder die Nutzlast wurde bearbeitet. Prüfen Sie, dass `--key` die öffentliche Hälfte des Schlüssels nennt, mit dem signiert wurde |
| `model contents do not match the signature: modified ...` (oder `added`, `removed`) | Die genannten Dateien wurden seit dem Signieren geändert, hinzugefügt oder entfernt. Stellen Sie sie wieder her oder signieren Sie neu, wenn die Änderung von Ihnen stammt |
| `symlink ... is not allowed in a signed model` | Ersetzen Sie den Link durch die Datei, auf die er zeigt, oder verschieben Sie ihn aus dem Modellverzeichnis |
| `open .../model.sig.json: no such file or directory` | Die Signatur liegt nicht neben dem Modell. Übergeben Sie sie mit `--signature FILE` |
| `--signature is required for a registry reference` | Ein Modell aus einer Registry hat keinen lokalen Signaturpfad. Geben Sie die Signaturdatei ausdrücklich an |
| `base64: invalid option -- d` | Älteres macOS: Verwenden Sie `base64 -D` |

## Was Sie gelernt haben

- `cigua sign` hasht jede Datei eines Modells in ein OMS-Manifest und signiert
  es, sodass eine geänderte, hinzugefügte oder entfernte Datei die
  Verifikation scheitern lässt.
- `cigua verify` vertraut nur den Schlüsseln, die Sie übergeben. Eine mit einem
  anderen Schlüssel erstellte Signatur oder eine bearbeitete Nutzlast scheitert
  als `CG-SC-003`.
- Die Schlüsselrotation ist ein wiederholtes `--key`, und `--ignore` nimmt
  Dateien auf eine Weise von der Signatur aus, die selbst signiert ist.

## Nächste Schritte

- Pull Requests anhand von Scans absichern und SARIF hochladen:
  [Ein Repository in der CI scannen](02-scan-in-ci.de.md).
- Nachweise signieren und ein manipulationsevidentes Audit-Log
  führen: [Compliance-Nachweise erzeugen](08-compliance-evidence.de.md).
- Was die Lieferkette außerdem abdeckt (Scannen, Attestierungen, Admission):
  [Architektur](../architecture.md) und die [Feature-Map](../feature-map.md).
