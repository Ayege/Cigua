<!-- translated from docs/guides/11-sign-and-verify-a-model.md at 7f668b7d6d7c2c44cd54b393cf05856da650c602 -->
# Signer et vérifier un modèle

Un fichier de modèle est du code que vous vous apprêtez à exécuter. Si quelqu'un
remplace un fichier de poids, ajoute un pickle ou modifie une configuration
entre l'entraînement et le déploiement, vous voulez le savoir avant qu'il soit
chargé. Dans ce guide, vous signez un répertoire de modèle avec votre propre
clé, vous le vérifiez, puis vous voyez Cigua repérer un fichier modifié, un
fichier ajouté, un fichier supprimé, une signature faite avec la clé d'un tiers
et une signature forgée. Chacun de ces cas échoue avec `CG-SC-003`, « Unsigned
or unverified model ».

> **Statut :** préversion. Construit à partir des sources et absent de v0.1, qui comprend le scanner et le contrôle CI.
>
> **Durée :** 10 minutes
>
> **Il vous faut :** les binaires de [Avant de commencer](README.fr.md#before-you-start)
> (`make build` suffit), `jq` et `python3`. Ni réseau, ni Docker, ni cluster.
>
> **Vous apprendrez :**
> - comment `cigua sign` consigne chaque fichier d'un modèle dans un manifeste
>   signé ;
> - comment `cigua verify` vérifie la signature et les fichiers, et ce que
>   signifie chaque échec ;
> - à faire tourner les clés et à exclure volontairement des fichiers de la
>   signature.

Toutes les commandes s'exécutent depuis la racine du dépôt. Elles écrivent dans
un même répertoire temporaire : définissez-le donc une fois dans votre shell :

```sh
export M=/tmp/cigua-model
mkdir -p $M/model
```

## Comment fonctionne la signature

`cigua sign` suit la structure
[OpenSSF model-signing](https://github.com/sigstore/model-transparency)
(OMS v1.0). Il calcule le condensat SHA-256 de chaque fichier du modèle, écrit
la liste des noms et des condensats dans une déclaration in-toto, et signe cette
déclaration avec votre clé ECDSA P-256 dans une enveloppe DSSE. Le condensat du
sujet couvre toute la liste ordonnée : un octet modifié, un fichier en plus ou
un fichier en moins le change.

`cigua verify` fait l'inverse. Il vérifie l'enveloppe au regard des clés
publiques auxquelles vous faites confiance, puis recalcule les condensats des
fichiers sur le disque et les compare à la liste signée. L'une ou l'autre
vérification peut échouer ; toutes deux signalent `CG-SC-003`.

## 1. Créer un modèle

Utilisez un petit substitut d'un véritable répertoire de modèle : une
configuration, un fichier de poids et un tokenizer.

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

Vous devriez voir :

```text
config.json
model.safetensors
tokenizer.json
```

Un vrai modèle fonctionne de la même façon, quels que soient sa taille et son
format.

## 2. Créer une clé de signature

```sh
./bin/cigua keygen --out $M/signer
```

Vous devriez voir :

```text
wrote /tmp/cigua-model/signer.key (keep secret) and /tmp/cigua-model/signer.pub
```

`signer.key` est la clé privée (mode de fichier 0600). Conservez-la dans le
coffre à secrets de votre CI ou dans un gestionnaire de clés. `signer.pub` est
la clé publique que vous remettez à tous ceux qui vérifient. Les deux sont des
fichiers PEM que cosign et Kyverno lisent aussi.

## 3. Signer le modèle

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

Vous devriez voir :

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

La signature est placée à côté du modèle sous le nom `<path>.sig.json`. Utilisez
`-o` pour l'écrire ailleurs. `cigua sign` refuse un répertoire contenant un lien
symbolique, parce qu'un lien pourrait pointer vers un fichier hors de
l'arborescence signée. Il ignore `.git`.

## 4. Regarder à l'intérieur de la signature

La charge utile de l'enveloppe est la déclaration signée, encodée en base64.
Décodez-la pour voir ce que vous avez signé :

```sh
jq -r .payload $M/model.sig.json | base64 -d |
  jq '{subject, resources: [.predicate.resources[] | {name, digest}]}'
```

Vous devriez voir :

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

Chaque fichier est listé avec son propre condensat. Le condensat du sujet est le
condensat de cette liste, et c'est la valeur que `cigua sign` a affichée sous
forme abrégée.

## 5. Vérifier le modèle

```sh
./bin/cigua verify $M/model --key $M/signer.pub
```

Vous devriez voir :

```text
OK /tmp/cigua-model/model: signature and contents verified
```

C'est la vérification à exécuter avant de charger ou de déployer un modèle.

## 6. Modifier un fichier

Modifiez une valeur de la configuration, comme pourrait le faire un attaquant
qui veut un comportement différent :

```sh
cp $M/model/config.json $M/config.json.orig
sed -i.bak 's/"num_labels": 2/"num_labels": 3/' $M/model/config.json && rm $M/model/config.json.bak
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

Vous devriez voir :

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: modified "config.json" (CG-SC-003)
exit 1
```

![Terminal : cigua verify affiche OK pour le modèle signé ; après la modification d'une valeur dans config.json, il affiche FAIL, nomme le fichier modifié avec CG-SC-003 et sort avec le code 1](../assets/guides/11-verify.png)

Le message nomme, entre guillemets, chaque fichier qui diffère des ressources
signées, jusqu'à huit de chaque sorte. Remettez l'original en place et le modèle
est de nouveau vérifié :

```sh
cp $M/config.json.orig $M/model/config.json
./bin/cigua verify $M/model --key $M/signer.pub
```

```text
OK /tmp/cigua-model/model: signature and contents verified
```

## 7. Ajouter ou supprimer un fichier

Un nouveau fichier est repéré aussi sûrement qu'un fichier modifié. Déposez un
pickle dans le répertoire du modèle, vérifiez, puis retirez-le :

```sh
printf 'not really a pickle\n' > $M/model/extra.pkl
./bin/cigua verify $M/model --key $M/signer.pub
rm $M/model/extra.pkl
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: added "extra.pkl" (CG-SC-003)
```

Sortez maintenant un fichier du répertoire, vérifiez, puis remettez-le :

```sh
mv $M/model/tokenizer.json $M/tokenizer.json
./bin/cigua verify $M/model --key $M/signer.pub
mv $M/tokenizer.json $M/model/tokenizer.json
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: removed "tokenizer.json" (CG-SC-003)
```

Les noms viennent des ressources de la signature, que la signature couvre : ils
ne sont donc lus qu'après vérification de la signature. Le condensat du
manifeste reste décisif : une liste de fichiers qui correspond mais un condensat
qui ne correspond pas échoue aussi.

## 8. Signer à nouveau avec une autre clé

Un attaquant capable de modifier les fichiers peut aussi exécuter `cigua sign`.
Il remplace les poids et substitue à la signature une signature faite avec sa
propre clé :

```sh
./bin/cigua keygen --out $M/attacker
printf 'poisoned weights\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/attacker.key -o $M/model.sig.json
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

Vous devriez voir :

```text
wrote /tmp/cigua-model/attacker.key (keep secret) and /tmp/cigua-model/attacker.pub
signed /tmp/cigua-model/model (3 files, manifest sha256:35f4cf6ded26) -> /tmp/cigua-model/model.sig.json
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

La signature est elle-même valide, mais seulement pour la clé de l'attaquant. La
vérification ne fait confiance qu'aux clés que vous passez avec `--key` : la
substitution échoue donc. C'est pourquoi la clé publique doit venir d'une source
que vous contrôlez, jamais d'un emplacement voisin du modèle.

Restaurez les poids et signez-les de nouveau avec votre propre clé :

```sh
printf 'fake weights for the guide\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/signer.key
```

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

## 9. Forger la signature

Sans la clé privée, l'autre possibilité de l'attaquant est de modifier la
déclaration signée pour qu'elle liste les condensats qu'il veut. Changez un
condensat dans la charge utile et conservez les anciens octets de signature :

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

Vous devriez voir :

```text
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

La signature couvre la charge utile : toute modification de celle-ci invalide
donc la signature. Signez de nouveau le modèle pour continuer :

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

## 10. Faire tourner les clés

`--key` peut être répété. Une signature est vérifiée dès qu'une des clés de
confiance correspond : pendant une rotation, vous faites donc confiance à la
fois à l'ancienne et à la nouvelle clé :

```sh
./bin/cigua keygen --out $M/signer-2026
./bin/cigua verify $M/model --key $M/signer-2026.pub --key $M/signer.pub
```

Vous devriez voir :

```text
wrote /tmp/cigua-model/signer-2026.key (keep secret) and /tmp/cigua-model/signer-2026.pub
OK /tmp/cigua-model/model: signature and contents verified
```

Signez les nouveaux modèles avec la nouvelle clé, et retirez l'ancienne clé
publique quand plus aucun modèle que vous déployez encore ne porte une ancienne
signature.

## 11. Exclure les fichiers susceptibles de changer

Certains fichiers, comme une fiche de modèle, changent après la signature sans
changer ce que fait le modèle. Excluez-les avec `--ignore`, qui prend un nom de
fichier ou un motif et peut être répété :

```sh
cat > $M/model/README.md <<'EOF'
# fraud-classifier
Fine-tuned BERT. Owner: ml-platform.
EOF
./bin/cigua sign $M/model --key $M/signer.key --ignore README.md
echo "Evaluation: F1 0.91 on the 2026-12 holdout." >> $M/model/README.md
./bin/cigua verify $M/model --key $M/signer.pub
```

Vous devriez voir :

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
OK /tmp/cigua-model/model: signature and contents verified
```

La liste d'exclusion fait partie de la déclaration signée : celui qui vérifie ne
peut donc pas l'élargir, et un attaquant non plus :

```sh
jq -r .payload $M/model.sig.json | base64 -d | jq -c .predicate.serialization
```

```text
{"allow_symlinks":false,"hash_type":"sha256","ignore_paths":["README.md"],"method":"files"}
```

Excluez le moins possible. Un fichier exclu n'est jamais vérifié : n'excluez
donc jamais rien que le modèle charge.

## 12. L'utiliser en CI et avant le déploiement

`cigua verify` se termine avec un code sur lequel votre pipeline peut agir :

| Code de sortie | Signification |
|---|---|
| 0 | La signature a été vérifiée avec une clé de confiance et tous les fichiers correspondent |
| 1 | `FAIL ... (CG-SC-003)` : une signature non fiable ou cassée, ou des fichiers modifiés |
| 2 | Une erreur d'utilisation, comme un `--key` manquant ou un fichier de signature illisible |

```sh
./bin/cigua verify $M/model; echo "exit $?"
```

```text
usage: cigua verify MODEL_PATH --key signer.pub [--signature model.sig.json]
exit 2
```

Une étape de déploiement tient donc en une ligne :
`cigua verify MODEL --key signer.pub` avant que le modèle soit poussé ou chargé.
Signez dans le job d'entraînement ou de release, où se trouve la clé privée, et
vérifiez partout ailleurs avec la seule clé publique.

## Pour aller plus loin

- **Modèles dans un registre.** `cigua verify` accepte aussi une référence de
  registre (`hf://`, `mlflow://`, `kfmr://`, `oci://` ou une URL https). Le
  modèle est téléchargé dans un répertoire temporaire et vérifié comme un modèle
  local. Passez le fichier de signature avec `--signature`, puisqu'il n'y a pas
  de `<path>.sig.json` local. Voir
  [Registres de modèles](../integrations.md#model-registries).
- **Admission dans Kubernetes.** Dans un cluster, un modèle est généralement
  livré sous forme d'image modelcar. Une `ScanPolicy` est transformée en
  `ImageValidatingPolicy` Kyverno qui vérifie la signature cosign et
  l'attestation de scan de l'image avant le démarrage d'un pod
  ([ADR-0005](../adr/0005-kyverno-imagevalidatingpolicy.md)). La paire de clés
  de l'étape 2 est au format que cosign lit.

## Nettoyage

```sh
rm -rf /tmp/cigua-model
```

## Dépannage

| Symptôme | Correction |
|---|---|
| `no signature verified against a trusted key` | La signature a été faite avec une clé que vous n'avez pas passée, ou la charge utile a été modifiée. Vérifiez que `--key` désigne la moitié publique de la clé qui a signé |
| `model contents do not match the signature: modified ...` (ou `added`, `removed`) | Les fichiers nommés ont été modifiés, ajoutés ou supprimés depuis la signature. Restaurez-les, ou signez à nouveau si la modification vient de vous |
| `symlink ... is not allowed in a signed model` | Remplacez le lien par le fichier qu'il désigne, ou sortez-le du répertoire du modèle |
| `open .../model.sig.json: no such file or directory` | La signature n'est pas à côté du modèle. Passez-la avec `--signature FILE` |
| `--signature is required for a registry reference` | Un modèle de registre n'a pas de chemin de signature local. Indiquez explicitement le fichier de signature |
| `base64: invalid option -- d` | macOS ancien : utilisez `base64 -D` |

## Ce que vous avez appris

- `cigua sign` consigne les condensats de chaque fichier d'un modèle dans un
  manifeste OMS et le signe : un fichier modifié, ajouté ou supprimé fait donc
  échouer la vérification.
- `cigua verify` ne fait confiance qu'aux clés que vous passez. Une signature
  faite avec une autre clé, ou une charge utile modifiée, échoue en `CG-SC-003`.
- La rotation des clés consiste à répéter `--key`, et `--ignore` exclut des
  fichiers de la signature d'une façon elle-même signée.

## Étapes suivantes

- Contrôler les pull requests à partir des scans et envoyer du SARIF :
  [Analyser un dépôt en CI](02-scan-in-ci.fr.md).
- Signer des preuves et tenir un journal d'audit infalsifiable sans que cela se
  voie : [Produire des preuves de conformité](08-compliance-evidence.fr.md).
- Ce que la chaîne d'approvisionnement couvre d'autre (scan, attestations,
  admission) : [architecture](../architecture.md) et la
  [carte des fonctionnalités](../feature-map.md).
