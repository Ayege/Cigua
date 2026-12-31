<!-- translated from docs/guides/08-compliance-evidence.md at 964debc799a5253c098e804ecc8b9774c7186d75 -->
# Produire des preuves de conformité

Les auditeurs et les équipes de gestion des risques demandent ce qui protège vos
systèmes d'IA et comment vous le savez. Dans ce guide, vous transformez ce que
Cigua enregistre déjà en un rapport de preuves signé pour l'EU AI Act :
politiques, scorecards de détecteurs, une AI-BOM, un registre des systèmes d'IA
et un journal d'audit infalsifiable sans que cela se voie. Vous vérifiez la
signature, faites échouer un job de CI par Cigua quand un contrôle présente une
lacune, rédigez des fiches système et voyez une falsification se faire prendre.

> **Remarque :** un rapport Cigua liste des **preuves et des lacunes nommées**.
> Ce n'est ni une certification, ni une opinion d'audit, ni une déclaration de
> conformité. Un évaluateur qualifié examine les preuves et leur périmètre.
> Cigua ne dit jamais « conforme ».

> **Statut :** préversion. Construit à partir des sources et absent de v0.1, qui comprend le scanner et le contrôle CI.
>
> **Durée :** 15 minutes
>
> **Il vous faut :** un clone du dépôt et `make build` exécuté une fois. Ni réseau, ni Docker, ni cluster
>
> **Vous apprendrez :**
> - à écrire et à vérifier un rapport de preuves OSCAL signé
> - à combler une lacune et à contrôler les lacunes en CI
> - comment le journal d'audit détecte la falsification

Toutes les commandes s'exécutent depuis la racine du dépôt. Elles écrivent dans
un même répertoire temporaire : définissez-le donc une fois dans votre shell :

```sh
export D=/tmp/cigua-evidence
mkdir -p $D
```

## 1. Lister les référentiels

```sh
./bin/cigua compliance frameworks
```

Vous devriez voir :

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

La première colonne est l'identifiant que vous passez à `--framework`. Ajoutez
`--controls` pour voir chaque contrôle et le nombre de détections qui le
servent :

```sh
./bin/cigua compliance frameworks --controls
```

```
owasp-llm-2025              OWASP Top 10 for LLM Applications                                                        2025                                                      10 controls
  owasp-llm-01              LLM01:2025 Prompt injection                                                              13 detection(s)
  owasp-llm-02              LLM02:2025 Sensitive information disclosure                                              10 detection(s)
...
```

## 2. Créer une clé de signature

Le rapport et le journal d'audit sont signés pour que personne ne puisse les
modifier sans être remarqué. Créez une paire de clés ECDSA P-256 :

```sh
./bin/cigua keygen --out $D/signer
```

Vous devriez voir :

```
wrote /tmp/cigua-evidence/signer.key (keep secret) and /tmp/cigua-evidence/signer.pub
```

Gardez `signer.key` privée. Donnez `signer.pub` à quiconque vérifie vos preuves.
La clé fonctionne aussi avec cosign et Kyverno.

## 3. Démarrer un journal d'audit

La tenue de registres (EU AI Act Art. 12) exige un journal de qui a fait quoi.
En production, le guard écrit ce journal pour chaque approbation, autorisation
et quarantaine (`cigua-guard -audit-log`). Ici, vous ajoutez deux
enregistrements à la main, puis vous signez un point de contrôle qui les
couvre :

```sh
./bin/cigua audit append --log $D/audit --actor alice --action approve --subject refund-42 --detail amount=500
./bin/cigua audit append --log $D/audit --actor bob --action quarantine --subject spiffe://acme.dev/ns/support/bot-7 --detail reason=exfil-attempt
./bin/cigua audit checkpoint --log $D/audit --key $D/signer.key
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

Vous devriez voir :

```
appended entry 1 (a98e5eb6b0260677)
appended entry 2 (27be141152bc63c0)
signed checkpoint at entry 2 (27be141152bc63c0)
OK /tmp/cigua-evidence/audit: 2 entries, 1 signed checkpoint(s), signed up to entry 2
```

Vos condensats diffèrent, parce que chaque entrée inclut son horodatage. Chaque
entrée contient le condensat de la précédente : le journal est donc une chaîne.
Le point de contrôle signe la tête de la chaîne.

## 4. Écrire le premier rapport de preuves

Indiquez à Cigua les preuves dont vous disposez et demandez l'EU AI Act :

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

Vous devriez voir :

```
eu-ai-act: 3 evidence, 5 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

Ce que prouve chaque entrée :

| Option | Preuve |
|---|---|
| `--register` | Votre registre des systèmes d'IA : propriétaire, finalité, niveau de risque, approbation et contrôles de chaque système |
| `--config` | SecurityProfiles et AgentPolicies : les règles que le guard applique, dont les approbations humaines |
| `--plugins` | Les détecteurs que le déploiement exécute |
| `--bench` | Les scorecards Bench : avec quelle qualité ces détecteurs sont mesurés |
| `--audit`, `--audit-key` | Le journal d'audit vérifié de l'étape 3 |
| `--key` | Signe le rapport |

Le répertoire de sortie contient trois fichiers :

| Fichier | Pour |
|---|---|
| `assessment-results.json` | Les machines : OSCAL 1.1.3, vérifié au regard du schéma NIST avant d'être écrit |
| `assessment-results.intoto.json` | Les vérificateurs : une déclaration in-toto signée DSSE portant sur le fichier OSCAL |
| `report.md` | Les personnes : les mêmes résultats sous forme de tableau |

Ouvrez `$D/eu-ai-act/report.md`. Chaque contrôle est **evidence**, **gap** ou
**not-applicable**, et chaque lacune dit exactement ce qui manque :

```
| eu-ai-act-art-9 | Art. 9 Risk management system | gap | posture: CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness [examples/compliance/register.yaml]; no redteam evidence |
| eu-ai-act-art-10 | Art. 10 Data and data governance | gap | no detection evidence for CG-DLP-003 |
| eu-ai-act-art-11 | Art. 11 Technical documentation | gap | no aibom evidence |
| eu-ai-act-art-12 | Art. 12 Record-keeping (automatic event logs) | evidence | 1 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | gap | no aibom evidence |
| eu-ai-act-art-14 | Art. 14 Human oversight | evidence | 2 evidence item(s) |
...
```

La lacune de l'Art. 9 est réelle et voulue : le registre d'exemple classe
`support-bot` à haut risque mais omet le contrôle `accuracy_robustness` que ce
niveau exige. Corrigez de telles lacunes dans votre registre ou votre
déploiement, jamais en les masquant.

## 5. Combler une lacune avec une AI-BOM

Les Art. 11 et Art. 13 exigent un inventaire des composants d'IA. Écrivez une
AI-BOM CycloneDX et ajoutez-la au rapport. Ici, le dépôt d'agent d'exemple tient
lieu de votre système :

```sh
./bin/cigua bom --path examples/clean-agent-repo > $D/aibom.json
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

Vous devriez voir deux contrôles de plus avec une preuve :

```
eu-ai-act: 5 evidence, 3 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

```
| eu-ai-act-art-11 | Art. 11 Technical documentation | evidence | 2 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | evidence | 2 evidence item(s) |
```

Les autres entrées fonctionnent de la même façon : `--redteam` prend un rapport
de `cigua redteam run --out` ([guide du red teaming](05-red-team.fr.md)), et
`--signed-model` prend un modèle signé avec `cigua sign`.

## 6. Vérifier le rapport

Celui qui reçoit le rapport le vérifie avec votre clé publique :

```sh
./bin/cigua compliance verify $D/eu-ai-act --key $D/signer.pub
```

Vous devriez voir :

```
OK /tmp/cigua-evidence/eu-ai-act: signature, digest and OSCAL 1.1.3 schema verified (framework eu-ai-act: 5 evidence, 3 gap, 3 not applicable)
```

![Terminal : le rapport de preuves est écrit, signé et vérifié, et les trois lacunes restantes sont listées](../assets/guides/08-report.png)

Voyez maintenant ce qui se passe si quelqu'un transforme une lacune en réussite.
Modifiez une copie du rapport :

```sh
cp -r $D/eu-ai-act $D/tampered
sed -i.bak 's/"not-satisfied"/"satisfied"/' $D/tampered/assessment-results.json
./bin/cigua compliance verify $D/tampered --key $D/signer.pub
```

Vous devriez voir :

```
FAIL /tmp/cigua-evidence/tampered: assessment-results.json was modified after signing (digest mismatch)
```

La commande se termine avec le code 1.

## 7. Faire échouer un job de CI quand un contrôle présente une lacune

Ajoutez `--fail-on-gap` pour faire du rapport un contrôle. Sans `-o`, le rapport
Markdown part sur la sortie standard :

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --fail-on-gap > $D/ci-report.md
echo "exit code: $?"
```

Vous devriez voir :

```
exit code: 1
```

`$D/ci-report.md` commence par l'avertissement et les décomptes :

```
# Evidence report: EU Artificial Intelligence Act (Regulation (EU) 2024/1689)

> This report lists evidence collected by Cigua and the gaps it found. It is not a certification, an audit opinion or a statement of conformity with any framework or law. A qualified assessor must review the evidence and the scope.
...
| evidence | 5 |
| gap | 3 |
| not-applicable | 3 |
```

Publiez le fichier comme artefact de CI pour que les relecteurs voient quelle
lacune a fait échouer le job.

## 8. Rédiger des fiches système

Une fiche système décrit un système d'IA pour les personnes qui en sont
responsables, l'approuvent ou l'utilisent. Rédigez-en une par système du
registre :

```sh
./bin/cigua compliance cards --register examples/compliance/register.yaml \
  --bom $D/aibom.json --bench bench/scorecards -o $D/cards
```

Vous devriez voir :

```
2 system card(s) written to /tmp/cigua-evidence/cards
```

`$D/cards` contient une fiche Markdown et une fiche JSON pour `support-bot` et
pour `code-review-agent`. Chaque fiche reprend les champs du registre, les
composants de l'AI-BOM, les résultats Bench, les campagnes de red teaming, les
constats de posture ouverts et les lacunes de documentation. La fin de
`support-bot.md` :

```
## Red teaming

No campaign.

## Open posture findings

- CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness

## Documentation gaps

- no red-team campaign
```

## 9. Détecter un enregistrement d'audit falsifié

Faites passer l'approbation d'Alice de 500 à 5000, comme pourrait le faire
quelqu'un qui couvre ses traces :

```sh
sed -i.bak 's/"amount":"500"/"amount":"5000"/' $D/audit/entries.jsonl
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

Vous devriez voir :

```
FAIL /tmp/cigua-evidence/audit:
  - entry 1 was modified (hash mismatch)
```

`audit verify` détecte aussi les entrées insérées, réordonnées et supprimées,
une chaîne réécrite et un point de contrôle signé par une clé à laquelle vous ne
faites pas confiance.

> **Avertissement :** dans un fichier local, les entrées ajoutées après le
> dernier point de contrôle peuvent être coupées sans laisser de trace. En
> production, stockez le journal sur S3 Object Lock (`--log s3://...`) ou ancrez
> les points de contrôle dans un journal de transparence (`--rekor`). Voir
> [Journal d'audit](../compliance.md#audit-log).

## Nettoyage

```sh
rm -rf /tmp/cigua-evidence
```

## Dépannage

| Symptôme | Correction |
|---|---|
| `flag provided but not defined: -o` de `cigua bom` | `bom` écrit sur la sortie standard. Redirigez-la : `cigua bom --path DIR > aibom.json` |
| L'Art. 12 affiche `no audit evidence` | Passez à la fois `--audit` et `--audit-key` |
| L'Art. 12 affiche `audit log has N entries but no valid signed checkpoint` | Signez d'abord un point de contrôle : `cigua audit checkpoint --log DIR --key signer.key`. Un journal non signé n'est pas une preuve |
| `compliance verify` échoue avec `digest mismatch` | Le fichier OSCAL a changé après la signature. Réécrivez le rapport avec `--key` |
| `compliance verify` échoue sur la signature | Vous avez passé la mauvaise clé publique. Utilisez le `.pub` correspondant au `.key` qui a signé |
| Tous les contrôles de détection sont des lacunes | Passez `--plugins` avec le fichier de plugins de votre déploiement, et `--config` avec vos profils. Les détections qu'un profil désactive ne comptent pas |

## Ce que vous avez appris

- Un rapport de preuves Cigua associe chaque contrôle à une preuve, à une lacune
  nommée ou à une raison pour laquelle il ne s'applique pas. C'est un document
  OSCAL signé et valide au regard du schéma, pas une déclaration de conformité.
- Vous comblez les lacunes en ajoutant de vraies preuves (`--bom`, `--redteam`,
  un registre complet), et `--fail-on-gap` fait du rapport un contrôle CI.
- Le journal d'audit et le rapport détectent tous deux la falsification avec
  votre clé publique.

## Étapes suivantes

- Voir le même rapport et le même journal d'audit dans la console web :
  [Utiliser la console web](07-console.fr.md).
- Gardez à jour les données sur les menaces sur lesquelles reposent vos preuves
  de posture :
  [Tenir à jour le renseignement sur les menaces](09-keep-threat-intel-current.fr.md).
- Référence : [Gouvernance, risques et conformité](../compliance.md) couvre tous
  les types de preuve, les champs du registre, les règles par niveau et le
  stockage du journal d'audit.
- Conception : [ADR-0021](../adr/0021-oscal-compliance-evidence.md).
