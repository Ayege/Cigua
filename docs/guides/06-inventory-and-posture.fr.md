<!-- translated from docs/guides/06-inventory-and-posture.md at 950a7a418d3ce1116505834e81a5043e5aea4293 -->
# Trouver vos actifs d'IA et corriger les problèmes de posture

Vous listez chaque modèle, serveur MCP, Agent Skill, prompt et fichier
AGENTS.md d'une arborescence source, vous les exportez sous forme d'AI-BOM
CycloneDX et vous les vérifiez au regard de règles de posture et d'un
renseignement sur les menaces à jour. Vous corrigez ensuite un constat et
contrôlez le reste en CI. On ne peut pas protéger des actifs d'IA dont on ignore
l'existence, et la plupart des incidents d'IA commencent par une erreur de
configuration, pas par une attaque exotique.

> **Statut :** préversion. Construit à partir des sources et absent de v0.1, qui comprend le scanner et le contrôle CI.
>
> **Durée :** 10 minutes (plus environ une minute pour le téléchargement du renseignement sur les menaces)
>
> **Il vous faut :** un dépôt construit (`make build`) ; un accès réseau pour l'étape 6
>
> **Vous apprendrez :**
> - à inventorier les actifs d'IA et à écrire une AI-BOM
> - à lire, corriger et contrôler les constats de posture
> - à détecter les paquets d'IA vulnérables et malveillants

Toutes les commandes s'exécutent depuis la racine du dépôt, sur les dépôts
d'exemple de [`examples/`](../../examples/). Pointez `--path` vers votre propre
dépôt quand vous serez prêt.

## 1. Inventorier un dépôt

```sh
./bin/cigua inventory examples/vulnerable-agent-repo
```

Le dossier peut aussi être donné avec `--path DIR`, une fois par dossier. Un
dossier qui n'existe pas est une erreur, pas une liste vide.

Vous devriez voir :

![Sortie de cigua inventory : un tableau de huit actifs d'IA avec type, nom, emplacement, source et propriétés clés](../assets/guides/06-inventory.png)

```
KIND        NAME            LOCATION                SOURCE      KEY PROPERTIES
agents_md   AGENTS.md       AGENTS.md               filesystem  []
mcp_server  remote-crm      .mcp.json#remote-crm    filesystem  [transport=http]
mcp_server  filesystem      .mcp.json#filesystem    filesystem  [transport=stdio]
mcp_server  installer       .mcp.json#installer     filesystem  [transport=stdio]
mcp_server  github          .mcp.json#github        filesystem  [secrets_in_config=true transport=stdio]
model       classifier.pkl  models/classifier.pkl   filesystem  []
prompt      support.prompt  prompts/support.prompt  filesystem  []
skill       pdf-helper      skills/pdf-helper       filesystem  [trust=unknown]
8 assets
```

Cigua lit les configurations de clients MCP (Claude, Cursor, VS Code), les
fichiers de modèle, les jeux de données, les skills, les AGENTS.md et les
prompts, ainsi que les modèles que nomment le code, la configuration et les
scripts (ce dépôt n'en nomme aucun). Une note sous le tableau compte les
fichiers dont les modèles ne sont pas listés, comme les tests. Les propriétés
clés laissent déjà entrevoir des problèmes : un secret dans une configuration
MCP, un serveur MCP en HTTP simple, un skill que personne n'a examiné.

## 2. Obtenir l'inventaire en JSON

Utilisez le JSON quand un script ou un autre outil consomme l'inventaire.

```sh
./bin/cigua inventory --format json --path examples/vulnerable-agent-repo \
  | grep -A9 '"Kind": "model"'
```

Vous devriez voir :

```
    "Kind": "model",
    "Name": "classifier.pkl",
    "Location": "models/classifier.pkl",
    "Digest": "sha256:d85f11d3b14c58d436e648dc17066b3f50bb66e9e7a11295a2942ec19a29d5ea",
    "Source": "filesystem",
    "Properties": {
      "format": "pkl",
      "signed": "false"
    },
    "Discovered": "2026-12-02T18:11:28.147874-04:00"
```

Chaque actif de type fichier porte un condensat SHA-256 : vous pouvez ainsi
savoir quand un modèle ou un AGENTS.md change.

## 3. Écrire une AI-BOM

Une AI-BOM est une nomenclature des composants d'IA. Cigua écrit du CycloneDX
1.7, le format que les outils SBOM et les auditeurs lisent déjà.

```sh
mkdir -p /tmp/cigua-guide
./bin/cigua bom --path examples/vulnerable-agent-repo > /tmp/cigua-guide/ai-bom.json
grep -E '"(specVersion|type)"' /tmp/cigua-guide/ai-bom.json | sort | uniq -c
```

Vous devriez voir :

```
   1           "type": "application",
   5       "type": "application"
   3       "type": "file"
   1       "type": "machine-learning-model"
   1   "specVersion": "1.7",
```

Les serveurs MCP sont des composants `application`, le modèle est un
`machine-learning-model`, et les skills, prompts et AGENTS.md sont des
composants `file`. L'entrée `application` supplémentaire est Cigua lui-même,
indiqué comme l'outil qui a produit la BOM. Quand des fichiers n'ont pas été
lus, ou qu'une source a échoué, la BOM le dit aussi : son entrée `compositions`
vaut `unknown`, parce que ces fichiers peuvent nommer un modèle ou non, et la
propriété de métadonnées `cigua:not_read` les nomme. Joignez ce fichier à une
release, ou confiez-le à votre outillage SBOM.

## 4. Évaluer la posture

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo
```

Vous devriez voir :

```
SEVERITY  DETECTION   LOCATION               SOURCE   MESSAGE
high      CG-POS-003  .mcp.json#github       posture  mcp_server github has plaintext secrets in its configuration
medium    CG-POS-002  .mcp.json#remote-crm   posture  MCP server remote-crm uses plaintext HTTP
medium    CG-POS-005  models/classifier.pkl  posture  model classifier.pkl has no verified signature
medium    CG-POS-007  skills/pdf-helper      posture  agent skill pdf-helper is not trusted (state "unknown")

8 assets, 4 posture findings
note: no threat-intel cache; run `cigua intel sync` to check AI packages and MCP servers for known vulnerabilities
```

Chaque constat nomme une règle (`CG-POS-*`), l'actif et ce qui ne va pas. Les
règles sont en Rego, le même bundle de politiques que celui utilisé par le
cluster. La liste complète figure dans la
[référence de l'inventaire et de la posture](../inventory-posture.md#posture-rules-rego-ciguaposture).
La `note` disparaît une fois que vous avez synchronisé le renseignement sur les
menaces à l'étape 6.

## 5. Corriger un constat : faire confiance à un skill examiné

Le dépôt d'exemple propre a un seul constat : son skill n'a jamais été évalué.

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

Vous devriez voir :

```
SEVERITY  DETECTION   LOCATION              SOURCE   MESSAGE
medium    CG-POS-007  skills/release-notes  posture  agent skill release-notes is not trusted (state "unknown")

6 assets, 1 posture findings
...
```

Analysez le skill. Si l'analyse réussit, Cigua l'enregistre comme fiable, lié au
condensat de son contenu :

```sh
./bin/cigua skill evaluate --store /tmp/cigua-guide/trust.json \
  examples/clean-agent-repo/skills/release-notes
```

Vous devriez voir :

```
No findings.

skill release-notes sha256:409305b01c86: trusted (scan passed)
```

Cigua affiche aussi une `note:` indiquant qu'il n'y a pas de flux d'indicateurs
de skills dans le cache : aucun flux de
[skills malveillants connus](../threat-intel.md#known-malicious-skills) n'est
encore publié.

Relancez la posture avec le même magasin de confiance :

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

Vous devriez voir :

```
No findings.

6 assets, 0 posture findings
...
```

Comme la confiance est liée au condensat, toute modification du skill le rend à
nouveau non fiable jusqu'à ce que quelqu'un le réévalue. Un skill qui échoue à
l'analyse est enregistré comme `revoked` : essayez avec
`examples/vulnerable-agent-repo/skills/pdf-helper`, qui se termine avec le code
`1` et `revoked (scan failed: 3 finding(s))`.

> **Remarque :** sans `--store` ni `--trust-store`, les deux commandes utilisent
> `.cigua/trust.json` dans le répertoire courant. C'est ce que vous voulez dans
> votre propre dépôt, où vous versionnez le magasin de confiance.

## 6. Vérifier les paquets d'IA au regard du renseignement sur les menaces

La posture peut signaler des paquets d'IA et des serveurs MCP présentant des
vulnérabilités connues ou des signalements de logiciel malveillant. Téléchargez
d'abord les avis à jour d'[OSV.dev](https://osv.dev) dans un cache local :

```sh
./bin/cigua intel sync --path examples/vulnerable-agent-repo
```

Vous devriez voir (les nombres changent à mesure que des avis sont publiés) :

```
66 packages checked; 1913 advisories cached in /Users/you/Library/Caches/cigua/intel (1913 new, 0 updated)

ID                   SEVERITY  KIND           PACKAGES                                                   SUMMARY
GHSA-26p8-2jq9-3vq9  critical  vulnerability  PyPI:mlflow                                                MLflow vulnerable to remote code execution on unauthenticated servers ...
...
```

La synchronisation n'envoie à OSV que des noms de paquets, des écosystèmes et
des versions. Ensuite, `inventory`, `posture` et `bom` fonctionnent hors ligne à
partir du cache.

Créez maintenant une petite application qui fige deux paquets d'IA :

```sh
mkdir -p /tmp/cigua-guide/app
printf 'litellm==1.82.7\ntransformers==4.30.0\nrequests==2.32.3\n' \
  > /tmp/cigua-guide/app/requirements.txt
./bin/cigua posture --path /tmp/cigua-guide/app
```

Vous devriez voir :

![cigua posture signale transformers et litellm comme vulnérables connus et litellm 1.82.7 comme malveillant](../assets/guides/06-posture.png)

```
SEVERITY  DETECTION   LOCATION                       SOURCE   MESSAGE
critical  CG-POS-012  requirements.txt#transformers  posture  PyPI transformers 4.30.0 has 29 known vulnerabilities (GHSA-29pf-2h5f-8g72, GHSA-37mw-44qp-f5jm, ...
critical  CG-POS-012  requirements.txt#litellm       posture  PyPI litellm 1.82.7 has 20 known vulnerabilities (GHSA-3cv6-jpf6-8222, GHSA-4g5m-c9r5-49xf, GHSA-...
critical  CG-POS-013  requirements.txt#litellm       posture  PyPI package litellm is reported malicious (MAL-2026-2144)

2 assets, 3 posture findings
```

`CG-POS-012` signifie des vulnérabilités connues. `CG-POS-013` signifie un
signalement de logiciel malveillant : litellm 1.82.7 était une version
compromise. `requests` n'est pas un paquet d'IA : Cigua le laisse donc aux
scanners généralistes tels qu'osv-scanner.

Pour voir ce que le cache sait d'un paquet :

```sh
./bin/cigua intel list --package litellm --malicious
```

Vous devriez voir :

```
ID             SEVERITY  KIND       PACKAGES      SUMMARY
MAL-2026-2144  critical  MALICIOUS  PyPI:litellm  Malicious code in litellm (PyPI)

1 of 1913 cached advisories (last sync 2026-12-02T22:00:03Z)
```

> **Avertissement :** figez les versions. Cigua a besoin de la version installée
> pour faire correspondre les vulnérabilités et les versions compromises. Un
> paquet non figé n'est signalé que si toutes ses versions sont malveillantes.

## 7. Contrôler la posture en CI

`--fail-on` fixe la sévérité la plus basse qui fait échouer la commande :

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo --fail-on high
echo "exit code: $?"
```

Vous devriez voir les quatre constats de l'étape 4, puis :

```
exit code: 1
```

Le constat `high` de secret en clair fait échouer le contrôle. Utilisez
`--fail-on critical` pour commencer en douceur, et durcissez le seuil une fois
l'arriéré corrigé.

## 8. Écrire des PolicyReports

Les outils Kubernetes tels que le Policy Reporter de Kyverno lisent le format
PolicyReport `wgpolicyk8s.io`. Écrivez les constats dans ce format :

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo \
  --policyreport /tmp/cigua-guide/policyreport.yaml
head -17 /tmp/cigua-guide/policyreport.yaml
```

Vous devriez voir le tableau des constats, puis `PolicyReports written to
/tmp/cigua-guide/policyreport.yaml`, puis :

```
apiVersion: wgpolicyk8s.io/v1alpha2
kind: ClusterPolicyReport
metadata:
  labels:
    app.kubernetes.io/managed-by: cigua
  name: cigua-ai-posture
results:
- category: AI posture
  message: mcp_server github has plaintext secrets in its configuration
  policy: CG-POS-003
  properties:
    asset_id: mcp_server-e09e65c89cf7
    asset_kind: mcp_server
    location: .mcp.json#github
    remediation: Move secrets to a secret store and reference them.
  result: fail
  rule: Plaintext secrets in AI workload configuration
```

Chaque résultat porte une remédiation. Dans un cluster, l'opérateur Cigua tient
ces rapports à jour pour vous.

## Pour aller plus loin : clusters, trafic et cloud

Non exécuté par ce guide. Les mêmes commandes `inventory`, `bom` et `posture`
acceptent d'autres sources :

| Option | Découvre |
|---|---|
| `--cluster` | Les serveurs de modèles, passerelles LLM, serveurs MCP et agents du cluster du kubeconfig courant |
| `--otlp spans.jsonl --gateway-host HOST` | Les appels LLM vus dans les spans OpenTelemetry, y compris ceux qui contournent votre passerelle |
| `--custodian DIR` | Les ressources SageMaker, Bedrock, Azure OpenAI et Vertex AI issues de la sortie de Cloud Custodian |

Voir la [référence de l'inventaire et de la posture](../inventory-posture.md)
pour ce que trouve chaque source. En CI, l'action `actions/scan` exécute la
vérification du renseignement sur les menaces quand vous définissez
`intel: "true"`.

## Dépannage

| Symptôme | Correction |
|---|---|
| `note: no threat-intel cache` | Exécutez `./bin/cigua intel sync`. Pointez les autres commandes vers un cache autre que celui par défaut avec `--intel-dir`. |
| `note: models and servers named only in these files ...` | Normal pour une arborescence dont les tests nomment des modèles, ou avec une liste de plus de 40 modèles : [ce qui est laissé de côté](../inventory-posture.md#what-the-filesystem-source-does-not-list). Cisco AI BOM lit le code avec un modèle de langage ; ajoutez sa sortie avec `--aibom`. Pour `configuration files too large or not readable`, rendez le fichier lisible, ou ramenez-le sous 5 MiB. |
| `intel sync` dépasse le délai ou échoue | Il a besoin de `https://api.osv.dev`. Derrière un proxy ou hors ligne, utilisez `--osv-url` avec un miroir, ou copiez un répertoire de cache synchronisé et passez `--intel-dir`. |
| Pas de `CG-POS-012` pour un paquet que vous savez vulnérable | Figez la version exacte, et vérifiez que le paquet est listé dans [`catalog/ai-packages.yaml`](../../catalog/ai-packages.yaml). Les dépendances générales sont hors périmètre. |
| Un skill reste non fiable après `skill evaluate` | Passez le même fichier à `--store` et `--trust-store`. Vérifiez aussi que vous n'avez pas modifié le skill après l'avoir évalué. |

## Ce que vous avez appris

- `inventory` liste vos actifs d'IA ; `bom` les écrit sous forme d'AI-BOM
  CycloneDX 1.7.
- `posture` transforme l'inventaire en constats que vous pouvez corriger,
  contrôler avec `--fail-on` et exporter en PolicyReports.
- `intel sync` ajoute à la posture les paquets d'IA et serveurs MCP vulnérables
  et malveillants, et les exécutions suivantes fonctionnent hors ligne.

## Étapes suivantes

- Gardez à jour les avis à l'origine de ces constats, hors ligne ou selon un
  calendrier :
  [Tenir à jour le renseignement sur les menaces](09-keep-threat-intel-current.fr.md).

- [Utiliser la console](07-console.fr.md) : voir l'inventaire, la posture et la
  couverture dans le navigateur.
- [Faire du red teaming sur votre application LLM](05-red-team.fr.md) : attaquez
  les points de terminaison que vous avez trouvés.
- [Référence de l'inventaire et de la posture](../inventory-posture.md) : toutes
  les sources, règles et sorties.
