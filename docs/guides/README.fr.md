<!-- translated from docs/guides/README.md at 803c050c552771267a650410064e4bd67a0b632b -->
# Guides Cigua

Des guides pas à pas pour les personnes qui utilisent Cigua afin de sécuriser
des applications et des agents IA, et des guides pratiques pour celles qui le
modifient. Chaque guide couvre une tâche, du début à la fin, sur votre propre
machine.

Vous découvrez Cigua ? Commencez par la
[prise en main](01-getting-started.fr.md). Les guides suivants sont indépendants :
vous pouvez aller directement à celui qu'il vous faut :

- **Vous livrez une application LLM :** guides 3, 5 et 13.
- **Vous construisez des agents ou des outils MCP :** guides 4, 9, 13 et 21.
- **Vous êtes responsable de la CI ou de la chaîne d'approvisionnement :**
  guides 2, 6, 9 et 11.
- **Vous dirigez une équipe plateforme ou sécurité :** guides 6, 7, 8 et 12.
- **Vous voulez contribuer :** le guide 10, puis les autres
  [guides pratiques](#how-tos-for-contributors-and-maintainers), guides 14 à 20.

### Guides pour les utilisateurs

Les tâches des personnes qui exécutent Cigua. La **v0.1** comprend le scanner et
le contrôle CI : guides 1 et 2. Tous les autres guides traitent d'une
**préversion**, compilée depuis les sources et ne faisant pas partie de la v0.1.

| # | Guide | Vous allez | Durée | État |
|---|---|---|---|---|
| 1 | [Prise en main](01-getting-started.fr.md) | Compiler Cigua, lire un constat, vérifier la couverture, puis analyser et corriger votre propre projet | 20 min | v0.1 |
| 2 | [Analyser un dépôt en CI](02-scan-in-ci.fr.md) | Contrôler les pull requests selon les résultats d'analyse, envoyer le SARIF et écrire votre propre profil | 20 min | v0.1 |
| 3 | [Protéger une application LLM](03-protect-an-llm-app.fr.md) | Placer le guard devant un LLM et le voir bloquer une injection et masquer des données personnelles | 15 min | Préversion |
| 4 | [Sécuriser un agent](04-secure-an-agent.fr.md) | Contrôler les appels d'outils d'un agent avec une `AgentPolicy`, des approbations et l'arrêt d'urgence | 20 min | Préversion |
| 5 | [Soumettre votre application au red teaming](05-red-team.fr.md) | Attaquer votre propre point de terminaison, lire le score de risque et bloquer les régressions | 15 min | Préversion |
| 6 | [Inventaire et posture](06-inventory-and-posture.fr.md) | Trouver les actifs IA dans votre code, écrire un AI-BOM et vérifier des règles de posture | 10 min | Préversion |
| 7 | [Utiliser la console web](07-console.fr.md) | Ouvrir la console : traiter ce qui demande votre attention, décider des approbations, examiner les appels d'outils, les routes et la chaîne d'approvisionnement | 20 min | Préversion |
| 8 | [Produire des preuves de conformité](08-compliance-evidence.fr.md) | Écrire un rapport de preuves signé, des fiches système et un journal d'audit à falsification détectable | 15 min | Préversion |
| 9 | [Garder le renseignement sur les menaces à jour](09-keep-threat-intel-current.fr.md) | Rafraîchir les avis de sécurité, voir le guard arrêter des installations malveillantes, typosquattées et hallucinées, fonctionner hors ligne et de façon planifiée | 15 min | Préversion |
| 11 | [Signer et vérifier un modèle](11-sign-and-verify-a-model.fr.md) | Signer un répertoire de modèle, le vérifier, et voir un fichier modifié, ajouté ou supprimé, une clé non fiable et une signature forgée échouer avec CG-SC-003 | 10 min | Préversion |
| 12 | [Rechercher des constats et des décisions](12-search-findings-and-decisions.fr.md) | Enregistrer les constats et les décisions d'un guard, puis les rechercher, les expliquer, les compter et les exporter avec `cigua findings` et `cigua decisions` | 15 min | Préversion |
| 13 | [Inspecter des images, des documents et de l'audio](13-inspect-images-documents-and-audio.fr.md) | Joindre des PDF et des images à des prompts et à des réponses MCP, voir bloquées les instructions cachées et les données personnelles contenues dans les fichiers, et traiter les parties qu'aucun extracteur ne peut lire | 15 min | Préversion |
| 21 | [Essayer le contrôle de flux](21-try-flow-control.fr.md) | Voir le guard local laisser passer un appel propre, retenir un appel choisi par une page web et en libérer un après approbation | 5 min | Préversion |
| 22 | [Suivre un incident depuis un actif](22-follow-an-incident.md) | Regrouper un appel retenu avec le contenu dont il a tiré un argument, lire pourquoi l'incident a sa priorité, et aller d'un actif à ses constats et incidents, puis revenir | 10 min | Préversion |

### Guides pratiques pour les contributeurs et les mainteneurs

Les tâches des personnes qui modifient Cigua : un plugin, le catalogue, une
règle, un fournisseur, une version.
Les guides 10, 14, 16, 17 et 20 étendent une préversion.

| # | Guide | Vous allez | Durée |
|---|---|---|---|
| 10 | [Écrire un plugin détecteur](10-write-a-detector-plugin.md) | Ajouter votre propre détection en Python, la vérifier, l'exécuter derrière le guard et la mesurer avec Bench | 30 min |
| 14 | [Écrire un plugin détecteur en Go](14-write-a-go-detector-plugin.md) | Construire un détecteur d'IBAN dans son propre module Go, réussir `cigua plugin verify`, masquer avec lui derrière le guard et le tester unitairement | 30 min |
| 15 | [Ajouter un identifiant de détection](15-add-a-detection-id.md) | Ajouter une entrée au catalogue, satisfaire les tests de correspondance du catalogue, ajouter des échantillons de conformité et la voir dans `cigua catalog` et la couverture | 20 min |
| 16 | [Écrire une règle de posture](16-write-a-posture-rule.md) | Écrire une règle de posture Rego sur l'inventaire, tester ses deux côtés et la voir se déclencher avec `cigua posture` | 20 min |
| 17 | [Ajouter un fournisseur LLM](17-add-an-llm-provider.md) | Trouver les fichiers, les fonctions et les tests à modifier pour une nouvelle route de fournisseur, un format d'échange ou une cible de red teaming | 30 min |
| 18 | [Publier une version](18-cut-a-release.md) | Incrémenter les versions, répéter le chart, poser le tag et vérifier les binaires signés, les images, le chart et le SDK comme le font les utilisateurs | 1 heure |
| 19 | [Rédiger un ADR](19-write-an-adr.md) | Décider si un changement nécessite un ADR, puis le numéroter, le rédiger, l'indexer, le vérifier et l'amender | 15 min |
| 20 | [Ajouter un canal d'alerte](20-add-an-alert-channel.md) | Ajouter un canal Discord en commençant par le test, puis voir un store en fonctionnement livrer une alerte à un substitut de Discord | 30 min |

## Avant de commencer

Chaque guide s'exécute en local. Il vous faut :

- Go 1.21 ou ultérieur (le build récupère la chaîne d'outils figée), `git`,
  `make` et `curl`.
- Un clone de ce dépôt. Exécutez toutes les commandes depuis sa racine.
- Les binaires, compilés une fois :

  ```sh
  make build
  go build -o bin/cigua-guard ./cmd/cigua-guard
  go build -o bin/mockllm ./hack/mockllm
  go build -o bin/mockmcp ./hack/mockmcp
  (cd plugins/coraza-detector && go build -o ../../bin/coraza-detector .)
  ```

  `make build` suffit pour les guides 1, 2, 6, 8, 11 et 15 à 21 ; il compile aussi `toy-detector` et `toy-extractor`, qu'exécutent les guides 12 et 13. Les autres utilisent également :
  - `cigua-guard`, le guard intégré au cluster, exécuté en local (guides 3, 4,
    7, 12 et 13) ;
  - `mockllm` et `mockmcp`, de petits substituts d'une API LLM et d'un serveur
    MCP, de sorte que vous n'avez besoin d'aucune clé d'API (guides 3, 4, 5, 9,
    10 et 14) ;
  - `coraza-detector`, le plugin détecteur OWASP Coraza + Core Rule Set
    (guide 3).
- `jq` pour les guides 3, 4, 9, 11, 12, 13, 14 et 20, et [`uv`](https://docs.astral.sh/uv/) pour le guide 10.
- Pour le guide 18 (une publication de version) : des droits de mainteneur,
  `helm` et `cosign`. Son test n'exécute que les étapes locales : la répétition
  du chart et les faits qu'il cite.

Aucun guide ne nécessite Docker, Kubernetes ou un accès réseau, sauf mention
contraire. Les étapes qui requièrent un cluster sont marquées
**Pour aller plus loin** et renvoient à la documentation de référence.

## Comment ces guides restent exacts

Chaque commande et chaque sortie de ces guides provient d'une exécution réelle,
de même que chaque image. Un script de test par guide, dans
[`hack/docs/guides/`](../../hack/docs/guides/), exécute les mêmes commandes dans
le même ordre et vérifie la sortie que montre le guide. Exécutez-les tous avec :

```sh
make docs-test
```

Les identifiants, les heures, les chemins et les empreintes diffèrent d'une
exécution à l'autre, et `...` ou `…` signale un passage omis ou abrégé ; votre
sortie ne correspondra donc pas à un bloc caractère pour caractère : les tests
vérifient les parties qui restent identiques.

## Mettre à jour ou ajouter un guide

Les fichiers Markdown de ce dossier sont la seule source. Les mêmes fichiers
s'affichent sur GitHub et sur le site de documentation ; vous ne modifiez donc
jamais rien deux fois.

Pour modifier un guide :

1. Modifiez `docs/guides/NN-name.md`. Sur le site, l'icône en forme de crayon en
   haut de chaque page ouvre ce fichier sur GitHub.
2. Si vous avez changé une commande ou sa sortie, changez la même étape dans
   `hack/docs/guides/NN-name.sh`, et exécutez-le :
   `bash hack/docs/guides/NN-name.sh`.
3. Si une image montre une sortie qui a changé, générez-la de nouveau depuis la
   racine du dépôt : `vhs hack/docs/guides/tapes/NN-name.tape`. Ouvrez le PNG et
   vérifiez-le avant de le committer. Chaque tape charge son apparence depuis
   `hack/demo/theme.tape` (la palette Palm canopy,
   [guide de la marque](../brand.md#recordings-and-charts)) ; une tape ne
   définit que sa taille et sa vitesse de frappe.
4. Prévisualisez le site avec `make docs-serve` et ouvrez
   <http://127.0.0.1:8000>. Les pages se rechargent à l'enregistrement.

Pour ajouter un guide, il faut aussi :

- reprendre la forme d'un guide existant : l'encadré Durée, Il vous faut et Vous
  apprendrez, des étapes numérotées, un bloc « Vous devriez voir » après chaque
  commande, puis Dépannage, Ce que vous avez appris et Étapes suivantes ;
- ajouter un script de test `hack/docs/guides/NN-name.sh` qui commence par
  `source "$(dirname "$0")/lib.sh"` et se termine par `pass` ;
- ajouter le guide à son tableau ci-dessus et à `nav` dans
  [`mkdocs.yml`](../../mkdocs.yml).

## Publier

Le site est construit à partir de `docs/` avec MkDocs
([ADR-0034](../adr/0034-documentation-site.md)). Vous ne publiez pas à la main.
Sur chaque pull request, le workflow `docs` construit le site avec une
vérification stricte des liens et exécute `make docs-test`. Lorsque le
changement est fusionné dans `main`, le workflow publie le site sur GitHub
Pages, mais uniquement si les deux vérifications réussissent.

Pour construire le site en local, comme le fait la CI, exécutez
`make docs-site`. La sortie va dans `site/`, que git ignore.

## Référence

Les guides vous montrent comment accomplir une tâche. Pour le fonctionnement de
chaque partie et toutes les options, consultez la documentation de référence :
[guard d'exécution](../runtime-guard.md) ·
[sécurité des agents](../agent-security.md) ·
[red teaming](../red-teaming.md) ·
[inventaire et posture](../inventory-posture.md) ·
[comment Cigua reste à jour](../threat-intel.md) ·
[console](../console.md) ·
[conformité](../compliance.md) ·
[recherche](../query.md) ·
[exploitation](../operations.md).
