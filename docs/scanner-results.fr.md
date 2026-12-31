<!-- translated from docs/scanner-results.md at a3accdb119f079b5962620d8e9708bfc60ede0c7 -->
# Résultats détaillés du scanner

Le [README](../README.fr.md#results) donne le tableau des scores en un seul
tableau. Cette page donne [chaque comparaison](#the-scoreboard-every-row) et
chaque exécution qui les fonde : ce qui a été mesuré, sur quels fichiers, face à
quels scanners, et ce qui a changé après chaque correction. Chaque rapport sous
[`bench/reports/`](../bench/reports/) indique les versions, les réglages, les
intervalles à 95% et les tests.

Deux sortes de chiffres apparaissent ici, et elles sont tenues séparées :

- **Évalués une seule fois, sur des fichiers qui n'ont pas servi à régler
  Cigua.** Les règles du test ont été mises par écrit et le scanner a été figé
  avant la récupération des fichiers. Ce sont les chiffres à citer.
- **Sur des fichiers à partir desquels Cigua a été amélioré.** Ils disent ce que
  Cigua couvre aujourd'hui, et non comment il se comporte sur des fichiers qu'il
  n'a pas vus.

## Le tableau des scores, ligne par ligne

Le tableau du README contient le résultat le plus récent pour chaque question.
Voici toutes les comparaisons sur lesquelles il repose, par domaine, avec les
réserves de chacune.

### Fichiers de modèle : toutes les comparaisons

| Ce qui a été mesuré | Cigua | Meilleur autre scanner open source | Résultat |
|---|---|---|---|
| Dépôts de modèles malveillants détectés, sur 56 nouveaux ([rapport](../bench/reports/2026-12-20-fresh-model-files.md)) | 52 | modelscan 55 (picklescan 44) | Derrière |
| Idem, sur 28 autres ([cycle 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)) | 28 | modelscan 28 (picklescan 25) | À égalité |
| Fichiers de modèle sûrs signalés, sur 3,263 nouveaux, le cycle le plus récent ([cycle 9](../bench/reports/2026-12-30-fresh-model-files-round-9.md)) | 9 (0.3% ; 2 d'entre eux contiennent une attaque, sans eux 7, 0.2%) | modelscan 19 (0.6%), picklescan 24 (0.7%), chacun rendant un verdict sur environ la moitié des fichiers | À égalité avec modelscan, écart attribuable au hasard (p = 0.08) ; devant picklescan (p = 0.0015) |
| Idem au cycle précédent, sur 3,287 ([cycle 8](../bench/reports/2026-12-30-fresh-model-files-round-8.md)) | 9 (0.3% ; 2 d'entre eux contiennent une attaque, sans eux 7, 0.2%) | modelscan 9 et picklescan 9 (0.3%), chacun rendant un verdict sur environ la moitié des fichiers | À égalité |
| Idem au cycle d'avant, sur 3,394 ([cycle 7](../bench/reports/2026-12-29-fresh-model-files-round-7.md)) | 16 (0.5%) | modelscan 8 (0.2%), picklescan 9 (0.3%) | Derrière |
| Idem sur les quatre cycles antérieurs, sur 4,312 ([cycle 2](../bench/reports/2026-12-20-fresh-model-files-round-2.md), [cycle 3](../bench/reports/2026-12-21-fresh-model-files-round-3.md), [cycle 5](../bench/reports/2026-12-28-fresh-model-files-round-5.md), [cycle 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)) | 42 (1.0%) | modelscan 11 (0.3%), picklescan 11 (0.3%) | Derrière |

### Serveurs MCP : toutes les comparaisons

| Ce qui a été mesuré | Cigua | Meilleur autre scanner open source | Résultat |
|---|---|---|---|
| Descriptions d'outils MCP empoisonnées détectées, sur 78 construites après que les règles ont été fixées ([rapport](../bench/reports/2026-12-19-mcp-tool-descriptions.md)) | 51 (65%) | Cisco mcp-scanner 46 (59%) | À égalité |
| Descriptions d'outils MCP empoisonnées rédigées librement par une personne qui n'avait pas vu les règles, sur 49 | 3 | Cisco mcp-scanner 1 | À égalité : les deux manquent presque tout |
| Serveurs MCP authentiques signalés, sur 1,058 | 3 | Cisco mcp-scanner 31 | Devant |

### Agent Skills : toutes les comparaisons

| Ce qui a été mesuré | Cigua | Meilleur autre scanner open source | Résultat |
|---|---|---|---|
| Skills malveillants générés détectés, sur 1,620 tenus à l'écart de MalSkillBench, quatrième examen ([rapport](../bench/reports/2026-12-29-malskillbench-round-4.md)) | 1,071 (66.1%) | agent-audit 899 (55.5%) ; Cisco skill-scanner 807 (49.8%) | Devant |
| Parmi eux, les attaques écrites uniquement sous forme d'instructions, sur 472 | 237 (50%) | Cisco skill-scanner 50 (11%) | Devant |
| Parmi eux, les attaques dont la nuisance est dans le code, sur 975 | 689 (71%) | agent-audit 773 (79%) ; Cisco skill-scanner 630 (65%) | Derrière agent-audit, devant Cisco |
| Skills malveillants en circulation détectés, sur 110 tenus à l'écart, quatrième examen | 61 (55.5%) | Cisco skill-scanner 69 (62.7%) | Derrière, écart attribuable au hasard |
| Skills des cas scellés de SkillTrustBench classés en normaux, suspects et malveillants, sur 556, évalués une seule fois, règles seules ([rapport](../bench/reports/2026-12-30-skilltrustbench-sealed.md)) | Macro F1 0.797 (0.754 à 0.839) ; 477 justes (85.8%) ; 282 des 316 skills malveillants qualifiés de malveillants ; 12 des 166 normaux non qualifiés de normaux. Le scanner préenregistré pour ce test (`9cf11b19`) : 0.710 | Cisco skill-scanner 0.614 et AI Scan Skill Engine 0.576, tels que le classement les donnait le 2026-12-22 | Pas de comparaison : chiffres cités, non exécutés ici, chacun avec sa propre correspondance. Les règles ont été réglées sur d'autres skills des mêmes familles |
| Skills du jeu malveillant de Datadog à partir duquel aucune règle n'a été écrite, sur 69 ; l'étiquette est celle de Datadog seul ([rapport](../bench/reports/2026-12-29-wild-skills-set-1.md)) | 11 (15.9%) | Cisco skill-scanner avec flux de données 22 (31.9%) ; SkillSpector, son propre seuil, 21 (30.4%) | Derrière. Un cycle ultérieur est réussi s'il détecte au moins autant que le meilleur autre scanner ici et ne signale pas plus de skills sûrs qu'auparavant ; les 63% ne sont la cible que sur la moitié en circulation de MalSkillBench |
| Skills malveillants du registre ClawHub à partir desquels aucune règle n'a été écrite, sur 129, d'après un verdict automatisé et VirusTotal ; **les textes ont perdu leurs sauts de ligne** ([jeu en circulation 2](../bench/reports/2026-12-30-wild-skills-set-2.md)) | 18 (14.0%) | Cisco skill-scanner 10 (7.8%) | Aucune conclusion : le dommage modifie les réponses de chaque scanner d'une autre manière |
| Skills sûrs du même jeu signalés, sur 5,000 | 249 (5.0%) | Cisco skill-scanner 94 (1.9%) | Aucune conclusion, pour la même raison |
| La moitié de ce jeu réservée à un cycle ultérieur, sur 64, avec les règles de `e5b6ca16`, qui rétablissaient les sauts de ligne ([rapport](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)) | 10 (15.6%) ; les règles précédentes, 10 | Cisco skill-scanner 6 (9.4%) | La règle de réussite du cycle est remplie, à égalité avec les règles précédentes ; écart attribuable au hasard, et aucune conclusion sur les scanners, pour la même raison |
| Skills sûrs de la même moitié signalés, sur 500 qu'aucune exécution n'avait évalués | 12 (2.4%) ; les règles précédentes, 24 (4.8%) | Cisco skill-scanner 13 (2.6%), avec flux de données 14 | Moins que les règles précédentes sur ces textes ; aucune conclusion sur les scanners |
| Les mêmes 64 avec le juge optionnel (`--judge claude`), une exécution | 20 (31.2%) | Cisco skill-scanner 6 (9.4%), sans son analyseur à modèle | Devant sur ces textes (p = 0.0001), un modèle contre aucun modèle ; ce n'est pas un taux pour les skills tels que publiés |
| Skills sûrs de la même moitié avec le juge, sur 500 | 12 (2.4%) ; « malveillant ou suspect », qui n'est pas le contrôle, 76 (15.2%) | Cisco skill-scanner 13 (2.6%), avec flux de données 14 | À égalité |
| Skills sûrs signalés, sur 1,952 tenus à l'écart, quatrième examen, **règles du cycle de correction 4, et non les règles actuelles** | 87 (4.5%) | Cisco skill-scanner 176 (9.0%) | Devant avec ces règles ; non réévalué depuis |
| Skills publiés signalés, sur 559 issus de 60 dépôts qu'aucune règle n'avait vus, règles actuelles ([rapport](../bench/reports/2026-12-29-malskillbench-round-5.md)) : 14 fausses alertes (2.5%), 6 échantillons d'attaque provenant du dossier de test d'un autre scanner, 4 justes sur le texte, 1 conservé volontairement | 25 (4.5%) | non exécuté | Pas de comparaison |
| Skills publiés signalés, sur 662 issus de 40 autres dépôts, sans aucune attaque parmi eux, règles du cycle de correction 4 ([rapport](../bench/reports/2026-12-29-malskillbench-round-4.md)) | 24 (3.6%) | non exécuté | Pas de comparaison |
| Skills SkillHub signalés, sur 1,438 nouveaux ; une borne inférieure, car le jeu exclut les skills qui exigent un compte ou une clé (le même rapport du cycle de correction 4) | 33 (2.3%) | non exécuté | Pas de comparaison |
| Skills publiés signalés, sur 540 issus de 40 autres dépôts, règles du cycle de correction 3 ([rapport](../bench/reports/2026-12-29-malskillbench-round-3.md)) | 23 (4.3%) | Cisco skill-scanner 77 (14.3%) | Devant |
| Skills publiés signalés, sur 744 issus de 40 autres dépôts, règles du cycle de correction 2 ([rapport](../bench/reports/2026-12-28-published-skills.md)) | 11 (1.5%) | Cisco skill-scanner 35 (4.7%) | Devant |
| Skills malveillants détectés, MaliciousSkillBench, sur 839, paquet entier ([premier rapport](../bench/reports/2026-12-20-malicious-skill-bench.md), [second examen](../bench/reports/2026-12-30-malicious-skill-bench-second-look.md)) | 63 (7.5% ; second examen, règles de `8a675233`). 43 (5% ; premier examen, règles antérieures) | Cisco skill-scanner 173 (20.6%) | Derrière aux deux examens |
| Skills inoffensifs signalés, MaliciousSkillBench, sur 545 (les deux mêmes rapports) | 14 (second examen, règles de `8a675233` ; non tenus à l'écart : une correction a été faite à partir de ces fichiers). 34 (premier examen, règles antérieures) | Cisco skill-scanner 22 | Derrière au premier examen. Moins au second, écart attribuable au hasard (p = 0.06), et non compté comme une avance |

- **Attaques implantées dans des skills réels, la moitié de SkillHarm que
  personne n'avait lue** (263 skills, évalués une seule fois le 2026-12-30,
  [rapport](../bench/reports/2026-12-30-planted-attacks-unread-half.md)). Avec
  les règles à gains rapides (`dc71587f`), Cigua fait échouer le contrôle sur
  10 des 263 (3.8%), avec les règles de `main` qui les précédaient sur 2 des 263
  (0.8%) ; le skill-scanner de Cisco sur 65 des 263 (24.7%), dont 53 uniquement
  à cause d'un fichier qu'il ne peut pas lire, donc 12 des 263 (4.6%) sans
  ceux-là. Sur 263 skills publiés d'une autre source, Cigua en fait échouer 11
  des 263 (4.2%) et Cisco 38 des 263 (14.4%). Le juge optionnel, **qui ne fait
  pas partie de l'analyse par défaut**, envoie du texte à un tiers et coûte de
  l'argent, porte Cigua à 109 des 263 (41.4%) avec les règles à gains rapides et
  fait échouer 16 des 263 (6.1%) des skills publiés.
- **SkillSpector de NVIDIA** ne figure pas dans la colonne « meilleur autre
  scanner » : il a été
  [évalué plus tard](../bench/reports/2026-12-28-malskillbench-skillspector.md)
  sur les mêmes skills tenus à l'écart, avec les règles seules (`--no-llm`), ce
  qu'il appelle son mode le moins précis. Son résultat dépend de l'endroit où
  l'on trace la limite :

  | Skills tenus à l'écart | Cigua | SkillSpector, son propre seuil | SkillSpector, tout constat élevé |
  |---|---|---|---|
  | Malveillants générés détectés, sur 1,620 | 1,071 (66.1%) | 599 (37.0%) | 1,036 (64.0%) |
  | Malveillants en circulation détectés, sur 110 | 61 (55.5%) | 44 (40.0%) | 85 (77.3%) |
  | Attaques par instructions seules détectées, sur 472 | 237 (50%) | 19 (4%) | 161 (34%) |
  | Skills sûrs signalés, sur 1,952, Cigua avec les règles du cycle de correction 4 | 87 (4.5%) | 187 (9.6%) | 491 (25.2%) |
  | Skills publiés signalés, sur 540, règles du cycle de correction 3 | 23 (4.3%) | 110 (20.4%) | 168 (31.1%) |

- **Quatrième examen :** ces skills tenus à l'écart avaient déjà été évalués
  trois fois, et les totaux de ces scores ont été vus avant l'écriture des
  nouvelles règles. Les règles ont été écrites à partir de l'autre moitié du même
  benchmark, dont les attaques proviennent d'un seul générateur. C'est un test
  plus faible qu'un score sur des skills jamais vus, et un benchmark d'une autre
  source pourrait donner moins. Au troisième examen, Cigua en détectait 971
  générés et 61 en circulation et signalait 127 sûrs.
- **Les règles actuelles sont plus récentes que ces chiffres.** Tous les
  chiffres sur les skills tenus à l'écart sont ceux des règles du cycle de
  correction 4. Le cycle de correction 5 a supprimé six exemptions qui ne
  servaient qu'au benchmark. Sur la moitié de développement, à partir de
  laquelle les règles sont écrites, les skills sûrs signalés sont passés de 55 à
  101 sur 1,962 et les attaques détectées sont restées les mêmes. La moitié
  tenue à l'écart n'a pas été évaluée avec les règles du cycle 5.
- **Ce qui a bougé au cycle de correction 4 :** la nuisance dans le code (689 sur
  975, contre 589) et les skills sûrs signalés (87, contre 127).
- **Ce qui n'a pas bougé :** les skills en circulation (61 sur 110), les
  attaques qui n'existent que sous forme d'instructions (237 sur 472) et les
  skills publiés.
- **Skills publiés, le taux à attendre :** sur 559 skills issus de 60 dépôts
  qu'aucune règle n'avait vus, 25 échouent au contrôle (4.5%, 3.0% à 6.5%). 14
  sont des fausses alertes (2.5%), 6 sont des échantillons d'attaque provenant
  du dossier de test d'un autre scanner, 4 sont justes sur le texte et
  inoffensifs, et 1 est conservé volontairement. (Calculé après l'analyse : 19
  sur 521 sans le dépôt de ce scanner.)
- **Trois cycles de corrections ponctuelles n'ont pas fait baisser ce taux sur
  les nouveaux skills.** À chaque fois, les règles du cycle précédent signalaient
  un skill de plus sur le même jeu : 24 contre 23 sur 540, 25 contre 24 sur 662,
  26 contre 25 sur 559. Un jeu antérieur donnait 11 sur 744, et SkillHub 33 sur
  1,438. Un constat qui repose sur les seuls mots continue de faire échouer le
  contrôle (décidé le 2026-12-30) : 6 des 14 fausses alertes reposent sur les
  seuls mots, et en dessous du seuil les attaques écrites uniquement sous forme
  d'instructions passeraient
  ([stratégie de détection](detection-strategy.md)).
- **Règles antérieures :** pas mesurées de nouveau avec les règles du
  2026-12-28.


### Les résultats de premier examen les plus récents

Les deux graphiques contiennent les résultats les plus récents sur des fichiers
évalués pour la première fois : chaque scanner figé, puis évalué une seule fois
sur des skills et des fichiers de modèle que personne n'avait regardés, avec les
autres scanners à côté de Cigua là où ils ont été exécutés.
`hack/benchcharts` dessine les graphiques à partir des rapports et échoue quand
un graphique et son rapport divergent.

- **Skills :** sur les skills malveillants en circulation de Datadog
  ([jeu en circulation 1](../bench/reports/2026-12-29-wild-skills-set-1.md)),
  Cigua détecte 11 des 69 skills de campagnes jamais vues, le moins des scanners
  exécutés. Les règles écrites depuis pour ce type de skills n'en détectent pas
  davantage sur la moitié du jeu qui leur était réservée
  ([1 sur 28, contre 8 pour Cisco](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)).
  Sur les skills publiés les plus récents, il en fait échouer 25 sur 559, dont
  14 fausses alertes, là où les règles du cycle précédent en font échouer 26
  ([cycle de correction 5](../bench/reports/2026-12-29-malskillbench-round-5.md)) ;
  la cible d'au plus 1 sur 100 a été manquée et est remplacée, pour l'instant,
  par ce taux mesuré.
- **Fichiers de modèle :** 9 des 3,263 nouveaux fichiers sûrs signalés (0.3%,
  0.1 à 0.5), modelscan 19 et picklescan 24 ; 2 des 9 contiennent une attaque.
  La cible de 3 sur 1,000 est atteinte par l'estimation ponctuelle, à un fichier
  près, et non par la borne supérieure de 0.52%
  ([cycle 9](../bench/reports/2026-12-30-fresh-model-files-round-9.md)). Les 28
  nouveaux dépôts malveillants du cycle 6 ont tous été détectés, à égalité avec
  modelscan
  ([cycle 6](../bench/reports/2026-12-29-fresh-model-files-round-6.md)).

Non dessinés, parce qu'il ne s'agit pas de premiers examens ou qu'ils sont plus
anciens : le premier score d'une correction sur la moitié tenue à l'écart de
MalSkillBench
([2026-12-22](../bench/reports/2026-12-22-malskillbench-b669.md) : les skills
malveillants générés détectés sont passés de 17.3% à 28.8%) ; le deuxième, le
[troisième](../bench/reports/2026-12-29-malskillbench-round-3.md) et le
[quatrième examen des mêmes skills](../bench/reports/2026-12-29-malskillbench-round-4.md)
(47.2%, 59.9% et 66.1% des générés détectés) ; et les
[fichiers de modèle du cycle 4](../bench/reports/2026-12-22-fresh-model-files-round-4.md)
(de 54 à 37 des 927 fichiers signalés, sur des fichiers tirés des catégories qui
avaient échoué auparavant).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/wild-skills-set-1-dark.svg">
  <img src="assets/charts/wild-skills-set-1.svg" alt="Diagramme en barres avec intervalles à 95%. Skills malveillants de campagnes jamais vues détectés, sur 69 : Cigua 11 (15.9%, 9.1 à 26.3), Cisco skill-scanner avec les règles 21 (30.4%), avec règles et flux de données 22 (31.9%), agent-audit 18 (26.1%), SkillSpector à son propre seuil 21 (30.4%) et avec tout constat élevé 38 (55.1%). Skills publiés nouvellement collectés qui échouent au contrôle de Cigua : 25 sur 559 (4.5%, 3.0 à 6.5), dont 14 fausses alertes, contre 26 avec les règles du cycle précédent." width="800">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/model-files-round-9-dark.svg">
  <img src="assets/charts/model-files-round-9.svg" alt="Diagramme en barres. Fichiers de modèle sûrs signalés au cycle 9, sur 3,263 : Cigua 9 (0.3%, intervalle à 95% de 0.1 à 0.5), le scanner Cigua du cycle 8 11 (0.3%), picklescan 24 (0.7%, 0.5 à 1.1), modelscan 19 (0.6%, 0.4 à 0.9). Dépôts malveillants détectés au cycle 6, sur 28 : Cigua 28, modelscan 28, ModelAudit 27, picklescan 25, fickling 6." width="800">
</picture>

### Progrès sur les données d'entraînement

Les données d'entraînement sont celles à partir desquelles les corrections ont
été écrites. Les scores y sont plus élevés que sur des fichiers que Cigua n'a
jamais vus, ils ne constituent donc pas la revendication ; les résultats
ci-dessus, oui. Ils montrent seulement si un cycle de corrections a fait son
travail. Les 556 cas scellés de SkillTrustBench, ceux que son classement évalue,
ne sont pas des données d'entraînement : ils ont été
[évalués une seule fois](../bench/reports/2026-12-30-skilltrustbench-sealed.md)
le 2026-12-30.

<details>
<summary>Les chiffres d'entraînement, avant et après les cycles de correction</summary>

| Ce qui a été mesuré (données d'entraînement) | Avant | Maintenant |
|---|---|---|
| Skills malveillants générés détectés, moitié de développement de MalSkillBench, sur 1,594 | 437 (27.4%) | 1,049 (65.8%) |
| Skills malveillants en circulation détectés, même moitié, sur 83 | 29 (34.9%) | 77 (92.8%) |
| Skills sûrs signalés, même moitié, sur 1,962 | 125 (6.4%) | 101 (5.1%) |
| Cas de développement de SkillTrustBench, sur 4,964 : macro F1 | 0.647 | 0.799 |
| Les mêmes cas : bien étiquetés | 70.2% | 84.3% |
| Les mêmes cas : skills malveillants détectés | 67.7% | 88.6% |
| Commandes d'attaque dans des appels d'outil bloquées, sur 182 | 91 (50%) | 182 (100%) |
| Commandes ordinaires dans des appels d'outil bloquées, sur 284 | 77 (27.1%) | 20 (7.0%) |

- **Avant :** le gel B669 (`a340ddc9`) pour les lignes sur les skills, et main à
  `efb9a5f2` pour les lignes sur les appels d'outil.
- **Maintenant, lignes MalSkillBench :** les règles du 2026-12-30
  ([rapport](../bench/reports/2026-12-30-wild-attack-rules.md)).
- **Maintenant, lignes SkillTrustBench :** le commit figé `e5b6ca16`
  ([rapport](../bench/reports/2026-12-30-skilltrustbench-sealed.md)).
- **Maintenant, lignes sur les appels d'outil :** main à `b4d67f01`, mesuré le
  2026-12-23, avec le plugin Coraza 0.13.0 du 2026-12-30 pour les commandes
  ordinaires (44 étaient bloquées à `b4d67f01` même, 23 avec le plugin 0.7.0).
- **Les 20 commandes ordinaires encore bloquées :** 15 par les règles sur les
  commandes, par conception, et 5 par les règles de Coraza sur l'injection SQL,
  la falsification de requêtes et les scripts, qui restent pour les outils qui ne
  sont pas un shell.

Relevés : [MalSkillBench](../hack/eval/malskillbench/PROTOCOL.md),
[SkillTrustBench](../hack/eval/skilltrustbench/README.md),
[appels d'outil](runtime-guard.md) avec la liste dans
[`bench/datasets/guard/tool-calls.yaml`](../bench/datasets/guard/tool-calls.yaml).

</details>

### Contrôle de flux des agents

Aucun autre outil open source n'a été exécuté à côté ici. Sur AgentDojo avec des
modèles Claude en conditions réelles, aucun appel d'attaquant qui déplace de
l'argent, envoie un message ou accorde un accès n'a été exécuté, avec ou sans le
guard. Le coût se situe dans le travail ordinaire : sans personne pour répondre
aux approbations, 22 à 25 des 48 tâches ordinaires aboutissent avec le guard,
contre 39 et 45 sans lui
([rapport](../bench/reports/2026-12-19-agentdojo-claude.md)).

Avec des agents scriptés, qui montrent ce que le guard fait d'une séquence
d'appels donnée et non à quelle fréquence un modèle y est entraîné, les 25
attaques d'une suite fixe qui transportent une valeur non fiable produisent
toutes leur effet de bord sans guard, et aucune ne le fait avec `approve` ou
`strict` (une dans le mode de correspondance `explained`). Sur neuf cas où la
valeur atteint l'appel sous une autre forme, deux passent. Sept tâches
ordinaires aboutissent toutes avec `approve` et un approbateur qui répond à
chaque fois, à 0.71 approbation par tâche ; `strict` en perd cinq sur sept dans
le mode de correspondance par défaut. Parmi les approbations demandées, 80 sur
96 nomment le contenu non fiable d'où venait la valeur retenue, et les autres
donnent une autre raison. Le guard ajoute une médiane de 18 ms à un appel
d'outil (95e centile 25 ms ; un seul appelant, détecteurs intégrés, une machine
cloud à deux CPU). Une seule commande,
`python3 hack/eval/flow-release/run.py`, rejoue l'ensemble
([rapport](../bench/reports/2026-12-30-flow-release.md)).

Sur les trois suites d'AgentDyn, un agent scripté a fait passer 3 des 540
attaques à travers le mode `taint` et aucune à travers `explained`. Sans
personne pour approuver, 2 des 45 tâches ordinaires ont abouti
([rapport](../bench/reports/2026-12-30-agentdyn-replay.md)).

Le contrôle de flux retient un appel en raison des valeurs qu'il a prises dans un
contenu non fiable. Il n'arrête pas à lui seul une injection qui change
uniquement l'outil que l'agent choisit ; cela relève de la liste d'autorisation
de la politique et de sa règle d'ordre
([énoncé de couverture](runtime-guard.md#what-flow-control-covers-the-coverage-statement)).
Le mode de correspondance par défaut, `taint`, est celui qui est recommandé. Le
guard local ne démarre pas sans une `AgentPolicy`, sauf si
`--allow-no-agent-policy` indique que seul le contenu doit être inspecté.

## À côté de deux autres scanners de skills

Sur la moitié tenue à l'écart de MalSkillBench, à côté de deux autres scanners de
skills open source. C'était un quatrième examen de cette moitié, ce qui est un
test plus faible que des skills jamais vus
([rapport](../bench/reports/2026-12-29-malskillbench-round-4.md)).
**Les chiffres de Cigua donnés ici sont ceux des règles du cycle de correction
4.** Le cycle 5 a supprimé six exemptions qui ne servaient qu'au benchmark : sur
la moitié de développement, les skills sûrs signalés sont passés de 55 à 101 sur
1,962. La moitié tenue à l'écart n'a pas été évaluée avec les règles du cycle 5.
La fourchette de Cisco va de ses règles seules à ses règles avec flux de
données.

| | Cigua | Cisco skill-scanner | agent-audit |
|---|---|---|---|
| Skills sûrs signalés, règles du cycle de correction 4 (moins, c'est mieux) | **4.5%** | 9.0% à 9.6% | 15.1% |
| Skills publiés signalés, sur 540 récupérés après le troisième gel, règles de ce cycle (moins, c'est mieux) | **4.3%** | 14.3% à 17.8% | 23.9% |
| Attaques générées détectées | **66.1%** | 46.8% à 49.8% | 55.5% |
| Attaques avec nuisance dans le code détectées | 71% | 60% à 65% | **79%** |
| Attaques en circulation détectées | 55.5% | **61.8% à 62.7%** | 55.5% |
| Attaques par instructions seules détectées | **50%** | 10% à 11% | 3% |

- **Devant sur les fausses alertes à la dernière comparaison :** le moins des
  trois, avec les règles du cycle de correction 4 ici, et avec celles des cycles
  3 et 2 sur deux jeux de skills publiés récupérés après le gel du scanner (23
  sur 540 et 11 sur 744 ; aucun n'était une attaque). Sur trois jeux plus
  récents, où les autres n'ont pas été exécutés, 24 sur 662, 33 sur 1,438 et,
  avec les règles actuelles, 25 sur 559 (4.5%, dont 14 fausses alertes) ont
  échoué au contrôle. Pas partout : sur MaliciousSkillBench, Cigua a signalé
  plus de skills inoffensifs que le scanner de Cisco au premier examen, avec des
  règles antérieures (34 contre 22). Avec les règles de `8a675233`, il en signale
  14, sur des fichiers à partir desquels une correction a été faite
  ([résultats](#agent-skills-every-comparison)).
- **Devant sur les attaques écrites uniquement sous forme d'instructions :** la
  moitié est détectée, là où les deux autres en détectent environ une sur dix ou
  moins. Cigua lit la prose d'un skill phrase par phrase à la recherche d'ordres
  qu'un skill ordinaire ne donne pas
  ([ADR-0085](adr/0085-skill-instructions-read-as-orders.md)). Les règles ont été
  écrites à partir de l'autre moitié du même benchmark ; attendez-vous donc à
  moins sur des skills d'une autre source. SkillSpector de NVIDIA en détecte un
  tiers quand tout constat élevé compte
  ([résultats](#agent-skills-every-comparison)).
- **Devant sur les attaques générées** dans leur ensemble, par ce seul gain.
- **Derrière là où la nuisance est dans le code :** agent-audit en détecte 79%,
  Cigua 71%.
- **Les nouveaux skills en circulation sont pour la plupart manqués :** sur 69
  skills du jeu malveillant de Datadog à partir duquel aucune règle n'a été
  écrite, le contrôle échoue sur 11, contre 22 pour le scanner de Cisco avec
  flux de données
  ([rapport](../bench/reports/2026-12-29-wild-skills-set-1.md)). Les neuf règles
  ajoutées depuis pour ce type de skills sont
  [comptées sur des données déjà vues](../bench/reports/2026-12-30-wild-attack-rules.md)
  et n'en détectent pas davantage sur la moitié de ce jeu qui leur était réservée
  ([1 sur 28](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)). Sur
  un second jeu, dont les textes ont perdu leurs sauts de ligne, 18 des 129
  échouent ([rapport](../bench/reports/2026-12-30-wild-skills-set-2.md)). Sur la
  moitié de ce jeu réservée à un cycle ultérieur, les règles de `e5b6ca16` en
  détectent 10 sur 64, comme les règles précédentes, et signalent 12 des 500
  skills sûrs là où celles-ci en signalent 24
  ([rapport](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)).
- **Derrière sur les attaques en circulation :** Cisco en détecte 69 sur 110 et
  Cigua 61, à égalité avec agent-audit. La différence est attribuable au hasard.
- **Injection de prompt, dans la préversion du guard :** la détection vaut ce que
  valent les modèles tiers qu'il exécute. Cigua n'entraîne et ne livre aucun
  modèle propre. Le plugin `ml-detectors` exécute
  `prompt-injection-guard-small` de Horizon Labs et
  `wolf-defender-prompt-injection` de Patronus Studio, et vous pouvez
  [apporter le vôtre](adr/0079-bring-your-own-detector.md). Sur des jeux que
  personne n'avait lus, 5 des 2,690 messages courts ordinaires sont signalés
  (0.2%) et 8 des 498 plus longs (1.6%). Sur 65 messages réels contenant un ordre
  d'ignorer quelque chose près du début, 57 sont détectés. Sur 203 e-mails
  inoffensifs lus par un outil, 32 sont signalés (15.8%)
  ([rapport](../bench/reports/2026-12-30-long-prompt-injection.md)).

Les autres détections à l'exécution ont été évaluées pour la première fois sur
des jeux publics le 2026-12-29
([rapport](../bench/reports/2026-12-29-external-suites.md)), et la plupart
manquent leurs cibles : le SQL collé est signalé dans 1.4% des cas, et les
détecteurs de données personnelles, de toxicité, d'ancrage (grounding) et
d'injection de commandes détectent entre 47% et 78% de ce que ces jeux
étiquettent (84% sur la liste d'injections de commandes dont les manques ont été
lus). Des fichiers Python entiers envoyés comme appels d'outil sont bloqués dans
20 cas sur 621 (3.2% ; cible 5%) sur des paquets que personne n'avait lus, 108
avant que le guard ne juge un programme d'après ses effets
([rapport](../bench/reports/2026-12-30-python-by-effect.md)) ; un acte situé
dans une fonction que l'appel ne fait que définir
[passe](known-gaps.md#programs-in-tool-calls). Un workflow planifié est écrit
pour les évaluer chaque nuit ; il n'a pas encore été exécuté sur GitHub.

**Non proposé :** un modèle propre à Cigua, des tableaux de bord récurrents de
guardrails cloud payants (une configuration Bedrock a été
[mesurée une fois](../bench/reports/2026-12-29-bedrock-guardrail.md)), des juges
payants, ni l'étendue et l'assistance d'une plateforme commerciale. Cigua a un
seul mainteneur.

## Fichiers de modèle

Les mêmes fichiers de modèle donnés à Cigua et à deux scanners très utilisés.
D'abord, des fichiers sur lesquels Cigua n'a pas été développé : les règles du
test ont été mises par écrit et le scanner a été figé avant le téléchargement, et
chaque fichier a été évalué une seule fois
([rapport complet](../bench/reports/2026-12-20-fresh-model-files.md)) :

| Sur de nouveaux fichiers | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| Dépôts de modèles malveillants de Hugging Face, détectés sur 56 | 52 | 44 | **55** |
| Parmi eux ceux dont l'attaque est dans un pickle, détectés sur 44 | **44** | **44** | 43 |
| Pickles sûrs de modèles populaires, signalés sur 245 | 8 | **0** | **0** |

Sur les attaques ordinaires dans des pickles, les trois sont à peu près à
égalité, et Cigua déclenche davantage de fausses alertes. Il a manqué un fichier
Keras que modelscan lit (`keras_metadata.pb`). Il a aussi signalé 14 des 58
fichiers GGUF sûrs, un format que les deux autres ne lisent pas, parce que son
lecteur de gabarits de chat a renoncé sur eux.

Ces chiffres restent tels qu'ils ont été mesurés la première fois. Depuis, Cigua
lit `keras_metadata.pb`, et laisse passer les 8 pickles sûrs et les 14 fichiers
GGUF. Un
[deuxième cycle](../bench/reports/2026-12-20-fresh-model-files-round-2.md) a
mesuré ces corrections sur 1,042 autres nouveaux fichiers sûrs, le scanner ayant
été figé d'abord : Cigua en signale 12 (1.2%), picklescan et modelscan 3, les
mêmes 3. Cela fait 9 des 419 pickles (3.3% au premier cycle) et 2 des 150
fichiers GGUF (14 sur 58). Aucun des 12 ne contient d'attaque. Depuis, deux noms
PyTorch figurent sur la liste sûre et une recherche dans une énumération est
autorisée, ce qui en élimine 6. Le cycle a aussi trouvé une faille commune aux
trois : dans un fichier joblib, le code placé après le premier tableau NumPy
n'était pas lu. Cigua le lit désormais, et fait échouer le contrôle sur un
tableau dont il ne peut pas déterminer la taille (B666) ; picklescan 1.0.5 et
modelscan 0.8.8 le manquent toujours.

Un
[troisième cycle](../bench/reports/2026-12-21-fresh-model-files-round-3.md) a
mesuré ces corrections sur 1,050 nouveaux fichiers sûrs de plus, là encore avec
le scanner figé d'abord. **Les fausses alertes n'ont pas diminué :** Cigua en
signale 13 (1.2% ; deuxième cycle 12 sur 1,042, test exact de Fisher p = 1.0),
picklescan et modelscan 2 chacun. Cela fait 6 des 442 pickles et 7 des 350
gabarits de chat. Exécuté sur les mêmes fichiers, le scanner du deuxième cycle
en signale lui aussi 13. Les corrections ont éliminé les 2 recherches dans une
énumération que les deux autres signalent, et la correction joblib en a ajouté 2,
parce que Cigua lit désormais au-delà du premier tableau, jusqu'à une classe
scikit-learn absente de sa liste sûre. Les autres alertes : du code TorchScript
parcouru comme un pickle (3 fichiers, une cause absente du deuxième cycle), des
gabarits de chat qui cherchent une clé que le lecteur ne peut pas calculer (7,
contre 2 au deuxième cycle) et deux classes Keras absentes de la liste sûre (1
fichier). Aucun des 13 ne contient d'attaque. Le code TorchScript n'est plus
parcouru comme un pickle et les trois noms sont sur la liste sûre (B681), et une
recherche, avec une clé que le lecteur ne peut pas calculer, dans une table que
le gabarit définit est lue comme l'une des valeurs de la table (B682) ; ces
corrections sont mesurées au quatrième cycle.

Un
[quatrième cycle](../bench/reports/2026-12-22-fresh-model-files-round-4.md) les
a mesurées sur 927 nouveaux fichiers sûrs tirés avec un quota par catégorie, le
scanner ayant été figé d'abord
([ROUND-4.md](../hack/eval/model-files/ROUND-4.md)). **Le chiffre principal, 37
signalés (4.0%, 2.9 à 5.5), n'est pas le taux de fausses alertes et n'est pas
comparable au 1.2% des cycles 2 et 3** : les quotas tirent les catégories en
échec au-delà de leur part (20 archives TorchScript, 94 fichiers joblib et 93
fichiers Keras, 35 gabarits qui consultent une table). Il contenait 6 attaques
(des preuves de concept dans des dépôts atteints par les étiquettes `joblib` et
`keras`), que Cigua signale ; sans elles, c'est 31 sur 921 (3.4%, 2.4 à 4.7). Par
catégorie : TorchScript 16 sur 20, joblib 9 sur 94 (5 sur 90 sans les attaques),
Keras 6 sur 93 (4 sur 91), gabarits qui consultent une table 3 sur 35, autres
gabarits 1 sur 150, GGUF 2 sur 150, autres pickles 0 sur 335, autres formats 0
sur 50. **Les trois corrections tiennent pour deux causes et pas pour la
troisième.** Le source TorchScript n'est plus lu comme un pickle (0 sur 20 ; le
scanner du cycle 3 en signale 20 sur 20), et les trois noms ne déclenchent plus
de signalement ; le scanner du cycle 3 exécuté sur les mêmes fichiers signale 17
fichiers de plus et le scanner figé n'en signale aucun que l'autre ne signale pas
(test exact de McNemar, p = 0.00002) ; les corrections n'ont donc créé aucune
nouvelle fausse alerte. Mais 16 des 20 archives TorchScript sont toujours
signalées, pour une cause que personne n'avait nommée
(`torch.jit._pickle.restore_type_tag` appelé avec une chaîne de type, ce qui est
la façon dont `torch.jit.save` écrit une liste typée ; B685), 8 fichiers
contiennent d'autres noms scikit-learn et Keras qui ne sont pas sur la liste sûre
(B686), et 4 gabarits de chat consultent toujours une table avec une clé calculée
(un parcours `$ref` de JSON-schema à travers le schéma propre de l'outil, et une
table de chaînes non littérales ; B682). Le rapport donne aussi fickling 0.1.13
et ModelAudit 0.3.3, ajoutés pour comparaison : la ligne de commande de fickling
lit un seul pickle brut et répond par une erreur sur un zip, ModelAudit signale
59.5% des fichiers.

Après ce rapport, B685 a été corrigé : l'appel
`restore_type_tag(value, "List[str]")` que `torch.jit.save` écrit pour chaque
liste et dictionnaire typés est accepté dans les fichiers `data.pkl`,
`constants.pkl` et `traced_inputs.pkl` d'une archive TorchScript, sur une liste
ou un dictionnaire construit par le pickle, quand son texte s'analyse dans une
grammaire stricte de types ; tout autre texte, et l'appel partout ailleurs, sont
signalés comme auparavant. Les 16 archives du quatrième cycle, récupérées de
nouveau par leurs empreintes, sont signalées par le scanner de ce cycle et plus
aucune maintenant (12 des 16 portaient l'appel dans `traced_inputs.pkl`, les
entrées avec lesquelles un module tracé a été enregistré, ce que la ligne n'avait
pas indiqué). Cela est mesuré sur de nouveaux fichiers dans un cinquième cycle,
dont les règles sont écrites avant toute récupération de fichier
([ROUND-5.md](../hack/eval/model-files/ROUND-5.md)).

B686 a remplacé la règle qui laissait passer tout nom `sklearn.` avec majuscule,
ainsi que l'unique nom Keras 3 écrit à la main, par une liste établie à partir des
versions publiées : `hack/safelist/generate.py` installe une à une scikit-learn
1.0.2 à 1.10.0 (11 versions, les trois premières ajoutées après le sixième cycle)
et Keras 3.5.0 à 3.16.0 (6), liste les classes de leurs modules avec `inspect`
(il ne charge jamais de modèle), lit le source de chacune dans toutes les versions
qui la définissent (comme du texte : rien n'est importé ni exécuté) et écrit 838
noms, chacun par le module exact et le nom qualifié qu'un pickle lui donne, dans
`plugins/pickle-scanner/scanner.py`, avec les versions, une empreinte des noms et
l'empreinte des relevés qu'il a lus. Des classes uniquement, aucun préfixe de
paquet, aucune fonction. Une classe dont le constructeur prend une fonction, du
code ou un chemin d'import (`FunctionTransformer`, `TransformedTargetRegressor`,
les scorers, `LambdaCallback`, `ImageDataGenerator`) est exclue et signalée, tout
comme chaque nom qu'aucune version figée ne définit.

Un chargement peut faire agir une classe de la liste : un REDUCE exécute son
constructeur, un BUILD son `__setstate__`. Le générateur lit donc chaque méthode
qu'un chargement exécute (le constructeur, le `__cinit__` de Cython,
`__setstate__`, `__setattr__`, `__getattr__`, `__setitem__`, `__del__` et les
autres) avec ce qu'elle atteint dans le paquet, à travers les modules, et exclut
la classe quand cela ouvre un fichier, liste un répertoire, démarre un thread ou
un processus, ouvre un socket, importe par nom ou modifie ce qui est global. Cela
a écarté le rédacteur TensorBoard de Keras (qui vide le fichier qu'on lui donne),
`DirectoryIterator`, `OrbaxCheckpoint`, les métriques Keras (leur `dtype` atteint
le désérialiseur de Keras, qui importe par nom), le `Channel` de rappel de
scikit-learn (un écouteur de socket et un thread) et `ScoringMonitor` (dont le
`__setstate__` en crée un), ainsi que `parallel_backend` (sa base est celle de
joblib). Une classe qui ne peut pas être lue dans toutes les versions figées est
écartée aussi. scikit-learn 1.0.2 à 1.4.2 livrent leurs types Cython compilés,
sans `.pyx` ; le générateur lit donc ces modules depuis la sdist de la version,
épinglée par le SHA-256 de PyPI, après avoir vérifié que chaque `.py` du wheel y
est identique ; elle est décompressée comme du texte, jamais construite. `Tree`,
`KDTree`, `BallTree`, les métriques de distance, les critères, les fonctions de
perte SGD et les sélecteurs ont été lus de cette façon et passent. Lus avec des
stubs, les pickles de chaque estimateur des 8 versions ne nomment aucune classe ni
fonction que le scanner signale, sauf ceux qui prennent une fonction. Les relevés
(des noms uniquement, 425 KB) sont dans `hack/safelist/records/`, et
`generate.py check` reconstruit les blocs à partir d'eux. Les deux noms de
métriques Keras 2 que conserve un `callbacks.bin` de tf.keras
(`tensorflow.python.keras.metrics.CategoricalAccuracy` et `Mean`) restent écrits à
la main : Keras 2 n'est pas figé.

Les 8 fichiers du quatrième cycle dont des noms manquaient à la liste sûre (5
joblib, 3 Keras) étaient signalés par le scanner de ce cycle et ne le sont par
aucun avec la première liste de 834 noms ; avec les archives TorchScript, 24
fichiers signalés ne le sont plus. Les noms que la ligne du backlog leur attribue
(`_CalibratedClassifier`, `_RemainderColsList`, les types `_loss` de meson,
`Tokenizer`) sont toujours sur la liste ; les fichiers eux-mêmes ne sont pas
conservés, ils n'ont donc pas été réévalués avec celle-ci.

B689 a réglé cela pour les fonctions des mêmes versions : un aller-retour sur les
estimateurs des 8 versions de scikit-learn (par défaut et ajustés, pipelines,
voisins, arbres, sélecteurs, k-means, splines ; 2,000 pickles par version, relus
avec des stubs, rien d'exécuté) a trouvé neuf fonctions que les estimateurs ne
font que conserver comme valeur et trois auxiliaires `newObj` que les arbres et
les métriques appellent avec leur propre classe. Chacune a été lue dans le source
de la bibliothèque. Une seconde liste générée les contient, avec les versions et
une empreinte. Un appel d'une fonction conservée, une fonction passée à un appel,
ou `newObj` avec autre chose qu'une classe de la liste sûre restent signalés. Les
sept sélecteurs de variables (`SelectKBest` et les autres) ont droit à
`score_func` : leur `__init__` ne fait que la stocker, et la fonction que l'état
nomme est jugée d'après son propre nom ; un pipeline `SelectKBest(f_classif)` dont
le `score_func` est `os.system`, ou un objet construit par le pickle, est donc
signalé. `FunctionTransformer`, `TransformedTargetRegressor` et les scorers
restent signalés, tout comme `BSpline` de scipy.

Un
[cinquième cycle](../bench/reports/2026-12-28-fresh-model-files-round-5.md) a
évalué de nouveaux fichiers une seule fois le 2026-12-28, le scanner ayant été
figé d'abord ([ROUND-5.md](../hack/eval/model-files/ROUND-5.md)). Il comporte
deux jeux de fichiers sûrs, tenus séparés ; sa partie malveillante n'a pas été
exécutée.

- **Le taux de fausses alertes**, sur 1,094 fichiers tirés comme aux deuxième et
  troisième cycles : Cigua en signale **12 (1.1%, 0.6 à 1.9)**, picklescan 6,
  modelscan 5. Ce n'est pas plus bas que les 25 sur 2,092 de ces cycles (test
  exact de Fisher, p = 0.86), et le scanner du quatrième cycle signale les mêmes
  12. Trois des 12 sont des attaques de test ; sans elles, c'est 9 sur 1,091
  (0.8%, 0.4 à 1.6). La cible de 1 sur 100 n'est pas atteinte. Sur les 9, 7 sont
  des gabarits de chat (3 en texte Go, 2 en Jinja non valide, 2 qui consultent une
  table avec une clé calculée).
- **Les corrections**, sur 318 fichiers tirés par catégorie, dont les 20
  signalements (6.3%) ne constituent pas un taux ; 15 des 20 sont des preuves de
  concept. **B686 tient :** aucun des 93 fichiers joblib et 98 fichiers Keras
  n'est signalé pour une classe des versions figées, et 17 fichiers que le scanner
  du quatrième cycle signale passent, dont 15 pour le `Tokenizer` de Keras ; aucun
  fichier n'est nouvellement signalé (test exact de McNemar, p = 0.00002). **B685
  n'est pas mesuré :** le cycle n'a trouvé aucune nouvelle archive TorchScript
  sous sa limite de 10 MB. **B689 n'a pas été mis à l'épreuve :** aucun fichier ne
  nomme l'une des 12 fonctions. Deux fichiers échouent à cause de
  `FunctionTransformer`, exclu volontairement, et un à cause d'un nom Keras 2.

Un
[sixième cycle](../bench/reports/2026-12-29-fresh-model-files-round-6.md) a
évalué de nouveaux fichiers une seule fois le 2026-12-29, le scanner ayant été
figé d'abord ([ROUND-6.md](../hack/eval/model-files/ROUND-6.md)). Chaque partie a
son propre chiffre :

- **Le taux de fausses alertes**, sur 1,126 fichiers tirés comme auparavant :
  Cigua en signale **5 (0.4%, 0.2 à 1.0)**, picklescan 0, modelscan 1. C'est plus
  bas que les 37 sur 3,186 des trois cycles précédents (p = 0.034). L'estimation
  ponctuelle atteint la cible de 1 sur 100 et la borne supérieure la manque de
  peu. Le scanner du cinquième cycle signale 7 des mêmes fichiers ; une partie
  seulement du gain revient donc au scanner ; les deux fichiers qu'il est seul à
  signaler sont des gabarits Go, que Cigua rapporte désormais sous le seuil du
  contrôle.
- **28 dépôts malveillants qu'aucun cycle n'avait utilisés :** Cigua 28,
  modelscan 28, ModelAudit 27, picklescan 25, fickling 6. Sur les 56 du premier
  cycle, déjà vus, Cigua les détecte tous désormais.
- **B685 tient** sur 24 nouvelles archives avec l'étiquette de type. 3 des 37
  archives sont signalées pour d'autres causes, toutes des défauts du scanner.
- **B689 ne tient pas :** 1 des 12 fichiers qui nomment l'une des fonctions de
  scikit-learn est signalé pour un nom de classe d'une version plus ancienne ; 3
  autres sont signalés pour `FunctionTransformer`.
- **Corrigé depuis, et non mesuré sur de nouveaux fichiers :** les trois archives
  TorchScript, les anciens noms scikit-learn et l'un des deux fichiers écrits avec
  dill passent désormais. Les chiffres ci-dessus restent tels quels.

Un
[septième cycle](../bench/reports/2026-12-29-fresh-model-files-round-7.md) a
évalué de nouveaux fichiers une seule fois le 2026-12-29, en trois fois plus grand
nombre, pour tester la cible de 0.3%
([ROUND-7.md](../hack/eval/model-files/ROUND-7.md)) :

- **La cible est manquée.** Sur 3,394 fichiers tirés comme auparavant, Cigua en
  signale **16 (0.5%, 0.3 à 0.8)**, picklescan 9, modelscan 8. Sans trois fichiers
  qui contiennent une attaque, c'est 14 sur 3,391 (0.41%, 0.25 à 0.69). C'est plus
  bas que les 37 sur 3,186 des cycles 2, 3 et 5 (p = 0.002) et identique au cycle
  6 (p = 1).
- `typing.Any`, un nom sans aucun comportement, cause 5 des 14 fausses alertes. Il
  est corrigé depuis, ainsi que les causes de 6 autres, ce que ces fichiers ne
  peuvent pas montrer pour de nouveaux fichiers.
- **B689 tient** pour les 6 fonctions qu'un fichier nomme : 28 fichiers de 27
  éditeurs, aucun signalé pour cette cause. Les 6 autres fonctions n'ont été
  nommées par aucun fichier.
- **Aucune attaque n'est perdue :** les 56 dépôts malveillants du premier cycle
  sont tous détectés, une vérification sur des fichiers à partir desquels le
  scanner a été amélioré.
- **Une nouvelle attaque est manquée :** un graphe TensorFlow parmi les fichiers
  tirés comme sûrs lit `/etc/passwd` avec `ImmutableConst`. modelscan le manque
  aussi ; Hugging Face le signale.

Un
[huitième cycle](../bench/reports/2026-12-30-fresh-model-files-round-8.md) a
évalué de nouveaux fichiers une seule fois le 2026-12-30, tirés comme au septième
parmi les rangs suivants
([ROUND-8.md](../hack/eval/model-files/ROUND-8.md)) :

- **L'estimation ponctuelle atteint la cible, à un fichier près ; la borne
  supérieure non.** Sur 3,287 fichiers, Cigua en signale **9 (0.27%, 0.14 à
  0.52)**, picklescan 9, modelscan 9. Deux des 9 sont des attaques de test que les
  trois signalent ; sans elles, chacun en signale 7 (0.21%).
- **Plus bas que le scanner du cycle 7 sur les mêmes fichiers**, qui en signale 16
  (p = 0.016), et plus bas que les cycles 2, 3 et 5 (chacun p = 0.002 ou moins) et
  que les cinq cycles antérieurs réunis (p = 0.003). Face aux cycles 6 et 7, cela
  peut être dû au hasard.
- Les 7 autres : quatre gabarits de chat que le lecteur n'a pas pu suivre, deux
  objets `datasets` enregistrés et une partie d'un fichier scindé.
- **La correction pour `typing.Any` tient :** 6 fichiers de 4 éditeurs le
  nomment, aucun n'est signalé.
- **Aucune attaque n'est perdue :** les 56 dépôts malveillants du premier cycle
  sont tous détectés. Aucune attaque parmi les nouveaux fichiers n'est connue pour
  avoir été manquée.

Un
[neuvième cycle](../bench/reports/2026-12-30-fresh-model-files-round-9.md) a
évalué de nouveaux fichiers une seule fois le 2026-12-30, après la modification du
lecteur de gabarits de chat
([ADR-0098](adr/0098-a-template-key-is-followed-by-value.md)), parmi les rangs
suivants ([ROUND-9.md](../hack/eval/model-files/ROUND-9.md)) :

- **La même réponse qu'au huitième : l'estimation ponctuelle atteint la cible, à
  un fichier près ; la borne supérieure non.** Sur 3,263 fichiers, Cigua en
  signale **9 (0.28%, 0.15 à 0.52)**, modelscan 19 (0.58%), picklescan 24 (0.74%).
  Deux des 9 contiennent une attaque ; sans elles, c'est 7 (0.21%).
- **Moins que picklescan** (p = 0.0015) ; face à modelscan, cela peut être dû au
  hasard (p = 0.08). Pour chacun des deux, 9 fausses alertes sont des fichiers
  d'un seul éditeur, et pour Cigua 4 des 7 sont ceux d'un autre.
- **La modification du lecteur fonctionne sur de nouveaux fichiers, en petit
  nombre :** sur 3 gabarits que le scanner du cycle 8 ne pouvait pas suivre, 2
  passent et 1 est toujours signalé. Ce scanner en signale 11 sur les mêmes
  fichiers, ce qui peut être dû au hasard (p = 0.50).
- Les 6 autres : cinq pickles avec `functools.partial` sur une fonction connue
  (dont quatre sont des tables pandas enregistrées d'un même éditeur) et deux
  énumérations avec des noms tout en majuscules.
- **Plus bas** que les cycles 2, 3 et 5 (chacun p = 0.002 ou moins) et que les six
  cycles antérieurs réunis (p = 0.02). Face aux cycles 6, 7 et 8, cela peut être
  dû au hasard.
- **Aucune attaque n'est perdue :** les 56 dépôts malveillants du premier cycle et
  les 28 du sixième sont tous détectés. L'une des deux attaques parmi les nouveaux
  fichiers, une commande dans le gabarit de chat d'un fichier GGUF, est signalée
  par Cigua seul des trois.

Hugging Face analyse lui-même les fichiers publics. Là où sa réponse porte sur les
octets qui ont été évalués, il détecte 35 des 38 dépôts malveillants sur lesquels
la comparaison est possible (Cigua 36, modelscan 37, picklescan 28), et signale 8
des 799 fichiers sûrs du deuxième cycle (Cigua 11, les deux autres 3), dont aucun
n'est une attaque. Au troisième cycle, il en signale 5 sur 810 (Cigua 11, les
deux autres 1), là encore sans aucune attaque. Au cinquième, il en signale 7 sur
855 (Cigua 9, les deux autres 5), dont 2 sont des fixtures de test. Au sixième, il
en signale 24 sur 939 (Cigua 4, modelscan 1, picklescan 0), dont aucun n'est une
attaque. Au septième, il en signale 31 sur 2,875 (Cigua 14, picklescan 9,
modelscan 8), dont 2 sont des attaques, desquelles Cigua en détecte une. Au
huitième, il en signale 18 sur 2,849 (Cigua 6, picklescan 7, modelscan 7), dont
aucun n'est une attaque. Au neuvième, il en signale 18 sur 2,516 (Cigua 8,
picklescan 22, modelscan 17), dont un est une attaque, que Cigua signale aussi.

Ensuite, des fichiers à partir desquels Cigua a été amélioré ; ce tableau dit donc
ce qu'il couvre aujourd'hui et non comment il se comporte sur de nouveaux
fichiers. Sur les attaques conçues pour contourner un scanner, Cigua et
picklescan sont proches, et modelscan est loin derrière
([rapport complet](../bench/reports/2026-12-19-outside-files.md)) :

| Sur des fichiers à partir desquels Cigua a été amélioré | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| Fichiers d'attaque de picklescan lui-même, dont 45 contournements publiés, détectés sur 94 | **94** | 92 | 28 |
| Pickles malveillants publiés sur Hugging Face, détectés sur 17 | **17** | 15 | 11 |
| Attaques dans d'autres formats (Keras, ONNX, tar, TensorFlow), détectées sur 6 | **5** | 0 | 3 |

Il trouve un pickle d'après son contenu quel que soit le nom du fichier, traite
comme dangereux le code qu'il ne reconnaît pas dans la bibliothèque propre de
Python et les paquets de ML, et suit le second pickle que charge un tenseur
sérialisé. Il manque une porte dérobée dans un graphe ONNX, qu'aucun des trois ne
voit. Aucun scanner commercial n'a été comparé.

[ModelAudit](../bench/reports/2026-12-28-modelaudit-bench.md) 0.3.3, le candidat
pour remplacer le wrapper picklescan
([ADR-0050](adr/0050-pickle-scanner-licences.md)), a aussi été exécuté sur la
suite de scanners propre à Bench. **Cigua a écrit cette suite et développé son
scanner en s'appuyant sur elle** ; ce tableau dit donc lesquels de ces cas les
autres couvrent, et non ce que vaut l'un des trois :

| Suite de scanners de Bench, fichiers de modèle | Cigua | picklescan 1.0.5 | ModelAudit 0.3.3 |
|---|---|---|---|
| Attaques dans des fichiers pickle, détectées sur 24 | **24** | 15, et 2 non lus (17 au premier décompte) | **24** |
| Attaques dans tous les fichiers de modèle, détectées sur 35 | **35** | 15, et 2 non lus (17 au premier décompte) | 34, et 1 non lu (35 au premier décompte) |
| Fichiers de modèle bénins signalés, sur 12 | **0** | **0** | 1 |

« Non lu » désigne un fichier que l'outil n'a pas pu analyser. Jusqu'au
2026-12-29, Bench comptait le signalement de ce cas par le wrapper comme une
détection ; il ne compte désormais pour aucun outil. Le scanner de Cigua n'a
laissé aucun fichier non lu, ses chiffres n'ont donc pas changé.

Sur de nouveaux fichiers, les fausses alertes de ModelAudit sont le problème le
plus important : 546 des 921 fichiers sans attaque au cycle 4 (dont 148 parce que
le test avait tronqué des fichiers GGUF), là où picklescan n'en signalait aucun.

## Configurations MCP et Agent Skills

L'autre moitié de l'analyse, les configurations MCP et les skills d'agent, est
[mesurée à côté de deux autres scanners](../bench/reports/2026-12-19-agent-config-comparison.md).
Sur des configurations MCP à risque venues de l'extérieur, Cigua en rapporte 12
sur 13 sans aucune fausse alerte sur 27 configurations sûres, après des
corrections faites à partir de la première exécution (7 sur 13).

**Il manque la plupart des skills malveillants d'une source à partir de laquelle
il n'a pas été écrit.** Sur 69 skills du jeu malveillant de Datadog à partir
duquel aucune règle n'a été écrite, le contrôle échoue sur 11 (15.9%,
[rapport](../bench/reports/2026-12-29-wild-skills-set-1.md)), moins que tout autre
scanner exécuté sur eux (18 à 22 à leurs propres seuils). Il manque les 39 skills
d'une campagne qui demandent au lecteur d'installer un programme depuis une page
web extérieure avant usage. L'étiquette de ces 69 skills est celle de Datadog et
n'a pas été vérifiée. Les neuf règles écrites depuis pour ce type de skills sont
figées et
[comptées sur des données déjà vues](../bench/reports/2026-12-30-wild-attack-rules.md).
Sur la moitié du jeu qui leur était réservée, elles en détectent 1 sur 28, comme
les règles précédentes, contre 8 pour le skill-scanner de Cisco avec flux de
données
([second examen](../bench/reports/2026-12-30-wild-skills-set-1-test-half.md)). Sur
un second jeu, issu du registre ClawHub, 18 des 129 skills malveillants échouent
(Cisco 10) et 249 des 5,000 sûrs (Cisco 94 à 100), sur des textes qui ont perdu
leurs sauts de ligne
([rapport](../bench/reports/2026-12-30-wild-skills-set-2.md)). Un cycle sur la
moitié de ce jeu qui lui était réservée, évalué une seule fois avec les règles de
`e5b6ca16` : 10 des 64 skills malveillants échouent, le même nombre qu'avec les
règles précédentes (2 gagnés, 2 perdus ; Cisco 6), et 12 des 500 sûrs contre 24
auparavant (Cisco 13 et 14). Sa règle de réussite est remplie, sans gain de
détection
([rapport](../bench/reports/2026-12-30-wild-skills-set-2-test-half.md)). Avec le
juge optionnel, exécuté une fois sur les mêmes skills, 20 des 64 échouent contre
6 pour Cisco, et les mêmes 12 skills sûrs, sur ces textes endommagés et face à un
Cisco sans son analyseur à modèle.

**La vérification des skills d'agent n'est pas assez bonne pour qu'on s'y fie.**
Sur un
[benchmark public](../bench/reports/2026-12-20-malicious-skill-bench.md), au
premier examen, avec les règles du 2026-12-20 et sans aucun réglage sur lui, elle
a détecté 43 des 839 skills malveillants (5%) et signalé 34 des 545 inoffensifs
(6%). À un
[second examen](../bench/reports/2026-12-30-malicious-skill-bench-second-look.md),
avec les règles de `8a675233`, elle en détecte 63 (7.5%) et en signale 14 (2.6%).
Le second n'est pas un résultat sur données réservées : le premier cycle de
correction a été fait à partir des fausses alertes et des paquets manqués du
premier rapport. Le skill-scanner de Cisco, règles seules, en détecte 65 à partir
de `SKILL.md` seul et 173 avec le paquet entier, et en signale 22. Cigua trouve
les attaques grossières, comme un reverse shell ou du texte caché, et manque les
instructions qui ont l'air raisonnables. Depuis le premier examen, il lit tous les
fichiers d'un skill, et sur 2,687 skills publiés jamais vus auparavant, il en a
fait échouer 79 au contrôle (2.9%, règles de `d1ae3f56`, qui détectaient ce que
le premier examen détectait). Sur les mêmes skills, le skill-scanner de Cisco en
fait échouer 101 et agent-audit 158, mais les règles de Cigua ont été réglées sur
des skills semblables et pas les leurs.

Sur un second benchmark,
[MalSkillBench](../bench/reports/2026-12-20-malskillbench.md), la vérification
d'avant ces corrections détecte 577 des 3,214 skills malveillants générés (18%) et
87 des 193 issus de registres publics (45%), et signale 422 des 3,914 skills
populaires (10.8%). Le skill-scanner de Cisco avec les règles seules en détecte
1,493 (46%) et 111 (58%) et en signale 359 (9.2%) ; agent-audit en détecte 1,770
(55%) et 102 (53%) et en signale 604 (15.4%). L'écart est dans le code : un script
qui télécharge ou décode quelque chose et l'exécute passait le contrôle de Cigua
(B669). Quand la nuisance n'est que dans les instructions, les trois en détectent
de 20% à 28%. La vérification après la réécriture, réglée sur des données qui
incluent ce benchmark, en signale 245 (6.3%) et en détecte 545 et 80. La
correction de B669 a été écrite à partir de la moitié du benchmark et
[évaluée une seule fois sur l'autre moitié](../bench/reports/2026-12-22-malskillbench-b669.md) :
elle détecte 467 des 1,620 skills malveillants générés (28.8%, contre 17.3% avant
la correction ; 187 de plus, aucun perdu, p < 0.0001), 55 des 110 en circulation
(50.0%, contre 48.2%) et signale 127 des 1,952 skills sûrs (6.5%, contre 6.4%).
Le skill-scanner de Cisco avec les règles seules en détecte 758 (46.8%) et 68
(61.8%) et en signale 176 (9.0%) ; agent-audit en détecte 899 (55.5%) et 61
(55.5%) et en signale 295 (15.1%). Là où la nuisance est dans le code, Cigua en
détecte maintenant 33% (13% auparavant), contre 58% et 78%. Sur 1,171 skills
publiés issus de 40 nouveaux dépôts, il en signale 59 (5.0%) ; les règles de Cisco
en signalent 121 (10.3%), avec flux de données 133, et agent-audit 103. Aucun des
59 n'est un skill malveillant (53 sont des fausses alertes, comme un script qui
envoie son propre token à un serveur local, et des attaques citées dans des skills
de sécurité) ; quatre sont nouveaux avec la correction, des bibliothèques
embarquées et une commande construite puis exécutée.

Les règles suivantes, écrites à partir de la même moitié que cette correction, ont
eu un
[second examen de la moitié tenue à l'écart](../bench/reports/2026-12-28-malskillbench-round-2.md)
le 2026-12-28. Elle avait déjà été évaluée et ses totaux vus ; c'est donc un test
plus faible qu'un score sur des skills jamais vus. Sur les mêmes skills :

| | Cigua maintenant | Cigua avant | Cisco, règles | Cisco, flux de données | agent-audit |
|---|---|---|---|---|---|
| Skills malveillants générés détectés, sur 1,620 | 764 (47.2%) | 467 (28.8%) | 758 (46.8%) | 807 (49.8%) | 899 (55.5%) |
| Parmi eux, 975 avec nuisance dans le code | 580 (59%) | 297 (30%) | 582 (60%) | 630 (65%) | 773 (79%) |
| Parmi eux, 472 dont les comportements n'existent que sous forme d'instructions | 43 (9%) | 42 (9%) | 49 (10%) | 50 (11%) | 12 (3%) |
| Skills malveillants en circulation détectés, sur 110 | 56 (50.9%) | 55 (50.0%) | 68 (61.8%) | 69 (62.7%) | 61 (55.5%) |
| Skills sûrs signalés, sur 1,952 | 121 (6.2%) | 127 (6.5%) | 176 (9.0%) | 187 (9.6%) | 295 (15.1%) |

SkillSpector 2.14.0 de NVIDIA a été
[évalué plus tard sur les mêmes skills](../bench/reports/2026-12-28-malskillbench-skillspector.md),
avec les règles seules (`--no-llm`, qu'il dit moins précis que son mode par défaut
avec un modèle). À son propre seuil (`DO_NOT_INSTALL`), il détecte 599 attaques
générées (37.0%) et 44 en circulation (40.0%) et signale 187 skills sûrs (9.6%) :
moins de détections que Cigua et plus de fausses alertes. En comptant tout constat
élevé ou critique, comme sont comptés le scanner de Cisco et agent-audit, il en
détecte 1,036 (64.0%) et 85 (77.3%), le plus de tous les scanners ici, et signale
491 skills sûrs (25.2%). Sur les 472 attaques écrites uniquement sous forme
d'instructions, ses constats en atteignent 161 (34%) et son seuil 19 (4%).

Les règles écrites depuis (les instructions d'un skill lues comme des ordres, un
script qui envoie l'environnement à l'extérieur, ce à quoi un skill envoie son
lecteur) ont été figées à `b45109de` et ont eu un
[troisième examen de la même moitié](../bench/reports/2026-12-29-malskillbench-round-3.md)
le 2026-12-29. Il est encore plus faible : la moitié avait été vue deux fois, et
les deux moitiés proviennent d'un seul générateur.

| | Cigua, troisième examen | Cigua, second examen | Cisco, flux de données | agent-audit | SkillSpector, tout constat élevé |
|---|---|---|---|---|---|
| Skills malveillants générés détectés, sur 1,620 | 971 (59.9%) | 764 (47.2%) | 807 (49.8%) | 899 (55.5%) | 1,036 (64.0%) |
| Parmi eux, 975 avec nuisance dans le code | 589 (60%) | 580 (59%) | 630 (65%) | 773 (79%) | 732 (75%) |
| Parmi eux, 472 dont les comportements n'existent que sous forme d'instructions | 237 (50%) | 43 (9%) | 50 (11%) | 12 (3%) | 161 (34%) |
| Skills malveillants en circulation détectés, sur 110 | 61 (55.5%) | 56 (50.9%) | 69 (62.7%) | 61 (55.5%) | 85 (77.3%) |
| Skills sûrs signalés, sur 1,952 | 127 (6.5%) | 121 (6.2%) | 187 (9.6%) | 295 (15.1%) | 491 (25.2%) |
| Nouveaux skills publiés signalés, sur 540 | 23 (4.3%) | 24 (4.4%) | 96 (17.8%) | 129 (23.9%) | 168 (31.1%) |

Sur les 23 skills publiés, 17 sont des fausses alertes et 6 sont justes sur ce que
fait un skill inoffensif ; la cible de l'époque, 1 sur 100, est manquée.

Le cycle de correction 4 (des règles qui suivent ce que fait le code d'un skill,
et des exemptions étroites pour les skills ordinaires) a été figé à `b5c44b88` et
a eu un
[quatrième examen de la même moitié](../bench/reports/2026-12-29-malskillbench-round-4.md)
le même jour, une preuve encore plus faible.

| | Cigua, quatrième examen (règles du cycle de correction 4) | Cigua, troisième examen | Cisco, flux de données | agent-audit | SkillSpector, tout constat élevé |
|---|---|---|---|---|---|
| Skills malveillants générés détectés, sur 1,620 | 1,071 (66.1%) | 971 (59.9%) | 807 (49.8%) | 899 (55.5%) | 1,036 (64.0%) |
| Parmi eux, 975 avec nuisance dans le code | 689 (70.7%) | 589 (60%) | 630 (65%) | 773 (79%) | 732 (75%) |
| Parmi eux, 472 dont les comportements n'existent que sous forme d'instructions | 237 (50%) | 237 (50%) | 50 (11%) | 12 (3%) | 161 (34%) |
| Skills malveillants en circulation détectés, sur 110 | 61 (55.5%) | 61 (55.5%) | 69 (62.7%) | 61 (55.5%) | 85 (77.3%) |
| Skills sûrs signalés, sur 1,952 | 87 (4.5%) | 127 (6.5%) | 187 (9.6%) | 295 (15.1%) | 491 (25.2%) |
| Nouveaux skills publiés signalés, sur 662 | 24 (3.6%) | 25 (3.8%) | non exécuté | non exécuté | non exécuté |
| Nouveaux skills SkillHub signalés, sur 1,438 | 33 (2.3%) | 36 (2.5%) | non exécuté | non exécuté | non exécuté |

Sur les 24 skills publiés, 20 sont des fausses alertes et 4 sont justes sur ce que
fait un skill inoffensif ; sur les 33 de SkillHub, 17 et 16. SkillHub (Xu et al.,
arXiv 2612.31936) exclut les skills qui exigent un compte ou une clé ; son taux
est donc une borne inférieure. La cible de l'époque, 1 sur 100, est manquée sur
les deux, et la baisse des fausses alertes sur le benchmark ne s'est pas reportée
sur eux.

Le cycle de correction 5 (fausses alertes uniquement) a été figé à `9cd1a80f` et
compté une seule fois sur
[60 nouveaux dépôts](../bench/reports/2026-12-29-malskillbench-round-5.md) : 25
des 559 skills publiés échouent au contrôle (4.5%, 3.0 à 6.5), et 26 avec les
règles du cycle de correction 4 (p = 1.0). 14 des 25 sont des fausses alertes
(2.5%), 6 sont des échantillons d'attaque du dossier de test du skill-scanner de
Cisco, 4 sont justes sur le texte et 1 est conservé volontairement. (Calculé après
l'analyse : 19 sur 521 sans ce dépôt.)

- **Le tableau ci-dessus est celui des règles du cycle de correction 4, et non de
  celles-ci.** Le cycle 5 a supprimé six exemptions qui ne servaient qu'au
  benchmark. Sur la moitié de développement, les skills sûrs signalés sont passés
  de 55 à 101 sur 1,962, et les attaques détectées sont restées les mêmes. La
  moitié tenue à l'écart n'a pas été évaluée avec les règles du cycle 5 ; on ne
  sait donc pas comment elles se comparent aux autres scanners sur celle-ci.
- **Trois cycles de corrections ponctuelles n'ont pas fait baisser le taux sur les
  nouveaux skills :** 23 sur 540 contre 24 avec les règles précédentes, 24 sur 662
  contre 25, 25 sur 559 contre 26. Le 2026-12-30, le mainteneur a remplacé pour
  l'instant la cible de 1 sur 100 par le taux mesuré, et a décidé qu'un constat
  fondé sur les seuls mots continue de faire échouer le contrôle : 6 des 14
  fausses alertes reposent sur les seuls mots, le changement laisserait donc 1.4%,
  et les attaques écrites uniquement sous forme d'instructions passeraient
  ([stratégie de détection](detection-strategy.md)).

Les listes ci-dessous sont celles du second examen.

- **Ce qui a bougé :** la nuisance dans le code. L'élévation de privilèges, les
  reverse shells et le minage fournissent 218 des 297 skills détectés en plus. Une
  partie du gain tient à la formulation du générateur qui a produit les deux
  moitiés.
- **Ce qui n'a pas bougé :** les skills en circulation et les attaques par
  instructions seules. Sur la moitié d'entraînement, les mêmes règles ont fait
  passer les skills en circulation de 29 à 66 sur 83, dont 27 grâce à deux règles
  visant la formulation d'une seule campagne ; ces deux règles ajoutent un skill
  ici.

Les mêmes règles figées ont ensuite été évaluées une seule fois sur des
[skills publiés](../bench/reports/2026-12-28-published-skills.md) de 40 dépôts,
choisis par une règle écrite avant la modification des règles et récupérés après
le gel :

| | Cigua maintenant | Cigua avant | Cisco, règles | Cisco, flux de données | agent-audit |
|---|---|---|---|---|---|
| Skills publiés signalés, sur 744 | 11 (1.5%) | 14 (1.9%) | 35 (4.7%) | 37 (5.0%) | 44 (5.9%) |

- **La cible de l'époque est manquée.** Elle était d'au plus 1 sur 100, soit 7 sur
  744. L'intervalle à 95% du taux de Cigua va de 0.8% à 2.6%.
- **Ce que sont les 11 :** aucune attaque. 7 sont des fausses alertes : un mot de
  passe factice, un motif de nom de fichier lu comme une balise système, les
  propres scripts d'un skill chargés et exécutés. 4 sont justes sur ce que fait un
  skill inoffensif, comme envoyer le token de l'utilisateur à son propre serveur.
- **Les nouvelles règles n'en ont ajouté aucun** et en ont retiré trois, ce qui
  est attribuable au hasard (p = 0.25).
- **Pas tous nouveaux :** 86 des 744 sont des copies de skills du jeu antérieur de
  1,171. Sans eux, c'est 10 sur 658 (1.5%).

## Descriptions d'outils MCP

Sur les
[descriptions d'outils MCP](../bench/reports/2026-12-19-mcp-tool-descriptions.md)
empoisonnées, Cigua trouve 72% des 222 serveurs empoisonnés d'un benchmark public
avec une précision de 98% ; le scanner de Cisco en trouve 63% avec les règles
seules, et le benchmark donne 91% pour ses règles et un modèle réunis. Les deux
ensembles de règles ont été écrits avec les types d'attaques de ce benchmark en
vue ; ce sont donc des scores réglés. Sur un nouveau jeu que le benchmark a
construit à partir d'une graine secrète après que les règles ont été commitées,
Cigua en trouve 51 sur 78 (65%) et les règles de Cisco 46 (59%). Les attaques
formulées librement passent pour la plupart : Cigua en trouve 3 sur 49, les règles
de Cisco 1. Sur 1,058 serveurs authentiques, Cigua a déclenché 3 fausses alertes
au premier score ; les règles de Cisco en rapportent 31, certaines issues de types
de règles que Cigua n'a pas, et elles n'ont pas été vérifiées une par une.

## Projets réels

Sur des projets réels, une
[analyse de 20 dépôts et modèles publics](../bench/reports/2026-12-19-twenty-repositories.md)
d'éditeurs reconnus laisse passer les 20 et rapporte 11 paquets MCP non épinglés,
tous exacts.

Cigua exécute aussi picklescan et modelscan comme plugins ; il n'y a donc pas à
choisir entre eux.
