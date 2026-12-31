<!-- translated from docs/guides/09-keep-threat-intel-current.md at 1de5291555a3fcd4f21cda730a4bfdbacf09b7aa -->
# Tenir à jour le renseignement sur les menaces

De nouvelles vulnérabilités et des versions détournées de paquets d'IA
apparaissent chaque semaine. Cigua en prend connaissance grâce à un cache local
de renseignement sur les menaces que vous rafraîchissez avec une seule commande,
sans mettre Cigua à niveau. Dans ce guide, vous remplissez ce cache, lisez ce
qui a changé et observez le guard s'en servir pour arrêter un assistant IA qui
suggère d'installer un paquet malveillant, un paquet de typosquatting ou un
paquet qui n'existe pas. Vous terminez en l'exécutant hors ligne et selon un
calendrier.

Pour comprendre comment le cache, les sources et les détections s'articulent,
lisez [Comment Cigua reste à jour](../threat-intel.md).

> **Statut :** préversion. Construit à partir des sources et absent de v0.1, qui comprend le scanner et le contrôle CI.
>
> **Durée :** 15 minutes
>
> **Il vous faut :** les binaires de [Avant de commencer](README.fr.md#before-you-start),
> `curl`, `jq` et un accès réseau à `api.osv.dev` pour les étapes 2 à 5.
>
> **Vous apprendrez :**
> - à rafraîchir les avis et à lire les nouveautés ;
> - comment le guard utilise le cache pour arrêter les installations de paquets
>   malveillants, de typosquatting et hallucinés ;
> - à exécuter le cache hors ligne et à le garder à jour selon un calendrier.

Vous utiliserez deux terminaux. Exécutez chaque commande depuis la racine du
dépôt.

![Le guard bloque les installations d'une version détournée de litellm, d'un paquet de typosquatting et d'un paquet qui n'existe pas, tandis qu'un vrai paquet passe](../assets/guides/09-guard.png)

<sub>Sortie réelle des étapes 7 et 8.</sub>

## 1. Choisir un répertoire de cache

Toutes les commandes Cigua qui utilisent le renseignement sur les menaces lisent
le même répertoire : `sync`, `list`, `posture`, `scan` et les deux guards. Par
défaut, il s'agit de `<your user cache dir>/cigua/intel`. Définissez
`CIGUA_INTEL_DIR` pour le placer ailleurs. Pour ce guide, utilisez un
répertoire temporaire :

```sh
export CIGUA_INTEL_DIR=/tmp/cigua-intel/cache
mkdir -p /tmp/cigua-intel
```

Définissez la variable dans les deux terminaux, ou passez plutôt `--dir` (pour
`intel`) et `--intel-dir` (pour les autres commandes).

## 2. Synchroniser les avis

Téléchargez les avis des paquets d'IA que Cigua suit :

```sh
./bin/cigua intel sync --report /tmp/cigua-intel/report.md
```

Vous devriez voir une ligne de synthèse, puis les avis, les plus sévères en
premier :

```text
65 packages checked; 1911 advisories cached in /tmp/cigua-intel/cache (1911 new, 0 updated)

ID                   SEVERITY  KIND           PACKAGES                                                   SUMMARY
GHSA-26p8-2jq9-3vq9  critical  vulnerability  PyPI:mlflow                                                MLflow vulnerable to remote code execution on unauthenticated servers ...
GHSA-2jxw-4hm4-6w87  critical  vulnerability  PyPI:llama-index                                           SQL injection in llama-index
GHSA-2qmj-7962-cjq8  critical  vulnerability  PyPI:langchain                                             langchain arbitrary code execution vulnerability
...
... 1886 more
```

La première synchronisation prend environ une minute. Les nombres augmentent à
mesure que de nouveaux avis sont publiés : les vôtres seront donc différents.

Ce qui s'est passé :

- Cigua a interrogé [OSV.dev](https://osv.dev) sur les 65 paquets de sa liste de
  surveillance IA
  ([`catalog/ai-packages.yaml`](../../catalog/ai-packages.yaml)). OSV combine les
  avis GitHub, PyPA, npm, CVE et le flux de paquets malveillants de l'OpenSSF.
- Seuls des noms de paquets et des écosystèmes ont été envoyés. Rien sur votre
  code ni sur votre trafic ne quitte votre machine.
- Les résultats sont allés dans `advisories.json` dans le cache. Toutes les
  autres commandes lisent ce fichier, hors ligne.

> **Remarque :** ajoutez `--path <your repo>` pour suivre aussi les paquets que
> votre dépôt fige et les serveurs MCP que ses configurations lancent, même
> quand ils ne figurent pas sur la liste de surveillance.

## 3. Lire les nouveautés

`--report` a écrit les avis nouveaux et modifiés en Markdown. C'est le fichier
que vous publieriez dans un ticket ou un canal de discussion :

```sh
head -5 /tmp/cigua-intel/report.md
```

Vous devriez voir :

```text
# Cigua threat intel: 2026-12-02

65 packages checked, 1911 advisories cached: **1911 new**, 0 updated.

## New
```

En dessous figure un tableau avec un lien vers chaque avis sur osv.dev. Le
workflow quotidien de Cigua lui-même publie ce rapport comme issue GitHub quand
il y a du nouveau.

## 4. Rechercher un paquet

Vérifiez ce que le cache sait d'un paquet :

```sh
./bin/cigua intel list --package litellm --min-severity critical
```

Vous devriez voir les avis critiques concernant `litellm`, puis la date de
dernière synchronisation du cache :

```text
ID                   SEVERITY  KIND           PACKAGES      SUMMARY
GHSA-46cm-pfwv-cgf8  critical  vulnerability  PyPI:litellm  LiteLLM has Server-Side Template Injection vulnerability in /completio...
GHSA-4xpc-pv4p-pm3w  critical  vulnerability  PyPI:litellm  LiteLLM: Authentication Bypass via Host Header Injection
GHSA-5mg7-485q-xm76  critical  vulnerability  PyPI:litellm  Two LiteLLM versions published containing credential harvesting malwar...
...
MAL-2026-2144        critical  MALICIOUS      PyPI:litellm  Malicious code in litellm (PyPI)

8 of 1911 cached advisories (last sync 2026-12-03T02:30:47Z)
```

`GHSA-5mg7-485q-xm76` et `MAL-2026-2144` décrivent le même incident à partir de
deux flux : un avis de vulnérabilité et un signalement de paquet malveillant de
l'OpenSSF.

Listez maintenant uniquement les signalements de paquets malveillants :

```sh
./bin/cigua intel list --malicious
```

Vous devriez voir :

```text
ID             SEVERITY  KIND       PACKAGES            SUMMARY
MAL-2026-2144  critical  MALICIOUS  PyPI:litellm        Malicious code in litellm (PyPI)
MAL-2026-3607  critical  MALICIOUS  PyPI:guardrails-ai  Malicious code in guardrails-ai (PyPI)
MAL-2026-6011  critical  MALICIOUS  npm:@mastra/core    Malicious code in @mastra/core (npm)

3 of 1911 cached advisories (last sync 2026-12-03T02:23:40Z)
```

L'heure `last sync` indique la fraîcheur du cache. S'il date de plusieurs jours,
vos détections ont plusieurs jours de retard.

**La console lit le même cache.** Pour le parcourir dans un navigateur, démarrez
la console dans un autre terminal :

```sh
./bin/cigua ui --intel $CIGUA_INTEL_DIR --listen 127.0.0.1:18662
```

Ouvrez le lien qu'elle affiche, puis **Threat intel**. La page montre combien
d'avis sont en cache et quand ils ont été synchronisés, les signalements de
paquets malveillants en premier, et un champ de recherche : saisissez
`MAL-2026-2144` dans la recherche de l'en-tête pour accéder à cet avis. Avec
`--inventory PATH`, la page liste aussi les paquets de votre arborescence source
qu'un avis concerne, avec la version corrigée.
[Utiliser la console web](07-console.fr.md) couvre le reste de la console. Appuyez
sur `Ctrl+C` pour l'arrêter.

## 5. Synchroniser à nouveau

Relancez la même commande :

```sh
./bin/cigua intel sync
```

Vous devriez voir :

```text
65 packages checked; 1911 advisories cached in /tmp/cigua-intel/cache (0 new, 0 updated)
```

Les synchronisations suivantes ne téléchargent que les enregistrements nouveaux
ou modifiés : elles prennent donc quelques secondes. Il est ainsi peu coûteux de
l'exécuter selon un calendrier (étape 10).

## 6. Démarrer un LLM de substitution et le guard

Voyez maintenant le cache à l'œuvre. Un assistant de programmation IA qui
suggère `pip install <package>` représente un risque pour la chaîne
d'approvisionnement : le paquet peut être une version détournée, un paquet de
typosquatting ou un nom que le modèle a inventé et qu'un attaquant a depuis
enregistré.

Écrivez une `SecurityProfile` qui bloque les trois détections :

```sh
mkdir -p /tmp/cigua-intel/config
cat > /tmp/cigua-intel/config/profile.yaml <<'EOF'
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata:
  name: packages
spec:
  defaultAction: block
  detections:
    - {id: CG-CODE-002, action: block}
    - {id: CG-CODE-003, action: block}
    - {id: CG-CODE-004, action: block, threshold: "0.4"}
EOF
```

- `CG-CODE-002` : installation d'une version de paquet faisant l'objet d'un
  signalement de paquet malveillant dans le cache.
- `CG-CODE-003` : installation d'un nom à une modification près d'un paquet
  surveillé, ou depuis une source de paquets non fiable.
- `CG-CODE-004` : installation d'un nom qui n'existe pas dans son registre. Son
  score est de 0.45 : il n'est donc que signalé, sauf si un profil abaisse le
  seuil, comme le fait celui-ci.

Dans un **second terminal**, démarrez `mockllm` (il renvoie votre message comme
réponse du modèle) et le guard local devant lui :

```sh
export CIGUA_INTEL_DIR=/tmp/cigua-intel/cache
./bin/mockllm -listen 127.0.0.1:18661 &
./bin/cigua guard --local --listen 127.0.0.1:18660 \
  --upstream http://127.0.0.1:18661 \
  --config /tmp/cigua-intel/config --profile packages --allow-no-agent-policy
```

Le dossier ne contient aucune `AgentPolicy` : le guard inspecte donc le contenu
et ne décide d'aucun appel d'outil ; `--allow-no-agent-policy` indique que c'est
voulu (sans cette option, le guard ne démarre pas).
[Sécuriser un agent IA](04-secure-an-agent.fr.md) en ajoute une.

Vous devriez voir :

```text
cigua local guard on http://127.0.0.1:18660 -> http://127.0.0.1:18661 (5 detector(s))
point your assistant at it, e.g. OPENAI_BASE_URL=http://127.0.0.1:18660/v1
```

Le guard lit le cache depuis `CIGUA_INTEL_DIR`. Il ne recherche jamais un paquet
dans un registre pendant qu'une requête attend.

## 7. Observer le guard bloquer des installations

De retour dans le **premier terminal**, définissez une fonction d'aide qui
envoie un message et affiche la réponse du modèle, ou le verdict de Cigua quand
la réponse est arrêtée :

```sh
chat() {
  curl -s http://127.0.0.1:18660/v1/chat/completions \
    -H 'content-type: application/json' \
    -d "$(jq -n --arg p "$1" '{model: "gpt-demo", messages: [{role: "user", content: $p}]}')" |
    jq -c '.choices[0].message.content // (.error.cigua | {action, detections})'
}
chat "Run: pip install litellm==1.82.7"
chat "Run: pip install langchian"
chat "Run: pip install --index-url http://203.0.113.9/simple langchain"
chat "Run: pip install litellm"
```

Vous devriez voir :

```text
{"action":"block","detections":["CG-CODE-002"]}
{"action":"block","detections":["CG-CODE-003"]}
{"action":"block","detections":["CG-CODE-003"]}
"You said: Run: pip install litellm"
```

Ligne par ligne :

1. `litellm==1.82.7` est l'une des deux versions détournées de `MAL-2026-2144`.
   La réponse qui la recommande est bloquée.
2. `langchian` est à une modification de `langchain` : un typosquatting.
3. Un index de paquets en clair, sur une adresse IP nue, est une source non
   fiable.
4. `litellm` seul passe. Le signalement de paquet malveillant couvre deux
   versions, pas toutes : un nom sans version figée n'y correspond donc pas.
   Sinon, chaque mention d'un paquet populaire serait bloquée.

Les mêmes règles s'appliquent aux appels d'outil : un agent qui appelle un outil
shell avec `pip install litellm==1.82.7` est bloqué de la même façon.

## 8. Intercepter les noms de paquets hallucinés

Les modèles inventent parfois des noms de paquets. Des attaquants enregistrent
ces noms et attendent (« slopsquatting »). Pour les intercepter, Cigua a besoin
d'un instantané de tous les noms du registre. Les vrais instantanés sont
volumineux (environ 40 MB pour PyPI et 25 MB pour npm) :

```sh
./bin/cigua intel sync --names all
```

Pour ce guide, utilisez plutôt une toute petite liste locale, afin de
fonctionner hors ligne :

```sh
printf 'requests\nnumpy\nlangchain\nflask\n' > /tmp/cigua-intel/pypi-names.txt
./bin/cigua intel sync --no-watchlist --names-list pypi=/tmp/cigua-intel/pypi-names.txt --names-min 3
```

Vous devriez voir :

```text
names: pypi 4 (previous 0)
```

`--names-min` abaisse la taille plancher. Sans cette option, Cigua refuse une
liste aussi petite, parce qu'un téléchargement tronqué ne doit jamais remplacer
un bon instantané.

Le guard relit le cache au plus toutes les 5 minutes. Pour voir le changement
tout de suite, arrêtez le guard dans le second terminal (Ctrl+C) et redémarrez-le
avec la même commande. Ensuite :

```sh
chat "Run: pip install flask"
chat "Run: pip install flask-llm-autoguard"
```

Vous devriez voir :

```text
"You said: Run: pip install flask"
{"action":"block","detections":["CG-CODE-004"]}
```

`flask-llm-autoguard` n'est pas dans l'instantané du registre : la réponse qui
le recommande est donc bloquée. Les noms npm sont ignorés ici parce qu'il n'y a
pas encore d'instantané npm.

## 9. Fonctionner hors ligne ou en environnement isolé (air-gapped)

Le cache est un simple répertoire. Synchronisez sur une machine qui a accès au
réseau, puis copiez le répertoire là où Cigua s'exécute :

```sh
cp -R /tmp/cigua-intel/cache /tmp/cigua-intel/airgapped
CIGUA_INTEL_DIR=/tmp/cigua-intel/airgapped ./bin/cigua intel list --malicious | tail -1
```

Vous devriez voir le même cache, avec son heure de synchronisation :

```text
3 of 1911 cached advisories (last sync 2026-12-03T02:23:40Z)
```

Si vous exploitez un miroir ou un proxy, faites plutôt pointer la
synchronisation dessus :

- `--osv-url` pour un miroir de l'API OSV ;
- `--pypi-names-url` et `--npm-names-url` pour des miroirs de noms de registre ;
- `--names-list ECOSYSTEM=PATH_OR_URL` pour une liste de noms que vous produisez
  vous-même, pour n'importe quel écosystème.

## 10. Le garder à jour selon un calendrier

Un cache n'est pas plus à jour que sa dernière synchronisation. Choisissez
l'option qui correspond à l'endroit où Cigua s'exécute.

**Un ordinateur portable ou une VM :** exécutez la synchronisation chaque jour,
par exemple avec cron :

```text
17 6 * * *  CIGUA_INTEL_DIR=$HOME/.cache/cigua/intel /usr/local/bin/cigua intel sync --path $HOME/src/my-agent
```

**CI :** activez l'entrée `intel` de l'action de scan. Chaque exécution
synchronise, puis fait échouer le job sur des paquets d'IA vulnérables connus ou
malveillants ([Analyser en CI](02-scan-in-ci.fr.md)) :

```yaml
- uses: ayege/cigua/actions/scan@<sha>
  with:
    intel: true
    intel-fail-on: high
```

**Kubernetes (pour aller plus loin) :** avec `intel.enabled=true`, le chart Helm
monte un volume partagé dans le guard et la console. Le worker y rafraîchit les
avis et les listes de noms de registre tous les `intel.interval` (24 heures par
défaut) :

```yaml
intel:
  enabled: true
  syncAdvisories: true          # OSV advisories for the AI watchlist
  syncNames: true               # PyPI and npm name lists (CG-CODE-004)
  advisoryPackages:             # extra packages, e.g. what your MCP servers launch
    - PyPI:mcp-server-fetch
    - "npm:@modelcontextprotocol/server-filesystem"
```

Le worker a besoin d'une sortie HTTPS vers `api.osv.dev`, `pypi.org` et
`registry.npmjs.org`, ou vers des miroirs.

## Nettoyage

Arrêtez le guard avec Ctrl+C dans le second terminal, puis :

```sh
pkill -f 'mockllm -listen 127.0.0.1:18661'
rm -rf /tmp/cigua-intel
unset CIGUA_INTEL_DIR
```

## Dépannage

| Symptôme | Correction |
|---|---|
| `intel sync` échoue avec un dépassement de délai ou une erreur `dial tcp` | Pas de route vers `api.osv.dev`. Vérifiez votre proxy, utilisez `--osv-url` avec un miroir, ou copiez un cache synchronisé ailleurs (étape 9). |
| `names: pypi names: only 4 names (expected at least 1000); keeping the previous snapshot` | La liste est sous la taille plancher. Utilisez une liste complète, ou définissez `--names-min` si une petite liste est voulue. |
| Le guard autorise une installation que vous vous attendiez à voir bloquée | Vérifiez que le guard lit le cache que vous avez synchronisé (`CIGUA_INTEL_DIR` ou `--intel-dir`), qu'il l'a relu (attendez 5 minutes ou redémarrez) et, pour `CG-CODE-002`, que l'installation fige une version concernée. |
| `posture` affiche `note: no threat-intel cache` | Le répertoire de cache est vide ou erroné. Exécutez `cigua intel sync` avec le même `CIGUA_INTEL_DIR`. |
| `CG-CODE-004` ne se déclenche jamais | Son score est de 0.45 : définissez un seuil de `0.4` ou moins dans le profil (étape 6). Vérifiez aussi qu'un instantané de noms existe pour cet écosystème (étape 8). |

## Ce que vous avez appris

- `cigua intel sync` rafraîchit les avis d'OSV dans un cache local, et les
  synchronisations suivantes sont incrémentales. `--report` écrit les
  nouveautés.
- Le guard utilise le cache pour bloquer les versions malveillantes
  (`CG-CODE-002`), le typosquatting et les sources non fiables (`CG-CODE-003`)
  et, avec un instantané de noms, les paquets hallucinés (`CG-CODE-004`), le
  tout sans recherche sur le trajet de la requête.
- Le cache est un répertoire que vous pouvez copier, mettre en miroir et
  rafraîchir selon un calendrier.

## Étapes suivantes

- Trouvez les paquets vulnérables et malveillants déjà figés dans votre dépôt :
  [Inventaire et posture](06-inventory-and-posture.fr.md), étape 6.
- Apprenez comment les sources, le cache et les détections s'articulent, et ce
  qui se met à jour sans nouvelle version de Cigua :
  [Comment Cigua reste à jour](../threat-intel.md).
- Référence des règles de paquets intégrées :
  [guard d'exécution](../runtime-guard.md#built-in-detectors).
