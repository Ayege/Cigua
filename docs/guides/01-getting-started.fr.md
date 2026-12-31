<!-- translated from docs/guides/01-getting-started.md at 1a093ba99c4c2150948618cb531620942a6e5ad3 -->
# Prise en main de Cigua

Dans ce tutoriel, vous installez Cigua, vérifiez qu'il peut s'exécuter, analysez
deux petits dépôts d'agent, lisez un constat et le corrigez, mettez Cigua en
place dans votre propre dépôt et l'ajoutez à la CI. L'un des dépôts d'exemple
est truffé de problèmes (un fichier de modèle malveillant, un outil MCP
empoisonné, une clé d'API divulguée). L'autre est propre.

Tout s'exécute sur votre machine. Vous n'avez besoin ni de Docker, ni de
Kubernetes, ni d'une clé d'API de LLM. Les analyses de ce guide n'effectuent
aucun appel réseau.

> **État :** fait partie de la v0.1, le scanner et le contrôle CI, publiée sous la forme v0.1.0.
>
> **Durée :** 20 minutes
>
> **Il vous faut :** un clone de ce dépôt, Go 1.21 ou ultérieur et `make`. Python 3.10 ou ultérieur (`python3`) est nécessaire pour analyser les fichiers de modèle (le scanner de pickle est un script Python ; le `python3` de base de macOS est la version 3.9)
>
> **Vous apprendrez :**
> - à installer Cigua et à vérifier l'installation avec `cigua doctor`
> - à analyser un dépôt, à lire un constat et à le corriger
> - comment le contrôle réussi/échoué détermine le code de sortie
> - à ajouter Cigua à votre dépôt et à GitHub Actions avec `cigua init`
> - à accepter les constats qu'un dépôt a déjà

## 1. Installer Cigua

Ce guide analyse les dépôts d'exemple d'un clone ; il compile donc Cigua à
partir de ce clone. La version v0.1.0 s'installe sans clone (liste ci-dessous).
Depuis la racine du dépôt :

```sh
make build
./bin/cigua version
```

Il vous faut Go 1.21 ou ultérieur (il récupère la chaîne d'outils Go 1.27 figée
par `go.mod`) et `make`.

Vous devriez voir la version, ainsi que le commit à partir duquel le binaire a
été compilé (un binaire compilé hors d'un checkout git affiche seulement la
version) :

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` écrit `cigua` et ses scanners intégrés dans `bin/`. La chaîne
d'outils Go récupère la version de Go figée si la vôtre est plus ancienne.

<details markdown="1">
<summary>Installer la version v0.1.0</summary>

Chaque méthode fournit le même `cigua` avec les deux scanners de référence. Si
vous installez de l'une de ces façons, utilisez `cigua` là où ce guide écrit
`./bin/cigua`.

| Installation | Commande | Prérequis |
|---|---|---|
| Installateur (Linux, macOS) | `CIGUA_VERSION=0.1.0 sh install-cigua.sh`, après l'avoir téléchargé depuis le tag de la version | `curl`, `cosign` |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.0 scan .` | Docker |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.0` | Go 1.21 ou ultérieur (il récupère la chaîne d'outils Go 1.27 figée par `go.mod`), Python 3.10 ou ultérieur |
| Homebrew | `brew install Ayege/tap/cigua` | Homebrew |

Le [README](../../README.fr.md#start-here-scan-a-repository) donne les commandes
exactes de l'installateur. L'installateur n'installe rien tant que le
téléchargement ne correspond pas aux sommes de contrôle signées par le workflow
de publication. L'image Docker s'exécute sous l'utilisateur 65532 : sous Linux,
donnez à `docker run` votre utilisateur (`--user "$(id -u):$(id -g)"`) pour
`cigua ci`, qui écrit `cigua.sarif` dans le dossier monté.

</details>

## 2. Vérifier que Cigua peut s'exécuter

```sh
./bin/cigua doctor
```

`cigua doctor` exécute chaque scanner sur un dossier vide, charge le profil et
essaie d'écrire les fichiers qu'écrit `cigua ci`. Il n'effectue aucun appel
réseau et supprime ce qu'il a créé ; un `cigua` installé par `go install` écrit
son scanner de pickle intégré dans votre dossier de cache, comme le ferait sa
première analyse (ADR-0078). Une machine saine ressemble à ceci (vos chemins et
versions diffèrent ; un `cigua` installé par `go install` n'a pas de fichiers de
scanner à côté de lui et affiche `built into cigua`) :

```text
ok    version        cigua 0.0.0-dev (go1.27.5, linux/amd64, commit 1a2b3c4d5e6f)
ok    agent-config   /home/you/Cigua/bin/cigua-agent-config-scanner
ok    pickle         /home/you/Cigua/bin/cigua-pickle-scanner, Python 3.13.1
ok    profile        built-in default loads (profile default, fail on high)
ok    output         can write cigua.sarif in /home/you/Cigua
ok    network        not needed: a scan reads files and calls no service

All checks passed. Next: cigua scan .
```

Quand quelque chose ne va pas, la ligne indique `FAIL` et la suivante dit comment
corriger. Sans `python3`, par exemple (un `python3` antérieur à la 3.10 donne
`python3 is Python 3.9.6` et la même correction) :

```text
FAIL  pickle         /home/you/Cigua/bin/cigua-pickle-scanner: python3 not found
      fix: install Python 3.10 or later (Debian 12 or Ubuntu 22.04 and later: apt install python3; macOS: brew install python; ...)
```

Le code de sortie est `0` quand rien n'est à corriger et `1` sinon.

## 3. Analyser un dépôt vulnérable

[`examples/vulnerable-agent-repo`](../../examples/vulnerable-agent-repo)
ressemble à un projet d'agent IA typique : une configuration de client MCP, un
manifeste d'outils MCP, un Agent Skill, un `AGENTS.md`, un prompt système et un
fichier de modèle. Chacun cache un problème. Analysez-le :

```sh
./bin/cigua scan examples/vulnerable-agent-repo
```

Vous devriez voir 22 constats, triés par sévérité, et un contrôle en échec :

![Sortie de terminal de cigua scan : un tableau de 22 constats, de critique à faible, puis « Gate FAILED (profile default, fail on high) » avec huit raisons](../assets/guides/01-scan.png)

Chaque ligne est un constat :

| Colonne | Signification |
|---|---|
| `SEVERITY` | `critical`, `high`, `medium` ou `low` |
| `DETECTION` | L'identifiant de détection, tel que `CG-SC-001`. Toutes les surfaces de Cigua (CLI, CI, guard d'exécution, console) utilisent les mêmes identifiants |
| `LOCATION` | Fichier et ligne |
| `SOURCE` | Le scanner qui l'a trouvé : `pickle` pour les fichiers de modèle, `agent-config` pour les configurations MCP, les skills, `AGENTS.md` et les prompts |
| `MESSAGE` | Ce qui ne va pas, en termes simples |

Par exemple, cette ligne indique que le fichier de modèle exécute une commande
shell dès que quelqu'un le charge :

```text
critical  CG-SC-001  examples/vulnerable-agent-repo/models/classifier.pkl  pickle  pickle imports os.system: arbitrary code execution when loaded
```

## 4. Rechercher un identifiant de détection

Les identifiants de détection proviennent d'un seul catalogue. Recherchez les
deux identifiants critiques de l'analyse :

```sh
./bin/cigua catalog | grep -E 'CG-SC-001|CG-SC-008'
```

Vous devriez voir :

```text
CG-SC-001   critical  supply_chain     Unsafe deserialization in model file  [LLM03:2025 LLM04:2025 LLM04:2026 LLM05:2026 ASI04 AML.T0011.000 AML.T0010 AML.T0148]
CG-SC-008   critical  supply_chain     MCP tool poisoning (instructions hidden in tool metadata)  [LLM01:2025 LLM01:2026 ASI04 AML.T0110.000]
```

Les crochets font correspondre chaque détection à des référentiels publics :

- `LLM01:2025` : l'OWASP Top 10 for LLM Applications 2025, conservé pour les
  rapports existants
- `LLM01:2026` : le même risque dans l'OWASP Top 10 for LLM Applications 2026
- `ASI04` : l'OWASP Top 10 for Agentic Applications
- `AML.T0110.000` : une technique MITRE ATLAS (AI Agent Tool Poisoning:
  Definition and Instructions)

Utilisez ces identifiants quand vous signalez un constat à votre équipe sécurité
ou que vous le rattachez à un contrôle. Exécutez `./bin/cigua catalog` sans
`grep` pour lister les 77 identifiants.

## 5. Comprendre le contrôle

Vérifiez le code de sortie de l'analyse :

```sh
./bin/cigua scan examples/vulnerable-agent-repo > /dev/null 2>&1; echo "exit code: $?"
```

Vous devriez voir :

```text
exit code: 1
```

Les dernières lignes de l'analyse expliquent pourquoi :

```text
Gate FAILED (profile default, fail on high):
  - critical CG-SC-001 at examples/vulnerable-agent-repo/models/classifier.pkl (pickle)
  ...
```

Un *contrôle* (gate) décide si une analyse réussit. Le `SecurityProfile` par
défaut échoue sur tout constat de sévérité `high` ou supérieure. Les constats
de sévérité moyenne et faible sont rapportés mais ne font pas échouer l'analyse. Vous
modifiez ce seuil dans
[Analyser un dépôt et contrôler la CI](02-scan-in-ci.fr.md).

Les codes de sortie sont les mêmes pour toutes les commandes d'analyse :

| Code de sortie | Signification |
|---|---|
| `0` | Le contrôle a réussi |
| `1` | Le contrôle a échoué |
| `2` | Cigua n'a pas pu s'exécuter (chemin erroné, profil erroné). Un scanner qui échoue ne donne pas `2` : un fichier non analysé n'est pas un fichier propre ; le contrôle échoue donc (`1`) et nomme le scanner |

## 6. Analyser un dépôt propre

[`examples/clean-agent-repo`](../../examples/clean-agent-repo) contient les mêmes
types de fichiers, écrits de façon sûre. Analysez-le :

```sh
./bin/cigua scan examples/clean-agent-repo; echo "exit code: $?"
```

Vous devriez voir :

```text
No findings.
note: there is no skill indicator feed in the cache: skills were checked by the rules alone, not against known malicious skills (docs/threat-intel.md)
exit code: 0
```

La note est normale et ne change pas le résultat : aucun flux de
[skills malveillants connus](../threat-intel.md#known-malicious-skills) n'est
encore publié. Cigua l'affiche une fois par analyse, sur stderr, et
`--no-indicators` la désactive.

## 7. Lire un constat dans votre propre projet et le corriger

Pointez maintenant Cigua vers un de vos dépôts :

```sh
./bin/cigua scan /path/to/your/project
```

Un premier constat fréquent est une configuration MCP qui contient un token et
lance un serveur sans version. Pour voir à quoi cela ressemble, créez-en une :

```sh
mkdir -p /tmp/my-project
cat > /tmp/my-project/.mcp.json <<'EOF'
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"}
    }
  }
}
EOF
./bin/cigua scan /tmp/my-project
```

Vous devriez voir :

```text
SEVERITY  DETECTION  LOCATION                     SOURCE        MESSAGE
high      CG-SC-005  /tmp/my-project/.mcp.json:6  agent-config  plaintext GitHub token
medium    CG-SC-010  /tmp/my-project/.mcp.json:3  agent-config  MCP server "github": package @modelcontextprotocol/server-github is not pinned to a version (supp...

Gate FAILED (profile default, fail on high):
  - high CG-SC-005 at /tmp/my-project/.mcp.json (agent-config)
```

Deux problèmes :

- `CG-SC-005` : quiconque peut lire le dépôt peut utiliser le token.
- `CG-SC-010` : `npx -y` exécute la version la plus récente du serveur à ce jour.
  Si ce paquet est détourné, votre assistant exécute le code détourné.

Corrigez les deux : lisez le token depuis l'environnement et figez la version :

```sh
cat > /tmp/my-project/.mcp.json <<'EOF'
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"}
    }
  }
}
EOF
./bin/cigua scan /tmp/my-project
```

Vous devriez voir :

```text
No findings.
```

Supprimez l'exemple quand vous avez terminé : `rm -rf /tmp/my-project`.

> **Astuce :** vous avez trouvé dans votre projet quelque chose que Cigua a
> manqué, ou un constat erroné ?
> [Ouvrez une issue](https://github.com/Ayege/Cigua/issues).
> Les attaques manquées et les faux positifs deviennent des cas de test de Bench.

## 8. Mettre Cigua en place dans votre dépôt

`cigua init` écrit les deux fichiers dont un dépôt a besoin : un
`SecurityProfile` de départ et un workflow GitHub Actions. Exécutez-le à la
racine du dépôt que vous voulez analyser. Regardez d'abord ce qu'il écrirait :

```sh
cd /path/to/your/project
cigua init --dry-run
```

Vous devriez voir le profil, `.cigua/profile.yaml`, qui est le profil d'exemple
`default` (le contrôle échoue sur `high` ; utilisez `--profile strict` pour
échouer sur `medium` et sur les fichiers de modèle qu'aucun scanner n'a pu
lire), et le workflow, `.github/workflows/cigua.yml` :

```text
--- would write .github/workflows/cigua.yml
name: cigua
on:
  pull_request:
  push:
    branches: [main]

# No token permission by default; the job asks for what it needs.
permissions: {}
```

Le job demande `contents: read` et `security-events: write` (pour envoyer les
constats vers le code scanning), effectue le checkout sans conserver le token et
fige les deux actions sur un commit complet. Une version publiée de Cigua nomme
le commit de sa propre version ; passez `--action-ref <40-character SHA>` pour en
nommer un autre. Un tag ou un SHA court est refusé, car un tag peut être
déplacé. Écrivez ensuite les fichiers :

```sh
cigua init
```

`cigua init` n'écrase jamais un fichier : un fichier existant est signalé comme
`kept`, et `--force` le remplace. Il vérifie chaque dossier avant d'écrire quoi
que ce soit, et n'écrit rien lorsque `.github` ou `.cigua` est un lien sortant
du dépôt ou n'est pas un dossier. Il affiche ce qu'il a écrit et la commande
suivante :

```text
wrote .cigua/profile.yaml
wrote .github/workflows/cigua.yml

Next: cigua scan --profile .cigua/profile.yaml .
```

`cigua scan .` seul utilise le profil par défaut intégré, qui est le même
fichier ; passez `--profile` pour utiliser le vôtre. L'Action lit
`.cigua/profile.yaml`.
[Analyser un dépôt et contrôler la CI](02-scan-in-ci.fr.md) prend la suite à partir
d'ici.

## 9. Accepter les constats qu'un dépôt a déjà

Un dépôt qui tourne depuis un an a déjà des constats, et un contrôle qui échoue
sur tous finit par être désactivé. `cigua baseline` écrit dans un fichier les
constats que vous avez aujourd'hui, et `cigua ci --baseline` n'échoue ensuite
que sur les nouveautés :

```sh
./bin/cigua baseline examples/vulnerable-agent-repo -o /tmp/cigua-baseline.json
./bin/cigua ci examples/vulnerable-agent-repo --baseline /tmp/cigua-baseline.json --sarif ''
```

La seconde commande se termine par :

```text
RESULT: PASS
```

Committez le fichier de baseline pour l'adopter. Les exceptions avec un
responsable et une date d'expiration, et un mode qui ne fait échouer une pull
request que sur ce qu'elle ajoute, sont décrits dans
[Analyser un dépôt et contrôler la CI](02-scan-in-ci.fr.md#10-turn-the-gate-on-in-an-existing-repository).

## 10. Exécuter la version CI de l'analyse

`cigua ci` exécute la même analyse, avec en plus ce dont un job CI a besoin : un
en-tête avec le profil, un fichier SARIF pour le code scanning et une ligne
`RESULT` claire.

```sh
./bin/cigua ci examples/clean-agent-repo --sarif /tmp/cigua.sarif
```

Vous devriez voir :

```text
Cigua 0.0.0-dev | profile default | plugins built-in | fail on high

No findings.
note: there is no skill indicator feed in the cache: skills were checked by the rules alone, not against known malicious skills (docs/threat-intel.md)

RESULT: PASS
```

Le rapport SARIF se trouve dans `/tmp/cigua.sarif`. Sans `--sarif`, `cigua ci`
écrit `cigua.sarif` dans le répertoire courant. Dans GitHub Actions, le workflow
écrit par `cigua init` (étape 8) exécute cette analyse sur chaque pull request,
envoie le SARIF vers le code scanning et fait échouer la vérification quand le
contrôle échoue.

## 11. Vérifier ce que Cigua couvre

Un scanner qui ne trouve rien n'est rassurant que s'il cherche les bonnes
choses. `cigua coverage` liste chaque identifiant de détection et indique
comment il est couvert :

```sh
./bin/cigua coverage
```

Les dernières lignes résument le résultat :

```text
3 deterministic, 10 covered, 10 below target, 27 not covered. Nothing is shown as protected without evidence (ADR-0018).
```

Sans configuration, de nombreux identifiants sont `not-covered`. La plupart sont
des menaces d'exécution, comme l'injection de prompt, qui nécessitent le guard
d'exécution et ses politiques. Pointez `coverage` vers la configuration d'exemple
du guard pour voir la différence :

```sh
./bin/cigua coverage --config examples/guard/config --plugins examples/guard/plugins.yaml
```

![Sortie de terminal de cigua coverage avec la configuration d'exemple du guard : une ligne par identifiant de détection avec l'état deterministic, covered, below-target ou not-covered, et un résumé de 7 deterministic, 10 covered, 12 below target, 18 not covered](../assets/guides/01-coverage.png)

Rien n'exécute ici les deux plugins de ce fichier ; leurs identifiants
apparaissent donc comme seulement configurés :

```text
7 deterministic, 10 covered, 12 below target, 18 not covered. Nothing is shown as protected without evidence (ADR-0018).
3 more are configured only: a plugin that is not known to answer is no coverage (pass --probe to ask the Detector plugins).
```

Signification de chaque état :

| État | Signification |
|---|---|
| `deterministic` | Une règle l'applique, comme une `AgentPolicy`. Cela ne dépend pas d'un classifieur |
| `covered` | Un détecteur ou un scanner le traite et atteint sa cible mesurée |
| `below-target` | Un détecteur existe mais n'est pas mesuré ou manque sa cible. La colonne `NOTE` précise lequel des deux |
| `configured` | Un plugin de `--plugins` atteindrait sa cible, mais rien n'a montré qu'il répond. Passez `--probe` pour interroger chaque plugin Detector ; un plugin qui répond est noté `covered` |
| `not-covered` | Rien ne le traite dans cette configuration |

La dernière ligne compte les constats de posture portant sur la configuration
elle-même. Par exemple, `CG-POS-020` signifie qu'une détection critique ne
dépend que d'un classifieur, sans aucun contrôle déterministe derrière.

> **Note :** « Measured on internal suites only » signifie que Cigua a testé le
> détecteur sur ses propres données d'amorçage, et non sur un jeu de données
> externe. Consultez [Cigua Bench](../bench.md) pour savoir comment les
> détecteurs sont mesurés.

## Dépannage

| Symptôme | Correction |
|---|---|
| `make build` échoue avec `go: command not found` | Installez Go 1.21 ou ultérieur depuis [go.dev/dl](https://go.dev/dl/) |
| `stat <path>: no such file or directory` et code de sortie `2` | Exécutez les commandes depuis la racine du dépôt, ou passez un chemin absolu |
| Une ligne `scanner ... failed` dans les raisons du contrôle | Un scanner n'a pas pu s'exécuter ; Cigua fait donc échouer le contrôle : un fichier non analysé n'est pas un fichier propre. Exécutez `cigua doctor` : il nomme le scanner et la correction. Sans `python3`, la ligne indique `python3 not found: the pickle scanner ... needs it`, avec un `python3` antérieur à la 3.10 `python3 is Python 3.9.6: the pickle scanner ... needs Python 3.10 or later`, et les fichiers de modèle qu'il n'a pas pu vérifier sont listés comme constats `CG-SC-011` |
| `cigua: command not found` | Utilisez `./bin/cigua`, ou ajoutez `bin/` à votre `PATH` : `export PATH="$PWD/bin:$PATH"`. L'installateur affiche le chemin où il a installé (`./.cigua/bin/cigua`) |
| `cigua init` indique `kept` pour un fichier | Le fichier existe, et `init` n'écrase jamais. Examinez-le, ou exécutez `cigua init --force` pour le remplacer |

## Ce que vous avez appris

- `cigua scan` trouve les configurations MCP risquées, les outils et skills
  empoisonnés, les clés divulguées et les fichiers de modèle malveillants, et
  rapporte chacun sous un identifiant de détection.
- `cigua doctor` vérifie l'installation et dit comment corriger chaque problème.
- Le contrôle du `SecurityProfile` transforme les constats en un code de sortie :
  `0` réussite, `1` échec, `2` Cigua n'a pas pu s'exécuter.
- `cigua init` met un dépôt en place pour le contrôle et pour GitHub Actions, et
  `cigua baseline` accepte les constats qu'il a déjà.
- `cigua coverage` montre ce qui est protégé et ce qui ne l'est pas, preuves à
  l'appui.

## Étapes suivantes

| Guide | Ce que vous ferez |
|---|---|
| [Analyser un dépôt et contrôler la CI](02-scan-in-ci.fr.md) | Ajuster le contrôle, ajouter vos propres règles et exécuter Cigua dans pre-commit et GitHub Actions |
| [Protéger une application LLM](03-protect-an-llm-app.fr.md) | Placer le guard d'exécution devant un LLM |
| [Sécuriser un agent](04-secure-an-agent.fr.md) | Contrôler quels outils un agent peut appeler |
| [Soumettre votre application au red teaming](05-red-team.fr.md) | Attaquer votre application et obtenir un score de risque de 0 à 100 |
| [Inventaire et posture](06-inventory-and-posture.fr.md) | Trouver les actifs IA d'une base de code et vérifier leur posture |
| [Utiliser la console](07-console.fr.md) | Ouvrir la console web |
| [Produire des preuves de conformité](08-compliance-evidence.fr.md) | Générer un rapport de preuves signé |

Référence : [carte des fonctionnalités](../feature-map.md) · [architecture](../architecture.md).
