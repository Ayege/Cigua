<!-- translated from docs/faq.md at 04c74b4ee848f200157f0fabcca3aba3de7ab8e9 -->
# Foire aux questions

Des réponses courtes aux premières questions que l'on pose, avec des liens vers
les détails.

## Pour commencer

### Que fait Cigua, en une phrase ?

Il analyse un dépôt à la recherche de composants IA capables d'exécuter du code
sur votre machine (fichiers de modèle, serveurs MCP, Agent Skills) et fait
échouer la pull request qui les ajoute. Le même moteur et la même politique
inspectent aussi, à l'exécution, ce qui entre dans vos LLM et vos agents et ce
qui en sort ; cette partie est une préversion.

### Qu'y a-t-il dans la v0.1, et qu'est-ce qui est en préversion ?

La v0.1 comprend le scanner et le contrôle CI : la commande `cigua` et la
GitHub Action. Elle est publiée sous la forme v0.1.1
([installation](install.fr.md)). Le guard d'exécution, la sécurité des agents, le
red teaming, la posture et la console fonctionnent et sont testés, mais
constituent une préversion qui s'exécute à partir d'une compilation depuis les
sources.

### Ai-je besoin de Kubernetes ?

Non. La CLI, le contrôle CI, le guard local et la Scan API s'exécutent partout
où les binaires Go s'exécutent. Kubernetes ajoute des fonctions de production :
l'intégration à Envoy Gateway, le contrôle d'admission des modèles, l'opérateur
et l'état partagé entre les réplicas du guard. Commencez par la
[prise en main](guides/01-getting-started.fr.md) ; rien dans les neuf premiers
guides n'exige un cluster.

### Combien de temps faut-il pour en voir l'utilité ?

Environ quinze minutes entre le clone et les constats sur votre propre dépôt
([prise en main](guides/01-getting-started.fr.md)), et quinze pour placer le guard
devant un LLM
([protéger une application LLM](guides/03-protect-an-llm-app.fr.md)).

### Dois-je modifier le code de mon application ?

Non, si vous faites passer le trafic par le guard : faites pointer l'URL de base
de votre client vers lui, comme vous ajouteriez un proxy. Si vous ne pouvez pas
ajouter de proxy, appelez plutôt la Scan API depuis votre code. Les deux sont
décrits dans
[Protéger une application LLM](guides/03-protect-an-llm-app.fr.md).

### Quels fournisseurs de LLM et quels protocoles sont pris en charge ?

OpenAI Chat Completions, Open Responses, Anthropic Messages, Gemini et tout
point de terminaison compatible OpenAI, y compris les réponses en streaming.
Pour les agents : le Model Context Protocol (MCP), Agent2Agent (A2A), les Agent
Skills et `AGENTS.md`.

## Confiance et données

### Cigua envoie-t-il mes prompts ou mes données quelque part ?

Pas par défaut. L'inspection a lieu dans votre environnement, par des détecteurs
que vous exécutez, et une analyse n'effectue aucun appel réseau. Du contenu ne
quitte votre réseau que lorsque vous activez quelque chose qui l'envoie, par
exemple :

- **Le juge LLM pour les skills**, désactivé par défaut. `--judge claude` envoie
  à l'API d'Anthropic les fichiers texte de chaque skill qu'il note, en masquant
  ce qui ressemble à un secret, ainsi que les constats des règles
  ([ce qui est envoyé et ce qui ne l'est pas](guides/02-scan-in-ci.fr.md#an-opt-in-llm-judge-for-skills)).
- **Un profil** qui active explicitement un détecteur situé hors de votre
  réseau.

En dehors du contenu, la synchronisation du renseignement sur les menaces envoie
des noms et des versions de paquets à OSV.dev lorsque vous l'exécutez, et
télécharge les listes et les flux que vous demandez
([comment Cigua reste à jour](threat-intel.md)). Le guard d'exécution transmet
en outre votre trafic au LLM en amont que vous appelez déjà.

### Est-il gratuit ? Vais-je être poussé vers une version payante ?

Cigua peut être exécuté gratuitement dans votre propre organisation, sans compte
et sans limite d'utilisation. Chaque détection, chaque point d'application et
chaque type de plugin existant aujourd'hui se trouve dans le projet open source,
et l'ensemble de la plateforme s'exécute sur votre propre infrastructure.
Consultez la [feuille de route](roadmap.md) pour voir ce qui existe aujourd'hui.

Des offres payantes sont prévues à côté, et non à sa place : un service hébergé,
des fonctions pour les équipes et les auditeurs, un flux de détection plus
rapide et du support ([stratégie](strategy.md#commercial-plan)). Aucune
n'existe encore.

### Cigua est-il open source ? Puis-je l'intégrer à mon produit ?

Oui, et oui. La licence est la licence Apache, version 2.0
([ADR-0095](adr/0095-apache-license-with-attribution.md)).

- Vous pouvez exécuter Cigua, le modifier, l'intégrer à un produit ou le
  proposer comme service, gratuitement et sans publier vos sources.
- La condition est de citer la source. Si vous distribuez Cigua ou quelque chose
  construit à partir de lui, conservez les mentions de droit d'auteur, joignez
  le fichier `NOTICE`, qui nomme Cigua et son auteur, et indiquez les fichiers
  que vous avez modifiés.
- Les SDK de `sdk/` et les plugins portent la même licence.
- La licence ne couvre ni le nom Cigua ni son logo.

### Est-il prêt pour la production ?

Pas encore. Cigua est en pré-1.0 : il est testé de bout en bout contre de vrais
Envoy, Kubernetes et plugins détecteurs, mais il n'est pas durci pour la
production et les interfaces peuvent changer avant la 1.0. La
[feuille de route](roadmap.md) montre ce qui est fait, preuves à l'appui, les
[lacunes connues](known-gaps.md) disent ce qui ne fonctionne pas encore, et le
[backlog](backlog.md) liste tous les défauts ouverts.

## Détection

### Que vaut la détection ?

Cela dépend de la vérification ; Cigua mesure donc chacune d'elles et publie les
chiffres, défaites comprises.

- **Scanners.** Évalués à côté d'autres scanners open source sur des fichiers
  sur lesquels Cigua n'a pas été réglé. Sur les fichiers de modèle, il est à
  égalité avec les meilleurs. Sur les serveurs MCP, il détecte à peu près autant
  de descriptions d'outils empoisonnées, avec moins de fausses alertes. La
  vérification des Agent Skills est en demi-teinte : devant sur les attaques
  générées d'un benchmark et sur les fausses alertes, derrière sur les nuisances
  dans le code et sur les skills trouvés en circulation (16% détectés, contre
  32%) ; ne vous y fiez donc pas seule pour l'instant
  ([résultats du scanner](scanner-results.fr.md)).
- **Détecteurs d'exécution.** [Cigua Bench](bench.md) évalue chaque détecteur
  sur des jeux de données publics, et `cigua coverage` montre pour chaque menace
  si elle atteint sa cible, reste en dessous ou n'est pas couverte. Certains
  sont aujourd'hui sous la cible et sont signalés comme tels.

Les [lacunes connues](known-gaps.md) listent ce qui ne fonctionne pas encore.

### Que se passe-t-il quand un détecteur manque une attaque ?

Pour les agents, deux contrôles ne dépendent pas de la détection. Une
`AgentPolicy` décide quels outils un agent peut appeler. Le contrôle de flux
d'information montre de quel contenu non fiable (un résultat d'outil, une page
web) proviennent les arguments d'un appel d'outil privilégié ou sortant, et
retient cet appel précis pour examen. Ce sont tous deux des règles ; ils
fonctionnent donc avec tous les détecteurs désactivés.

Ils ont des limites. Le contrôle de flux suit l'origine des valeurs des
arguments et le fait qu'une session ait lu ou non un contenu signalé ; il
n'infère pas toutes les façons dont un contenu peut influencer un modèle, et une
valeur que le modèle a réécrite au point que le guard ne la reconnaît plus est
manquée. Un appel dont les arguments ne reprennent rien d'un contenu non fiable
échappe au contrôle de flux ; la liste des outils autorisés doit donc fermer
cette voie. Le trafic qui contourne le guard n'est pas protégé
([ce qu'il retient](runtime-guard.md#what-flow-control-covers-the-coverage-statement),
[sécuriser un agent](guides/04-secure-an-agent.fr.md)). L'idée vient de travaux
antérieurs : CaMeL, FIDES, FORGE/SASY, Progent, MetaGrail et DP-Bits.

### Quelle latence le guard ajoute-t-il ?

Avec le détecteur à règles (OWASP Coraza), environ 17 ms au p95 pour un message
de chat, à plus de 1,600 requêtes par seconde sur un seul processus d'un
ordinateur portable. Les détecteurs ML sur CPU sont beaucoup plus lents (des
centaines de millisecondes) ; servez-les donc sur GPU en production. Les
chiffres mesurés et la méthode figurent dans
[exploitation](operations.md#load-baseline).

### Que se passe-t-il si un détecteur est en panne ou lent ?

Chaque route a un mode de défaillance. Par défaut, les appels et résultats
d'outils échouent en mode fermé (bloqués) et le chat échoue en mode ouvert
(autorisé et signalé). Le contenu que le guard ne peut pas lire, comme une
compression inconnue ou un corps trop volumineux, est refusé. Voir la
[référence du guard d'exécution](runtime-guard.md).

### Comment Cigua prend-il connaissance des nouvelles vulnérabilités et attaques ?

Les données de menaces, comme les avis de sécurité et les signalements de
paquets malveillants, sont rafraîchies chaque jour avec `cigua intel sync`,
sans mettre Cigua à niveau. La logique de détection s'améliore par des mises à
niveau qui doivent franchir le seuil de qualité de Bench. Voir
[comment Cigua reste à jour](threat-intel.md).

## Comparaison avec d'autres outils

### En quoi Cigua diffère-t-il de LLM Guard, NeMo Guardrails ou Presidio ?

Cigua ne les remplace pas ; il les exécute. Les détecteurs sont des plugins :
Presidio, les classifieurs Hugging Face et les règles OWASP Coraza s'exécutent
donc déjà derrière la même politique, et d'autres peuvent être ajoutés. Ce que
Cigua apporte autour d'eux : des contrôles déterministes des agents,
l'application à la passerelle, en CI et à l'admission, une mesure publique de
chaque détecteur et des sorties standard.

### En quoi diffère-t-il de garak ou de PyRIT ?

garak et PyRIT génèrent des attaques. Le red teaming de Cigua exécute des
attaques contre votre point de terminaison, note le risque de 0 à 100, bloque
les pull requests en cas de régression et juge les attaques avec les mêmes
détecteurs que ceux qu'utilise votre guard d'exécution. garak s'exécute comme
plugin de scanner Cigua
([soumettre votre application au red teaming](guides/05-red-team.fr.md)).

### En quoi diffère-t-il d'osv-scanner, de Trivy ou de Grype ?

Ceux-là analysent toutes vos dépendances, et vous devez continuer à les
utiliser. Cigua couvre ce qu'ils ne voient pas : les paquets lancés par les
configurations de clients MCP, les outils MCP empoisonnés, les Agent Skills et
fichiers de modèle malveillants, et les paquets IA qu'un assistant tente
d'installer à l'exécution. Cigua lit leur SARIF au lieu de leur faire
concurrence.

### Comment se compare-t-il aux plateformes commerciales de sécurité de l'IA ?

Il couvre les mêmes domaines : une passerelle IA, la protection à l'exécution,
la sécurité des agents, la chaîne d'approvisionnement, le red teaming, la
posture et les preuves de conformité. Les différences : il est open source,
s'exécute entièrement dans votre environnement, publie ses chiffres de détection
et utilise des standards ouverts (OCSF, SARIF, CycloneDX, OSCAL), de sorte que
vos constats arrivent dans les outils que vous avez déjà.

## Contribuer

### Comment puis-je aider ?

La première contribution la plus rapide est un plugin détecteur :
[écrire un plugin détecteur](guides/10-write-a-detector-plugin.md) prend environ
30 minutes. Les signalements d'une attaque manquée ou d'un faux positif sont
tout aussi précieux :
[ouvrez une issue](https://github.com/Ayege/Cigua/issues). Lisez d'abord
[CONTRIBUTING.md](https://github.com/Ayege/Cigua/blob/main/CONTRIBUTING.md).

### Où signaler un problème de sécurité dans Cigua lui-même ?

En privé, comme le décrit la
[politique de sécurité](https://github.com/Ayege/Cigua/blob/main/SECURITY.md).
N'ouvrez pas d'issue publique.
