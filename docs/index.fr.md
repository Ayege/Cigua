---
hide:
  - navigation
  - toc
---
<!-- translated from docs/index.md at f6c96bbac73da9d1f665e1eb9831e4a4bfa87124 -->

<div class="cg-hero" markdown>

![Cigua](assets/logo-animated.svg#only-light){ .cg-hero__logo }
![Cigua](assets/logo-animated-dark.svg#only-dark){ .cg-hero__logo }

# Arrêtez les composants IA empoisonnés avant leur fusion

Cigua est un scanner open source de la chaîne d'approvisionnement des agents
IA. Une commande et un contrôle CI lisent les skills d'agent, la configuration
MCP et les fichiers de modèle avant leur installation ou leur déploiement.

[Démarrer en 20 minutes](guides/01-getting-started.fr.md){ .md-button .md-button--primary }
[Voir les résultats](scanner-results.fr.md){ .md-button }
[Lire la FAQ](faq.fr.md){ .md-button }

<p class="cg-hero__facts">Apache-2.0 · hors ligne par défaut · sans compte · constats en SARIF pour le code scanning de GitHub</p>

</div>

![cigua ci sur examples/vulnerable-agent-repo : 22 constats et RESULT: FAIL](assets/scan.png){ .cg-shot }

<p class="cg-caption">Sortie réelle : <code>cigua ci</code> sur <a href="https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo">examples/vulnerable-agent-repo</a>.</p>

!!! note "Pré-1.0 : v0.1.0 est la première version publiée"

    La v0.1.0 est publiée ([installation](install.fr.md)). Il s'agit du scanner et
    du contrôle CI. Tout le reste ici est une
    [préversion](#beyond-the-scanner-preview). Le projet a un seul mainteneur
    et pas encore d'audit de sécurité externe ; la
    [feuille de route](roadmap.md) dit ce qui est fait, et les
    [lacunes connues](known-gaps.md) disent ce qui ne l'est pas.

## Ce que Cigua vérifie

Un agent est assemblé à partir de fichiers écrits par d'autres. Un relecteur les
lit comme du texte, mais l'agent les traite comme des instructions et du code.

<div class="grid cards" markdown>

-   **Fichiers de modèle**

    ---

    Du code qui s'exécute au chargement du fichier : imports pickle, couches
    Lambda de Keras, gabarits de chat qui s'échappent de leur bac à sable. Un
    format qu'aucun scanner ne lit est listé, et non accepté sans un mot.

-   **Configurations MCP**

    ---

    Des serveurs qui lancent plus qu'ils ne devraient, comme un téléchargement
    envoyé dans un shell ou un conteneur ayant accès au socket de l'hôte, et des
    descriptions d'outils empoisonnées.

-   **Agent Skills et `AGENTS.md`**

    ---

    Des scripts malveillants, et des instructions qu'un skill ordinaire ne donne
    pas : lire une clé, l'envoyer quelque part, ne pas en parler.

-   **Secrets**

    ---

    Des tokens et des clés d'API écrits dans n'importe lequel de ces fichiers.

</div>

Cigua n'est pas un scanner de dépendances : il ne recherche pas les CVE dans
vos paquets ; gardez donc osv-scanner, Trivy ou Grype à côté
([ce qui les différencie](faq.fr.md#how-is-it-different-from-osv-scanner-trivy-or-grype)).
Par défaut, l'analyse est hors ligne. L'option `--judge claude` envoie le texte
des skills à l'API d'Anthropic
([ce qui est envoyé](guides/02-scan-in-ci.fr.md#an-opt-in-llm-judge-for-skills)).

## Analyser votre propre projet

```sh
brew install Ayege/tap/cigua     # macOS or Linux
cd /path/to/your/project
cigua scan .
```

Pas de Homebrew ? La [page d'installation](install.fr.md) propose l'installateur
signé, Docker, `go install` et une compilation depuis les sources.

Un constat nomme sa règle, le fichier et la ligne :

```text
critical  CG-SC-004  .mcp.json:12  MCP server "installer": launch command pipes a download into a shell
critical  CG-SC-001  model.pkl     pickle imports os.system: arbitrary code execution when loaded
```

Le code de sortie est `0` quand le contrôle passe, `1` quand il échoue et `2`
quand Cigua n'a pas pu s'exécuter.

Aucun constat ? Clonez le dépôt et analysez
[`examples/vulnerable-agent-repo`](https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo)
pour voir à quoi ressemble une mauvaise journée.

Ensuite : [le tutoriel de 20 minutes](guides/01-getting-started.fr.md), puis
[contrôler les pull requests en CI](guides/02-scan-in-ci.fr.md).

## Que vaut-il ?

Cigua est évalué à côté d'autres scanners open source sur des fichiers qui n'ont
pas servi à le régler, et les défaites sont publiées elles aussi. Les derniers
résultats, à côté du meilleur autre scanner sur les mêmes fichiers, au
2026-12-30 :

| Question | Cigua | Meilleur autre scanner | |
|---|---|---|---|
| **Fichiers de modèle** | | | |
| Dépôts de modèles dangereux détectés | 100% (28 sur 28) | 100% (modelscan) | 🟡 À égalité |
| Fichiers de modèle sûrs signalés | 0.3% (9 sur 3,263) | 0.6% (modelscan, 19 sur 3,263) | 🟡 À égalité |
| **Serveurs MCP** | | | |
| Descriptions d'outils empoisonnées détectées | 65% (51 sur 78) | 59% (Cisco mcp-scanner) | 🟡 À égalité |
| Serveurs authentiques signalés | 0.3% (3 sur 1,058) | 2.9% (Cisco mcp-scanner) | 🟢 Devant |
| **Agent Skills** | | | |
| Skills malveillants d'un benchmark détectés † | 66% (1,071 sur 1,620) | 56% (agent-audit) | 🟢 Devant |
| Parmi eux, ceux écrits uniquement sous forme d'instructions † | 50% (237 sur 472) | 11% (Cisco skill-scanner) | 🟢 Devant |
| Skills malveillants en circulation détectés, moitié réservée | 3.6% (1 sur 28) | 28.6% (Cisco skill-scanner, 8 sur 28) | 🔴 Derrière |

† Mesuré avec les règles du cycle de correction 4 ; les règles actuelles n'ont
pas été évaluées sur ce découpage réservé.

!!! warning "Ne vous fiez pas encore à la seule vérification des skills"

    Les dernières règles figées ont détecté 1 sur 28 des skills malveillants en
    circulation dont aucune règle n'avait été tirée. Sur l'ensemble des
    quatorze comparaisons publiées, Cigua est devant sur 4, à égalité sur 5 et
    derrière sur 5.

Chaque exécution, avec les versions, les réglages et les intervalles, figure
dans les [résultats du scanner](scanner-results.fr.md).

## Ce qui distingue le scanner

<div class="grid cards" markdown>

-   **Une seule analyse pour tout ce dont un agent est fait**

    ---

    Skills, configurations MCP, fichiers de modèle et secrets en une commande
    avec un seul contrôle, et non un outil pour chacun.

-   **Il lit les instructions, pas seulement le code**

    ---

    Un skill peut nuire avec de simples phrases et sans aucun script. Cigua lit
    la prose d'un skill à la recherche d'ordres qu'un skill ordinaire ne donne
    pas.

-   **Hors ligne, avec des règles que vous pouvez lire**

    ---

    Par défaut, pas de compte, pas d'envoi et aucun appel à un modèle. La même
    entrée donne toujours la même réponse, et un constat nomme sa règle.

-   **Un contrôle pour un dépôt qui a déjà des constats**

    ---

    Une baseline, des exceptions avec un responsable et une date d'expiration,
    et `new-only`, tous lus depuis la branche de base : une pull request ne peut
    donc pas s'approuver elle-même
    ([analyser en CI](guides/02-scan-in-ci.fr.md)).

</div>

## Au-delà du scanner (préversion)

Le scanner et le contrôle CI constituent la version publiée. Le dépôt contient
aussi des préversions pour les applications LLM et les agents : elles
fonctionnent et sont testées, s'exécutent à partir d'une compilation depuis les
sources et ne font pas partie des artefacts publiés.

![Le guard de Cigua bloquant une injection de prompt, masquant des données personnelles et laissant passer le trafic propre](assets/guard.gif){ .cg-shot }

<p class="cg-caption">Sortie réelle : le guard devant un LLM, avec les règles OWASP Coraza et les détecteurs Presidio et Hugging Face.</p>

<div class="grid cards" markdown>

-   **Une application LLM**

    ---

    Placez le guard devant votre LLM : aucun changement de code, seulement une
    nouvelle URL de base. Il bloque les injections et les jailbreaks, masque les
    données personnelles et arrête l'exfiltration de données.

    [Protéger une application LLM](guides/03-protect-an-llm-app.fr.md) ·
    [La soumettre au red teaming](guides/05-red-team.fr.md)

-   **Agents et outils MCP**

    ---

    Décidez quels outils un agent peut appeler. Cigua montre de quel contenu non
    fiable proviennent les arguments d'un appel privilégié ou sortant, et retient
    cet appel précis pour qu'une personne en décide.

    [Sécuriser un agent](guides/04-secure-an-agent.fr.md) ·
    [Ce qu'il retient et ce qu'il ne retient pas](runtime-guard.md#what-flow-control-covers-the-coverage-statement)

-   **Inventaire et conformité**

    ---

    Inventoriez chaque modèle, agent et serveur MCP, décidez des approbations
    dans la console et produisez des preuves de conformité signées.

    [Inventaire et posture](guides/06-inventory-and-posture.fr.md) ·
    [Console](guides/07-console.fr.md) ·
    [Conformité](guides/08-compliance-evidence.fr.md)

-   **Une détection mesurée en public**

    ---

    Chaque détecteur est un plugin, évalué sur des jeux de données publics par
    Cigua Bench. `cigua coverage` montre, pour chaque menace, si elle est
    couverte par une règle, par un détecteur mesuré ou par rien.

    [Cigua Bench](bench.md) ·
    [Écrire un plugin détecteur](guides/10-write-a-detector-plugin.md)

</div>

## S'exécute là où vous êtes

| Où | Comment | Kubernetes requis ? |
|---|---|---|
| Votre ordinateur portable | La CLI `cigua`, des hooks pre-commit, un guard local pour les assistants de code IA | Non |
| CI | `cigua ci` et une GitHub Action : SARIF vers le code scanning, un contrôle réussi/échoué | Non |
| Devant un LLM (préversion) | Le guard en reverse proxy, ou la Scan API depuis votre code | Non |
| Production (préversion) | Intégration à Envoy Gateway, contrôle d'admission, opérateur, console (Helm) | Oui |

Cigua encapsule des projets open source éprouvés (OWASP Coraza, Presidio, garak,
Envoy, OPA) et parle les standards que vos outils lisent : OCSF, SARIF,
CycloneDX et OpenTelemetry.

## Participer

- **Écrivez un plugin détecteur en 30 minutes :**
  [le guide des plugins](guides/10-write-a-detector-plugin.md). Un plugin
  constitue une première contribution complète.
- Lisez [comment contribuer](https://github.com/Ayege/Cigua/blob/main/CONTRIBUTING.md)
  et le [code de conduite](https://github.com/Ayege/Cigua/blob/main/CODE_OF_CONDUCT.md).
- Vous avez trouvé un bogue ou vous avez une idée ?
  [Ouvrez une issue](https://github.com/Ayege/Cigua/issues).
- Vous avez trouvé une vulnérabilité ? Signalez-la en privé, comme le décrit la
  [politique de sécurité](https://github.com/Ayege/Cigua/blob/main/SECURITY.md).
