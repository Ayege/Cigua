<!-- translated from docs/install.md at 39684ab1a24bb9f8c63bcedc9dd6fb6b7c5e1e6b -->
# Installer Cigua

Cigua est un ensemble de binaires Go. La plupart des gens n'ont besoin que de
`cigua`, l'outil en ligne de commande. Il analyse des dépôts, contrôle la CI,
exécute un guard local et ouvre la console.

> **Note :** Cigua est en pré-1.0, et v0.1.0 est sa première version publiée.
> Installez-la avec l'installateur signé ou l'image de conteneur
> ([la version publiée](#the-v010-release)), compilez
> [depuis les sources](#from-source), ou utilisez
> [`go install`](#with-go-install) ou Homebrew
> (`brew install Ayege/tap/cigua`).

## Depuis les sources

Il vous faut Go 1.21 ou ultérieur, `git` et `make`. Go récupère la chaîne
d'outils exacte que Cigua fige, un Go 1.21+ plus ancien convient donc. L'analyse
des fichiers de modèle nécessite aussi Python 3.10 ou ultérieur sous le nom
`python3`, car le scanner de pickle est un script Python. Le macOS de base
fournit la version 3.9.

```sh
git clone https://github.com/Ayege/Cigua && cd Cigua
make build
./bin/cigua version
```

Vous devriez voir la version, ainsi que le commit à partir duquel le binaire a
été compilé (un binaire compilé hors d'un checkout git affiche seulement la
version) :

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` écrit `cigua`, le broker, les scanners intégrés et deux plugins de
référence dans `bin/`. Les guides nécessitent quelques binaires de plus, listés
dans [Avant de commencer](guides/README.fr.md#before-you-start).

Pour utiliser `cigua` depuis n'importe où, copiez-le dans votre `PATH` :

```sh
sudo install -m 0755 bin/cigua /usr/local/bin/cigua
```

## Avec `go install`

Si vous n'avez besoin que de la CLI et ne voulez pas cloner le dépôt :

```sh
go install github.com/ayege/cigua/cmd/cigua@main
```

Go place le binaire dans `$(go env GOPATH)/bin`. Utilisez `@v0.1.0` pour la
version publiée et `@main` pour le commit le plus récent. Un `cigua` construit
ainsi à partir de `v0.1.0` affiche `0.0.0-dev` pour `cigua version` ; un tag
ultérieur affiche le sien. Le binaire exécute lui-même les deux scanners de
référence ([ADR-0078](adr/0078-install-without-an-archive.md)) ; les fichiers de
modèle nécessitent toujours `python3`.

> **Note :** les exemples d'analyse et les guides utilisent des fichiers du
> dépôt (`examples/`). Avec `go install`, pointez plutôt Cigua vers votre propre
> projet.

## La version v0.1.0

Chaque méthode fournit le même `cigua`
avec les deux scanners de référence.

| Installation | Commande | Remarques |
|---|---|---|
| Installateur (Linux, macOS) | `curl -fsSLO https://raw.githubusercontent.com/Ayege/Cigua/v0.1.0/actions/install-cigua.sh` puis `CIGUA_VERSION=0.1.0 sh install-cigua.sh` | Nécessite `curl` et `cosign`. N'installe rien tant que le téléchargement ne correspond pas aux sommes de contrôle signées. Place `cigua` dans `./.cigua/bin` |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.0 scan .` | Python est inclus dans l'image. Elle s'exécute sous l'utilisateur 65532 : sous Linux, ajoutez `--user "$(id -u):$(id -g)"` pour `cigua ci`, qui écrit `cigua.sarif` dans le dossier monté |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.0` | Comme [ci-dessus](#with-go-install) |
| Homebrew | `brew install Ayege/tap/cigua` | Homebrew sur macOS ou Linux ; il installe `python@3.13` en même temps. La formule de la v0.1.0 a été écrite à la main à partir des fichiers publiés ; une version ultérieure ne mettra à jour le tap elle-même qu'une fois son envoi activé ([guide 18](guides/18-cut-a-release.md)) |

## Sur Kubernetes

Le chart Helm installe le guard, l'opérateur, le worker et la console
optionnelle :

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace
```

Il s'agit d'un seul guard (`guard.replicas: 1`), dont l'état des flux est en
mémoire. Pour en avoir plusieurs, ou pour l'autoscaling, les guards doivent
partager cet état : ce que l'un marque ou considère comme contaminé dans sa
propre mémoire, l'autre ne le voit pas. Le chart ne déploie pas de NATS ; il
refuse donc d'en générer plusieurs tant que vous n'avez pas choisi l'une de ces
options :

- **Partager l'état** via votre NATS 2.14 ou ultérieur avec JetStream :
  `--set guard.replicas=2 --set
  guard.flowStore.url=nats://nats.nats.svc:4222 --set
  guard.flowStore.hmacKeySecret=flow-keys`
  ([exploitation](operations.md#flow-state-across-replicas-nats-jetstream),
  avec ce que cela coûte).
- **Accepter un état par réplica** : `--set guard.replicas=2 --set
  guard.flowRouting=accept-split`. Un appel d'outil qui atteint un autre réplica
  que celui où le contenu a été lu par sa session est alors évalué comme si la
  session était propre ; à éviter pour les agents avec contrôle de flux.

Le guard atteint par défaut ses plugins détecteurs et extracteurs en mTLS
(`plugins.tls`, [ADR-0046](adr/0046-plugin-output-is-untrusted.md)), avec des
certificats issus du csi-driver-spiffe de cert-manager. Installez-le d'abord
([mTLS des plugins](#plugin-mtls)) ou, sur un cluster de développement tel qu'un
cluster kind neuf, désactivez-le :

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace --set plugins.tls=false
```

Avec cette désactivation, le guard communique avec ses plugins en clair à
l'intérieur du namespace ; les NetworkPolicies limitent toujours qui peut les
atteindre, et les notes d'installation affichent un avertissement.

**Une installation par défaut ne détecte ni les injections de prompt ni les
données personnelles.** Elle n'exécute que le détecteur Coraza + CRS. Ajoutez
`--set mlDetectors.enabled=true` pour le plugin ml-detectors (2 CPU et 4 à
6 GiB par pod,
[guard d'exécution](runtime-guard.md#ml-detectors-in-the-chart)). Aucune version
n'a encore publié son image : tant que ce n'est pas le cas, construisez
`plugins/ml-detectors/Dockerfile` depuis la racine du dépôt, poussez-la vers
votre registre et définissez `mlDetectors.image.repository` et
`mlDetectors.image.tag`.

**Un chatbot exposé au public doit choisir `untrusted`.** Le profil par défaut
du chart fait confiance aux personnes qui écrivent les prompts : une injection
de prompt ou un jailbreak dans le prompt de l'utilisateur est signalé et passe.
Cela convient à un assistant destiné à votre propre personnel. Si des inconnus
utilisent l'application, installez avec

```sh
--set defaultProfile.spec.injection.userPrompts=untrusted
```

et un tel prompt est bloqué. Les notes d'installation le répètent tant que vous
ne l'avez pas défini. Avec un SecurityProfile de votre propre conception,
définissez-y `spec.injection.userPrompts`
([qui a écrit le texte](runtime-guard.md#prompt-injection-who-wrote-the-text)).
Il faut un détecteur d'injection de prompt, voir ci-dessus.

La NetworkPolicy du guard n'admet ext_proc que depuis le namespace d'Envoy
Gateway (`envoy-gateway-system`). Si les proxys de votre passerelle s'exécutent
ailleurs (mode Gateway namespace d'Envoy Gateway, autre passerelle),
nommez-les :
`--set-json 'guard.networkPolicy.extprocFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-gateway-ns"}}}]'`.

Le port des métriques (9090) du guard et du broker n'est ouvert qu'au
Prometheus qui le collecte : par défaut le namespace nommé `monitoring`. Si
votre Prometheus s'exécute ailleurs, nommez-le, sinon ses cibles expirent :
`--set-json 'guard.networkPolicy.metricsFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-prometheus-ns"}}}]'`.
`guard.networkPolicy.metricsFromAnySource=true` admet de nouveau n'importe quel
pod. Voir les [mises à niveau](operations.md#upgrades).

Dans un namespace Istio ambient (`istio.io/dataplane-mode=ambient`), ztunnel
transporte le trafic entre pods en HBONE sur TCP 15008 et envoie les sondes du
kubelet depuis `169.254.7.127`, ce que les politiques bloqueraient : les pods ne
deviendraient pas prêts. Définissez `networkPolicies.ambient=true` pour admettre
les deux (une règle d'entrée pour 15008 et pour l'adresse de sonde sur chaque
politique qui limite les entrées, et une règle de sortie pour 15008 sur celle du
guard). L'option est désactivée par défaut (B428). Tout le trafic d'un pair
arrive alors sur 15008 ; les politiques ne distinguent donc plus les ports d'un
pod : les politiques de la console, des plugins, du store et du worker n'admettent
15008 que depuis les pairs qu'elles admettent déjà (celles du broker : le guard
et `metricsFrom`), et celles du guard depuis `extprocFrom`, `scanAPIFrom`, la
console et `metricsFrom`.

**Le chart refuse le mode ambient avec `guard.networkPolicy.scanAPIFrom` vide ou
`metricsFromAnySource: true`.** La politique du guard admettrait alors 15008
depuis n'importe quel pod, de sorte que tout pod du maillage atteindrait
ext_proc (9002), la Scan API et les métriques (constaté sur un cluster kind avec
Istio 1.32.1 le 2026-12-29 : un pod du maillage qui n'est pas une passerelle a
obtenu une réponse de 9002, et aucune depuis le port d'un plugin Coraza).
Définissez `scanAPIFrom` sur les pods qui appellent la Scan API :

```sh
--set networkPolicies.ambient=true \
--set-json 'guard.networkPolicy.scanAPIFrom=[{"podSelector":{"matchLabels":{"app":"my-app"}}}]'
```

Si un autre mécanisme restreint qui atteint le guard, définissez
`networkPolicies.ambientOpensGuardToAnyMeshPod=true` pour installer quand même.
Avec `scanAPIFrom` défini, les pairs que cette option et `metricsFrom` nomment
atteignent toujours tous les ports du guard : le mTLS de ztunnel authentifie
l'identité de maillage de l'appelant et n'autorise rien, et un pair tel que
`namespaceSelector: {}` admet de nouveau tous les pods. Pour séparer les ports,
ajoutez une AuthorizationPolicy Istio qui n'admet que la passerelle sur 9002 et
que le collecteur sur 9090, ou servez ext_proc avec `guard.extprocTLS`. La
sortie HBONE du guard atteint n'importe quel pod du maillage.

Tous les extracteurs sont désactivés par défaut (`extractors.*.enabled`) ; voici
donc ce que le guard fait des fichiers tant que vous n'en activez aucun :

- **Le HTML** (corps d'un e-mail, ressource MCP) est inspecté comme balisage
  brut et signalé avec `CG-PI-006` : il passe, résultats d'outils compris, sauf
  si un détecteur y trouve quelque chose. Rien n'y recherche d'éléments cachés.
  Activez `doc-extractor` pour cette vérification, ou ajoutez la règle
  `{id: CG-PI-006, action: block}` aux `detections` du profil pour refuser un tel
  HTML dans les appels et résultats d'outils ; le profil d'exemple strict la
  contient.
- **Le HTML que le guard ne peut pas lire en entier** (un jeu de caractères
  qu'il ne décode pas, une page au-delà de la limite de taille) et **tout autre
  fichier** (PDF, Office, images, audio) sont refusés dans les résultats
  d'outils et signalés dans les prompts et les réponses.

Détails : [inspection multimodale](multimodal.md#html-without-an-extractor).

Les politiques (SecurityProfile, GatewayPolicy, AgentPolicy, AgentQuarantine,
ResponsePlaybook) ne comptent que dans le namespace de la release, sauf si vous
listez d'autres namespaces dans `operator.policyNamespaces`, par exemple
`--set 'operator.policyNamespaces={cigua-system,platform-policies}'`
([ADR-0047](adr/0047-policy-namespaces.md)). L'opérateur et la console les
lisent au moyen d'un Role dans chacun de ces namespaces ; créez donc chaque
namespace listé avant l'installation (B217).

Les RedTeamCampaigns ne s'exécutent que dans `operator.campaignNamespaces` (par
défaut : le namespace de la release), et `spec.image` doit être un digest de
`operator.campaignImages` (par défaut : l'image du chart). Créez aussi chaque
namespace de campagne avant l'installation
([ADR-0051](adr/0051-campaign-images-and-namespaces.md)).

Kyverno et Argo Workflows sont optionnels. Sans Kyverno, les ScanPolicies ne
sont pas appliquées et rapportent `Ready=False` `KyvernoNotInstalled`
([ADR-0005](adr/0005-kyverno-imagevalidatingpolicy.md), amendement) ; sans
Argo, les RedTeamCampaigns rapportent `ArgoNotInstalled` ; sans la CRD
PolicyReport, qu'installe Kyverno, les constats de posture ne sont pas publiés
([exploitation](operations.md#posture-policyreports-are-missing)). Le reste de
l'opérateur fonctionne dans tous les cas. Installés ultérieurement, ils sont
pris en compte en une minute (les PolicyReports à la prochaine exécution de
l'inventaire), sans redémarrage
([exploitation](operations.md#a-scanpolicy-reports-kyvernonotinstalled)).

### Bord du guard (mTLS)

Par défaut, le guard sert ext_proc en clair et ne fait confiance à aucun pair ;
`helm install` fonctionne donc sur un cluster neuf sans aucune source de
certificats. L'inspection du contenu fonctionne, mais aucune requête n'a
d'identité : dès qu'une AgentPolicy existe, tout appel d'outil est bloqué
(`CG-AG-004`), et une route avec une audience d'identifiants refuse d'en
injecter un. Les notes d'installation le signalent.

Pour utiliser l'identité des agents, servez ext_proc avec mTLS
([ADR-0042](adr/0042-authenticated-guard-edge.md)) :

1. Donnez au guard un certificat portant son identifiant SPIFFE
   (`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`). Par défaut, le
   chart monte le volume cert-manager csi-driver-spiffe de `broker.tls` ; pour
   un Secret avec `tls.crt`, `tls.key` et `ca.crt`, définissez
   `--set-json 'guard.extprocTLS.volume={"secret":{"secretName":"cigua-guard-tls"}}'`.
2. Donnez à la passerelle un certificat client émis par une CA figurant dans ce
   `ca.crt`, avec l'identifiant SPIFFE de la passerelle en URI SAN. Pour Envoy
   Gateway, `deploy/gateway/envoy-gateway/gateway.yaml` montre l'EnvoyProxy, le
   Certificate cert-manager et la BackendTLSPolicy.
3. Installez avec
   `--set guard.extprocTLS.enabled=true --set guard.extprocTLS.gatewayID=spiffe://cluster.local/ns/cigua-system/gateway/ai-gateway`.
   Le chart refuse `enabled` sans `gatewayID`.

Le guard ne lit alors l'identité et les en-têtes `x-cigua-*` que d'un pair
présentant ce certificat. Il lit la route dans l'attribut `xds.route_name`
d'Envoy ; la configuration de la passerelle doit donc le demander
([runtime-guard.md](runtime-guard.md#guard-edge-ext_proc)). Les noms de routes
d'Envoy Gateway sont de la forme `<namespace>/<HTTPRoute>`, et les règles
AgentPolicy nomment le serveur MCP de cette façon.

Le guard identifie les appelants par mTLS (`x-forwarded-client-cert`). Pour les
identifier plutôt par un en-tête que la passerelle renseigne à partir d'une
revendication JWT, définissez `guard.identityHeader` (désactivé par défaut,
B190). Lisez d'abord [runtime-guard.md](runtime-guard.md#identity) : la
passerelle doit écraser l'en-tête à chaque requête, et Envoy Gateway a besoin
d'Envoy 1.40.0 ou ultérieur pour cela. Dans les deux cas,
`guard.extprocTLS.enabled` est nécessaire.

Le guard exécute le bundle de politiques embarqué dans son binaire signé. Pour
ajouter vos propres règles Rego, signez le répertoire et fournissez au chart sa
ConfigMap et la clé publique ([ADR-0045](adr/0045-signed-policy-bundles.md)) :

```sh
cigua keygen --out policy                  # policy.key stays in CI; policy.pub goes to the chart
cigua policy sign my-rules/ --key policy.key
kubectl -n cigua-system create configmap my-rules --from-file=my-rules/
helm upgrade --install cigua deploy/helm/cigua -n cigua-system --reuse-values \
  --set guard.policyBundle.configMap=my-rules \
  --set-file guard.policyBundle.publicKey=policy.pub
```

Gardez le répertoire de règles à plat : `kubectl create configmap
--from-file=DIR` n'empaquette que les fichiers ordinaires, et « Any directory
entries except regular files are ignored (e.g. subdirectories, symlinks ...) »
(référence kubectl, kubernetes.io, consultée le 2026-12-07), de sorte qu'un
fichier signé dans un sous-répertoire serait signalé comme manquant.
L'opérateur ne copie la ConfigMap dans `cigua-guard-policy` que lorsque son
`bundle.dsse` est vérifié et que les règles compilent ; sinon il enregistre un
événement `PolicyBundleRefused`. Le guard vérifie de nouveau la copie, conserve
son dernier bundle valide lorsqu'un rechargement échoue, et garde le signed_at
le plus récent qu'il a chargé sur un `emptyDir`, de sorte qu'un conteneur de
guard redémarré refuse un bundle plus ancien (B232). Un bundle non signé
nécessite `guard.policyBundle.allowUnsigned=true`, que le guard rapporte comme
la lacune de couverture CG-POS-027.

La mise en production, la haute disponibilité et les installations isolées du
réseau sont traitées dans [exploitation](operations.md).

### mTLS des plugins

Chaque pod Cigua qui communique avec un plugin, et chaque plugin, obtient de
csi-driver-spiffe un X.509-SVID pour son compte de service :
`spiffe://<trust domain>/ns/<namespace>/sa/<service account>`. Le guard fige
l'identifiant de chaque plugin, et chaque plugin n'accepte que le guard (et le
job Bench). Les étapes ci-dessous suivent le guide d'installation de
csi-driver-spiffe de cert-manager
([consulté le 2026-12-07](https://cert-manager.io/docs/usage/csi-driver-spiffe/installation/)).

1. Installez cert-manager v1.15.0 ou ultérieur avec son approbateur par défaut
   désactivé. Le guide qualifie ce point de « vital » : sinon l'approbateur de
   cert-manager entre en concurrence avec celui de csi-driver-spiffe.

   ```sh
   helm install cert-manager oci://quay.io/jetstack/charts/cert-manager \
     --namespace cert-manager --create-namespace --set crds.enabled=true --set disableAutoApproval=true
   ```

2. Créez un issuer capable de signer un URI SAN personnalisé ; les issuers ACME
   et SelfSigned ne le peuvent pas. Le ClusterIssuer de démonstration du guide
   est une CA dont la clé réside dans le cluster ; utilisez donc votre propre CA
   en production. L'approbation automatique étant désactivée, approuvez sa
   CertificateRequest à la main :

   ```sh
   kubectl apply -f https://raw.githubusercontent.com/cert-manager/csi-driver-spiffe/ed646ccf28b1ecdf63f628bf16f1d350a9b850c1/deploy/example/clusterissuer.yaml
   cmctl approve -n cert-manager $(kubectl get cr -n cert-manager -ojsonpath='{.items[0].metadata.name}')
   ```

3. Installez csi-driver-spiffe avec le trust domain que vous donnez à Cigua
   (`operator.trustDomain`, par défaut `cluster.local`). Configurez aussi son
   bundle de CA. « By default, the CSI driver will only mount the Pod's private
   key and signed certificate »
   ([csi-driver-spiffe, consulté le 2026-12-07](https://cert-manager.io/docs/usage/csi-driver-spiffe/)),
   et Cigua a besoin de `ca.crt` pour vérifier l'autre partie :

   ```sh
   helm upgrade -i -n cert-manager cert-manager-csi-driver-spiffe \
     oci://quay.io/jetstack/charts/cert-manager-csi-driver-spiffe --wait \
     --set app.trustDomain=cluster.local \
     --set app.issuer.name=csi-driver-spiffe-ca --set app.issuer.kind=ClusterIssuer --set app.issuer.group=cert-manager.io \
     --set "app.driver.volumes[0].name=root-cas" \
     --set "app.driver.volumes[0].secret.secretName=csi-driver-spiffe-ca" \
     --set "app.driver.volumeMounts[0].name=root-cas" \
     --set "app.driver.volumeMounts[0].mountPath=/var/run/secrets/cert-manager-csi-driver-spiffe" \
     --set "app.driver.sourceCABundle=/var/run/secrets/cert-manager-csi-driver-spiffe/ca.crt"
   ```

4. Installez Cigua comme ci-dessus, sans la désactivation. Ses pods montent des
   volumes `spiffe.csi.cert-manager.io`. Le chart permet à leurs comptes de
   service de créer des CertificateRequests (Role `cigua-svid`), ce que
   csi-driver-spiffe exige de « all pods using csi-driver-spiffe ».

csi-driver-spiffe renouvelle chaque SVID avant son expiration, et Cigua relit
les fichiers à chaque nouvelle connexion ; rien n'est donc redémarré. Pour
utiliser à la place des Certificates cert-manager avec des noms DNS (un Secret
par composant), définissez `plugins.overrides` ; voir le commentaire sur
`plugins` dans le `values.yaml` du chart. Un détecteur que le chart ne déploie
pas a besoin de son identité dans `guard.detectors[].identity`, et de
l'identifiant du guard
(`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`) dans ses
`CIGUA_TLS_CLIENTS`.

## Tenir à jour

Les données de menaces de Cigua se mettent à jour sans réinstallation : exécutez
`cigua intel sync` chaque jour
([comment Cigua reste à jour](threat-intel.md)). Mettez à niveau les binaires
pour obtenir la nouvelle logique de détection et les correctifs, et lisez
d'abord le
[journal des modifications](https://github.com/Ayege/Cigua/blob/main/CHANGELOG.md) :
avant la 1.0, une version mineure peut changer les options et les formats.

## Étapes suivantes

- [Prise en main](guides/01-getting-started.fr.md) : analyser un dépôt et lire vos
  premiers constats.
- [FAQ](faq.fr.md) : ce dont Cigua a besoin, ce qu'il envoie et comment il se
  compare à d'autres outils.
