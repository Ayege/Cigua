<!-- translated from docs/install.md at 39684ab1a24bb9f8c63bcedc9dd6fb6b7c5e1e6b -->
# Cigua のインストール

Cigua は Go のバイナリ群です。ほとんどの場合、必要なのはコマンドラインツールの
`cigua` だけです。リポジトリのスキャン、CI のゲート、ローカルガードの実行、
コンソールの起動を行います。

> **Note:** Cigua は 1.0 未満で、v0.1.0 が最初のリリースです。署名済みの
> インストーラーかコンテナイメージ([リリース](#the-v010-release))で
> インストールするか、[ソースから](#from-source)ビルドするか、
> [`go install`](#with-go-install) または Homebrew
> (`brew install Ayege/tap/cigua`)を使ってください。

## ソースから

Go 1.21 以降、`git`、`make` が必要です。Go は Cigua が固定しているツール
チェーンを取得するため、古い Go 1.21+ でもかまいません。モデルファイルの
スキャンには、`python3` としての Python 3.10 以降も必要です。pickle スキャナーが
Python スクリプトであるためです。標準の macOS にあるのは 3.9 です。

```sh
git clone https://github.com/Ayege/Cigua && cd Cigua
make build
./bin/cigua version
```

バージョンと、バイナリをビルドしたコミットが表示されるはずです(git の
チェックアウト外でビルドしたバイナリは、バージョンのみを表示します)。

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` は、`cigua`、ブローカー、組み込みスキャナー、2 つのリファレンス
プラグインを `bin/` に出力します。ガイドではさらにいくつかのバイナリが必要で、
[始める前に](guides/README.ja.md#before-you-start)に一覧があります。

どこからでも `cigua` を使うには、`PATH` 上にコピーします。

```sh
sudo install -m 0755 bin/cigua /usr/local/bin/cigua
```

## `go install` を使う

CLI だけが必要で、クローンしたくない場合は次のとおりです。

```sh
go install github.com/ayege/cigua/cmd/cigua@main
```

Go はバイナリを `$(go env GOPATH)/bin` に置きます。リリース版には `@v0.1.0` を、
最新のコミットには `@main` を使います。`v0.1.0` からこの方法でビルドした
`cigua` は、`cigua version` で `0.0.0-dev` と表示します。以降のタグは自身の
バージョンを表示します。このバイナリは両方のリファレンススキャナーを自身で
実行します([ADR-0078](adr/0078-install-without-an-archive.md))。モデル
ファイルには引き続き `python3` が必要です。

> **Note:** スキャンの例とガイドは、リポジトリのファイル(`examples/`)を
> 使います。`go install` の場合は、代わりにご自身のプロジェクトを Cigua に
> 指定してください。

## v0.1.0 リリース

いずれの方法でも、両方のリファレンススキャナーを備えた同じ `cigua` が
入ります。

| インストール方法 | コマンド | 備考 |
|---|---|---|
| インストーラー(Linux、macOS) | `curl -fsSLO https://raw.githubusercontent.com/Ayege/Cigua/v0.1.0/actions/install-cigua.sh` の後に `CIGUA_VERSION=0.1.0 sh install-cigua.sh` | `curl` と `cosign` が必要。ダウンロードしたものが署名済みチェックサムと一致しなければ何もインストールしない。`cigua` は `./.cigua/bin` に置く |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.0 scan .` | Python はイメージに含まれる。ユーザー 65532 として動作するため、Linux では、マウントしたフォルダーに `cigua.sarif` を書き込む `cigua ci` に `--user "$(id -u):$(id -g)"` を追加する |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.0` | [上記](#with-go-install)のとおり |
| Homebrew | `brew install Ayege/tap/cigua` | macOS または Linux の Homebrew。`python@3.13` も一緒にインストールする。v0.1.0 の formula はリリースファイルから手作業で書いたもの。以降のリリースは、アップロードを有効にして初めて tap を自身で更新する([ガイド 18](guides/18-cut-a-release.md)) |

## Kubernetes 上で

Helm チャートは、ガード、Operator、ワーカー、任意のコンソールをインストール
します。

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace
```

これはガード 1 つ(`guard.replicas: 1`)で、フロー状態はメモリに保持します。
複数台やオートスケーリングの場合、ガードはその状態を共有する必要があります。
あるガードが自身のメモリでマークやテイントしたものは、他のガードには見えま
せん。チャートは NATS をデプロイしないため、次のいずれかを選ぶまでレンダリング
を拒否します。

- **状態を共有する**。JetStream を備えた NATS 2.14 以降を使います:
  `--set guard.replicas=2 --set
  guard.flowStore.url=nats://nats.nats.svc:4222 --set
  guard.flowStore.hmacKeySecret=flow-keys`
  ([運用](operations.md#flow-state-across-replicas-nats-jetstream)、
  そのコストも記載)。
- **レプリカごとの状態を受け入れる**: `--set guard.replicas=2 --set
  guard.flowRouting=accept-split`。セッションが読んだコンテンツとは別の
  レプリカに到達したツール呼び出しは、セッションがクリーンであるかのように
  評価されます。フロー制御を使うエージェントには向きません。

ガードは既定で、cert-manager の csi-driver-spiffe の証明書を使い、mTLS で
検出器と抽出器のプラグインに接続します(`plugins.tls`、
[ADR-0046](adr/0046-plugin-output-is-untrusted.md))。先にそれをインストール
するか([プラグイン mTLS](#plugin-mtls))、作成したばかりの kind クラスター
などの開発クラスターでは、オプトアウトします。

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace --set plugins.tls=false
```

オプトアウトすると、ガードは名前空間内で平文でプラグインと通信します。到達
できる相手は引き続き NetworkPolicy で制限され、インストールノートに警告が
表示されます。

**既定のインストールは、プロンプトインジェクションや個人データを検出しません。**
実行するのは Coraza + CRS 検出器のみです。ml-detectors プラグイン
(Pod あたり 2 CPU と 4 から 6 GiB、
[ランタイムガード](runtime-guard.md#ml-detectors-in-the-chart))を使うには
`--set mlDetectors.enabled=true` を追加します。そのイメージはまだどのリリースでも
公開されていません。公開されるまでは、リポジトリのルートから
`plugins/ml-detectors/Dockerfile` をビルドし、ご自身のレジストリにプッシュして、
`mlDetectors.image.repository` と `mlDetectors.image.tag` を設定してください。

**一般公開するチャットボットでは `untrusted` を選ぶ必要があります。** チャートの
既定プロファイルは、プロンプトを書く人を信頼します。利用者自身のプロンプト内の
プロンプトインジェクションやジェイルブレイクは、フラグが立ったうえで通過します。
これは社内スタッフ向けのアシスタントには適しています。見知らぬ人がアプリケー
ションを使う場合は、次を指定してインストールします。

```sh
--set defaultProfile.spec.injection.userPrompts=untrusted
```

こうすると、そのようなプロンプトはブロックされます。設定するまで、インストール
ノートがこの内容を繰り返し表示します。独自の SecurityProfile を使う場合は、
そこで `spec.injection.userPrompts` を設定します
([テキストを書いた人](runtime-guard.md#prompt-injection-who-wrote-the-text))。
これにはプロンプトインジェクションの検出器が必要です。上記を参照してください。

ガードの NetworkPolicy は、Envoy Gateway の名前空間
(`envoy-gateway-system`)からの ext_proc のみを許可します。ゲートウェイの
プロキシが別の場所で動く場合(Envoy Gateway の Gateway namespace モードや、
別のゲートウェイ)は、次のように指定します:
`--set-json 'guard.networkPolicy.extprocFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-gateway-ns"}}}]'`。

ガードとブローカーのメトリクスポート(9090)は、それをスクレイプする
Prometheus にのみ開いています。既定では `monitoring` という名前の名前空間
です。Prometheus が別の場所で動く場合は指定してください。指定しないと、
ターゲットがタイムアウトします:
`--set-json 'guard.networkPolicy.metricsFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-prometheus-ns"}}}]'`。
`guard.networkPolicy.metricsFromAnySource=true` は、再びすべての Pod を許可
します。[アップグレード](operations.md#upgrades)を参照してください。

Istio ambient の名前空間(`istio.io/dataplane-mode=ambient`)では、ztunnel が
Pod 間のトラフィックを TCP 15008 上の HBONE として運び、kubelet のプローブを
`169.254.7.127` から送ります。これらはポリシーでブロックされるため、Pod は
ready になりません。両方を許可するには `networkPolicies.ambient=true` を設定
します(ingress を制限する各ポリシーに 15008 とプローブアドレス向けの ingress
ルールを、ガードのポリシーに 15008 向けの egress ルールを追加します)。既定では
無効です(B428)。ピアのトラフィックはすべて 15008 に到着するため、ポリシーは
Pod のポートを区別できなくなります。コンソール、プラグイン、ストア、ワーカーの
ポリシーは、すでに許可しているピアからのみ 15008 を許可し(ブローカーの場合は
ガードと `metricsFrom`)、ガードのポリシーは `extprocFrom`、`scanAPIFrom`、
コンソール、`metricsFrom` からの 15008 を許可します。

**`guard.networkPolicy.scanAPIFrom` が空の場合や
`metricsFromAnySource: true` の場合、チャートは ambient を拒否します。** その
場合、ガードのポリシーはあらゆる Pod からの 15008 を許可するため、メッシュに
参加するどの Pod も ext_proc(9002)、Scan API、メトリクスに到達できます
(2026-12-29 に Istio 1.32.1 の kind クラスターで確認: ゲートウェイではない
メッシュ参加 Pod が 9002 から応答を受け、Coraza プラグインのポートからは応答を
受けませんでした)。`scanAPIFrom` には Scan API を呼び出す Pod を設定します。

```sh
--set networkPolicies.ambient=true \
--set-json 'guard.networkPolicy.scanAPIFrom=[{"podSelector":{"matchLabels":{"app":"my-app"}}}]'
```

ガードに到達できる相手を別の仕組みで制限している場合は、
`networkPolicies.ambientOpensGuardToAnyMeshPod=true` を設定してそのまま
インストールします。`scanAPIFrom` を設定しても、それと `metricsFrom` が指定する
ピアは、ガードのすべてのポートに引き続き到達します。ztunnel の mTLS は呼び出し
元のメッシュ ID を認証しますが、何も認可しません。`namespaceSelector: {}` の
ようなピアは、再びすべての Pod を許可します。ポートを分離するには、9002 では
ゲートウェイのみ、9090 ではスクレイパーのみを許可する Istio の
AuthorizationPolicy を追加するか、`guard.extprocTLS` で ext_proc を提供します。
ガードの HBONE egress は、メッシュ内のどの Pod にも到達します。

すべての抽出器は既定で無効(`extractors.*.enabled`)です。いずれかを有効にする
まで、ガードはファイルを次のように扱います。

- **HTML**(メール本文、MCP リソース)は生のマークアップとして検査され、
  `CG-PI-006` で報告されます。検出器が中に何かを見つけない限り、ツールの結果を
  含めて通過します。隠し要素は何も確認しません。その確認には `doc-extractor` を
  有効にするか、プロファイルの `detections` にルール
  `{id: CG-PI-006, action: block}` を追加して、ツール呼び出しと結果でそのような
  HTML を拒否します。厳格なサンプルプロファイルには、このルールがあります。
- **ガードが全体を読めない HTML**(デコードできない文字セット、サイズ上限を
  超えるページ)と、**その他のすべてのファイル**(PDF、Office、画像、音声)は、
  ツールの結果では拒否され、プロンプトと応答ではフラグが立ちます。

詳細: [マルチモーダル検査](multimodal.md#html-without-an-extractor)。

ポリシー(SecurityProfile、GatewayPolicy、AgentPolicy、AgentQuarantine、
ResponsePlaybook)は、`operator.policyNamespaces` に他の名前空間を列挙しない
限り、リリースの名前空間でのみ有効です。例:
`--set 'operator.policyNamespaces={cigua-system,platform-policies}'`
([ADR-0047](adr/0047-policy-namespaces.md))。Operator とコンソールは、それら
各名前空間の Role を通じて読み取るため、列挙した名前空間はすべてインストール前に
作成してください(B217)。

RedTeamCampaign は `operator.campaignNamespaces`(既定: リリースの名前空間)で
のみ実行され、`spec.image` は `operator.campaignImages`(既定: チャートの
イメージ)にあるダイジェストでなければなりません。各キャンペーン用の名前空間も
インストール前に作成してください
([ADR-0051](adr/0051-campaign-images-and-namespaces.md))。

Kyverno と Argo Workflows は任意です。Kyverno がない場合、ScanPolicy は適用
されず、`Ready=False` `KyvernoNotInstalled` を報告します
([ADR-0005](adr/0005-kyverno-imagevalidatingpolicy.md) の改訂)。Argo がない
場合、RedTeamCampaign は `ArgoNotInstalled` を報告します。Kyverno がインストール
する PolicyReport CRD がない場合、ポスチャの検出結果は公開されません
([運用](operations.md#posture-policyreports-are-missing))。Operator の残りの
機能は、どちらの場合も動作します。後からインストールした場合は、再起動なしで
1 分以内に反映されます(PolicyReport は次回のインベントリ実行時)
([運用](operations.md#a-scanpolicy-reports-kyvernonotinstalled))。

### ガードのエッジ(mTLS)

既定ではガードは ext_proc を平文で提供し、どのピアも信頼しないため、証明書の
発行元がない新しいクラスターでも `helm install` が動作します。コンテンツ検査は
動作しますが、どのリクエストにもアイデンティティがありません。AgentPolicy が
存在するようになると、すべてのツール呼び出しがブロックされ(`CG-AG-004`)、
資格情報のオーディエンスを持つルートはその注入を拒否します。インストールノート
にその旨が表示されます。

エージェントアイデンティティを使うには、mTLS で ext_proc を提供します
([ADR-0042](adr/0042-authenticated-guard-edge.md))。

1. ガードに、その SPIFFE ID
   (`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`)を持つ証明書を
   与えます。既定では、チャートは `broker.tls` の cert-manager
   csi-driver-spiffe ボリュームをマウントします。`tls.crt`、`tls.key`、
   `ca.crt` を持つ Secret を使う場合は、
   `--set-json 'guard.extprocTLS.volume={"secret":{"secretName":"cigua-guard-tls"}}'`
   を設定します。
2. ゲートウェイに、その `ca.crt` 内の CA が発行し、ゲートウェイの SPIFFE ID を
   URI SAN に持つクライアント証明書を与えます。Envoy Gateway については、
   `deploy/gateway/envoy-gateway/gateway.yaml` に EnvoyProxy、cert-manager の
   Certificate、BackendTLSPolicy の例があります。
3. 次を指定してインストールします:
   `--set guard.extprocTLS.enabled=true --set guard.extprocTLS.gatewayID=spiffe://cluster.local/ns/cigua-system/gateway/ai-gateway`。
   チャートは、`gatewayID` のない `enabled` を拒否します。

その後、ガードはその証明書を持つピアからのみ、アイデンティティと `x-cigua-*`
ヘッダーを読み取ります。ルートは Envoy の `xds.route_name` 属性から読み取る
ため、ゲートウェイの設定でこれを要求する必要があります
([runtime-guard.md](runtime-guard.md#guard-edge-ext_proc))。Envoy Gateway の
ルート名は `<namespace>/<HTTPRoute>` をキーとし、AgentPolicy のルールはその
形で MCP サーバーを指定します。

ガードは呼び出し元を mTLS(`x-forwarded-client-cert`)で識別します。代わりに、
ゲートウェイが JWT クレームから設定するヘッダーで識別するには、
`guard.identityHeader` を設定します(既定は無効、B190)。先に
[runtime-guard.md](runtime-guard.md#identity)を読んでください。ゲートウェイは
リクエストごとにそのヘッダーを上書きする必要があり、Envoy Gateway ではそのために
Envoy 1.40.0 以降が必要です。どちらの方法でも `guard.extprocTLS.enabled` が
必要です。

ガードは、署名済みバイナリに埋め込まれたポリシーバンドルを実行します。独自の
Rego ルールを追加するには、ディレクトリに署名し、その ConfigMap と公開鍵を
チャートに渡します([ADR-0045](adr/0045-signed-policy-bundles.md))。

```sh
cigua keygen --out policy                  # policy.key stays in CI; policy.pub goes to the chart
cigua policy sign my-rules/ --key policy.key
kubectl -n cigua-system create configmap my-rules --from-file=my-rules/
helm upgrade --install cigua deploy/helm/cigua -n cigua-system --reuse-values \
  --set guard.policyBundle.configMap=my-rules \
  --set-file guard.policyBundle.publicKey=policy.pub
```

ルールのディレクトリは階層を持たせないでください。
`kubectl create configmap --from-file=DIR` は通常ファイルのみをパッケージし、
"Any directory entries except regular files are ignored (e.g.
subdirectories, symlinks ...)"(kubectl リファレンス、kubernetes.io、
2026-12-07 参照)とあるため、サブディレクトリ内の署名済みファイルは欠落と
報告されます。Operator は、`bundle.dsse` が検証でき、ルールがコンパイルできる
場合にのみ ConfigMap を `cigua-guard-policy` にコピーし、それ以外の場合は
`PolicyBundleRefused` イベントを記録します。ガードはコピーを再度検証し、
再読み込みに失敗した場合は直前の正常なバンドルを保持します。また、読み込んだ
最新の signed_at を `emptyDir` に保持するため、再起動したガードコンテナは古い
バンドルを拒否します(B232)。署名のないバンドルには
`guard.policyBundle.allowUnsigned=true` が必要で、ガードはこれをカバレッジの
不足 CG-POS-027 として報告します。

本番向けのセットアップ、高可用性、エアギャップ環境でのインストールは
[運用](operations.md)にあります。

### プラグイン mTLS

プラグインと通信する各 Cigua の Pod と各プラグインは、csi-driver-spiffe から
自身のサービスアカウント向けの X.509-SVID を取得します:
`spiffe://<trust domain>/ns/<namespace>/sa/<service account>`。ガードは各
プラグインの ID を固定し、各プラグインはガード(と Bench ジョブ)のみを受け付け
ます。以下の手順は、cert-manager の csi-driver-spiffe インストールガイド
([2026-12-07 参照](https://cert-manager.io/docs/usage/csi-driver-spiffe/installation/))
に沿っています。

1. 既定の承認機能を無効にして、cert-manager v1.15.0 以降をインストール
   します。ガイドではこれを "vital" としています。そうしないと、cert-manager の
   承認機能が csi-driver-spiffe のものと競合します。

   ```sh
   helm install cert-manager oci://quay.io/jetstack/charts/cert-manager \
     --namespace cert-manager --create-namespace --set crds.enabled=true --set disableAutoApproval=true
   ```

2. カスタム URI SAN に署名できる issuer を作成します。ACME と SelfSigned の
   issuer ではできません。ガイドのデモ用 ClusterIssuer は、鍵がクラスター内に
   ある CA なので、本番では自前の CA を使ってください。自動承認が無効なため、
   その CertificateRequest は手動で承認します。

   ```sh
   kubectl apply -f https://raw.githubusercontent.com/cert-manager/csi-driver-spiffe/ed646ccf28b1ecdf63f628bf16f1d350a9b850c1/deploy/example/clusterissuer.yaml
   cmctl approve -n cert-manager $(kubectl get cr -n cert-manager -ojsonpath='{.items[0].metadata.name}')
   ```

3. Cigua に指定するトラストドメイン(`operator.trustDomain`、既定は
   `cluster.local`)で csi-driver-spiffe をインストールします。CA バンドルも
   設定します。"By default, the CSI driver will only mount the Pod's
   private key and signed certificate"
   ([csi-driver-spiffe、2026-12-07 参照](https://cert-manager.io/docs/usage/csi-driver-spiffe/))
   とあり、Cigua は相手側の検証に `ca.crt` を必要とします。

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

4. 上記のとおり、オプトアウトせずに Cigua をインストールします。その Pod は
   `spiffe.csi.cert-manager.io` ボリュームをマウントします。チャートは、その
   サービスアカウントに CertificateRequest の作成を許可します(Role
   `cigua-svid`)。これは csi-driver-spiffe が "all pods using
   csi-driver-spiffe" に求めるものです。

csi-driver-spiffe は各 SVID を期限切れ前に更新し、Cigua は新しい接続のたびに
ファイルを読み直すため、再起動は発生しません。代わりに DNS 名を持つ
cert-manager の Certificate(コンポーネントごとに 1 つの Secret)を使う場合は、
`plugins.overrides` を設定します。チャートの `values.yaml` にある `plugins` の
コメントを参照してください。チャートがデプロイしない検出器には、
`guard.detectors[].identity` にそのアイデンティティを、その
`CIGUA_TLS_CLIENTS` にガードの ID
(`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`)を指定する必要が
あります。

## 最新の状態を保つ

Cigua の脅威データは、再インストールせずに更新できます。`cigua intel sync` を
毎日実行してください([Cigua を最新に保つ仕組み](threat-intel.md))。新しい
検出ロジックと修正を得るにはバイナリをアップグレードし、先に
[変更履歴](https://github.com/Ayege/Cigua/blob/main/CHANGELOG.md)を読んで
ください。1.0 より前は、マイナーバージョンでフラグや形式が変わることが
あります。

## 次のステップ

- [はじめに](guides/01-getting-started.ja.md): リポジトリをスキャンし、最初の
  検出結果を読みます。
- [FAQ](faq.ja.md): Cigua に必要なもの、送信するもの、他のツールとの比較。
