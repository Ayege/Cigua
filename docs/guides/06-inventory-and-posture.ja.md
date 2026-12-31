<!-- translated from docs/guides/06-inventory-and-posture.md at 950a7a418d3ce1116505834e81a5043e5aea4293 -->
# AI 資産を洗い出してポスチャの問題を修正する

ソースツリー内のモデル、MCP サーバー、Agent Skill、プロンプト、
AGENTS.md ファイルをすべて列挙し、CycloneDX AI-BOM として
エクスポートし、ポスチャルールと最新の脅威インテリジェンスに照らして
確認します。そのうえで検出結果を 1 件修正し、残りについて CI に
ゲートをかけます。存在を知らない AI 資産は保護できません。また、
AI のインシデントの多くは、特殊な攻撃ではなく設定ミスから
始まります。

> **ステータス:** プレビュー。ソースからビルドするもので、スキャナーと CIゲートからなる v0.1 には含まれません。
>
> **所要時間:** 10 分 (脅威インテリジェンスのダウンロードに約 1 分追加)
>
> **必要なもの:** ビルド済みのリポジトリ (`make build`)。手順 6 ではネットワーク接続
>
> **学べること:**
> - AI 資産をインベントリ化し、AI-BOM を書き出す方法
> - ポスチャの検出結果を読み、修正し、ゲートをかける方法
> - 脆弱な AI パッケージや悪意のある AI パッケージを捕捉する方法

すべてのコマンドは、リポジトリのルートから
[`examples/`](../../examples/) のサンプルリポジトリに対して
実行します。準備ができたら、`--path` を自分のリポジトリに向けて
ください。

## 1. リポジトリをインベントリ化する

```sh
./bin/cigua inventory examples/vulnerable-agent-repo
```

フォルダーは `--path DIR` でも指定できます (フォルダーごとに 1 回)。
存在しないフォルダーは、空の一覧ではなくエラーになります。

次のように表示されます。

![cigua inventory の出力: 種類、名前、場所、ソース、主なプロパティを含む 8 件の AI 資産の表](../assets/guides/06-inventory.png)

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

Cigua は、MCP クライアントの設定 (Claude、Cursor、VS Code)、
モデルファイル、データセット、スキル、AGENTS.md、プロンプトに加え、
コード、設定、スクリプトが指定するモデルを読み取ります
(このリポジトリには指定がありません)。表の下の注記は、テストなど、
モデルを一覧に含めないファイルの数を示します。主なプロパティだけでも、
すでに問題の兆しが見えます。MCP の設定内のシークレット、平文 HTTP の
MCP サーバー、誰もレビューしていないスキルです。

## 2. インベントリを JSON で取得する

スクリプトや他のツールがインベントリを使う場合は JSON を使います。

```sh
./bin/cigua inventory --format json --path examples/vulnerable-agent-repo \
  | grep -A9 '"Kind": "model"'
```

次のように表示されます。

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

ファイルの資産にはすべて SHA-256 ダイジェストが付くため、モデルや
AGENTS.md が変更されたことが分かります。

## 3. AI-BOM を書き出す

AI-BOM は AI コンポーネントの部品表です。Cigua は、SBOM ツールや
監査人がすでに読める形式である CycloneDX 1.7 で書き出します。

```sh
mkdir -p /tmp/cigua-guide
./bin/cigua bom --path examples/vulnerable-agent-repo > /tmp/cigua-guide/ai-bom.json
grep -E '"(specVersion|type)"' /tmp/cigua-guide/ai-bom.json | sort | uniq -c
```

次のように表示されます。

```
   1           "type": "application",
   5       "type": "application"
   3       "type": "file"
   1       "type": "machine-learning-model"
   1   "specVersion": "1.7",
```

MCP サーバーは `application` コンポーネント、モデルは
`machine-learning-model`、スキル、プロンプト、AGENTS.md は `file`
コンポーネントです。余分な `application` のエントリーは Cigua 自体で、
BOM を生成したツールとして記載されます。読み取らなかったファイルが
残った場合や、ソースが失敗した場合は、BOM もそれを示します。それらの
ファイルはモデルを指定しているかもしれないし、していないかも
しれないため、`compositions` のエントリーは `unknown` になり、
メタデータプロパティ `cigua:not_read` にファイル名が記載されます。
このファイルはリリースに添付するか、SBOM ツールに渡してください。

## 4. ポスチャを評価する

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo
```

次のように表示されます。

```
SEVERITY  DETECTION   LOCATION               SOURCE   MESSAGE
high      CG-POS-003  .mcp.json#github       posture  mcp_server github has plaintext secrets in its configuration
medium    CG-POS-002  .mcp.json#remote-crm   posture  MCP server remote-crm uses plaintext HTTP
medium    CG-POS-005  models/classifier.pkl  posture  model classifier.pkl has no verified signature
medium    CG-POS-007  skills/pdf-helper      posture  agent skill pdf-helper is not trusted (state "unknown")

8 assets, 4 posture findings
note: no threat-intel cache; run `cigua intel sync` to check AI packages and MCP servers for known vulnerabilities
```

各検出結果は、ルール (`CG-POS-*`)、資産、問題の内容を示します。
ルールは Rego で、クラスターが使うものと同じポリシーバンドルです。
完全な一覧は
[インベントリとポスチャのリファレンス](../inventory-posture.md#posture-rules-rego-ciguaposture)
にあります。`note` は、手順 6 で脅威インテリジェンスを同期すると
表示されなくなります。

## 5. 検出結果を修正する: レビュー済みのスキルを信頼する

問題のないサンプルリポジトリには、検出結果が 1 件あります。スキルが
一度も評価されていません。

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

次のように表示されます。

```
SEVERITY  DETECTION   LOCATION              SOURCE   MESSAGE
medium    CG-POS-007  skills/release-notes  posture  agent skill release-notes is not trusted (state "unknown")

6 assets, 1 posture findings
...
```

スキルをスキャンします。スキャンに合格すると、Cigua はそのスキルを
内容のダイジェストに紐づけて、信頼済みとして記録します。

```sh
./bin/cigua skill evaluate --store /tmp/cigua-guide/trust.json \
  examples/clean-agent-repo/skills/release-notes
```

次のように表示されます。

```
No findings.

skill release-notes sha256:409305b01c86: trusted (scan passed)
```

Cigua は、キャッシュにスキルのインジケーターフィードがないという
`note:` も出力します。
[既知の悪意のあるスキル](../threat-intel.md#known-malicious-skills)の
フィードは、まだ公開されていません。

同じトラストストアを指定して、ポスチャを再実行します。

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

次のように表示されます。

```
No findings.

6 assets, 0 posture findings
...
```

信頼はダイジェストに紐づいているため、スキルを少しでも編集すると、
誰かが再評価するまで再び信頼されなくなります。スキャンに失敗した
スキルは、代わりに `revoked` として記録されます。
`examples/vulnerable-agent-repo/skills/pdf-helper` で試すと、
終了コード `1` と `revoked (scan failed: 3 finding(s))` で終了します。

> **注:** `--store` と `--trust-store` を指定しない場合、どちらの
> コマンドもカレントディレクトリの `.cigua/trust.json` を使います。
> 自分のリポジトリでは、これが望ましい動作です。トラストストアを
> コミットしてください。

## 6. AI パッケージを脅威インテリジェンスと照合する

ポスチャは、既知の脆弱性やマルウェアの報告がある AI パッケージと
MCP サーバーにフラグを付けられます。まず、
[OSV.dev](https://osv.dev) から最新のアドバイザリをローカル
キャッシュにダウンロードします。

```sh
./bin/cigua intel sync --path examples/vulnerable-agent-repo
```

次のように表示されます (件数はアドバイザリの公開に伴って
変わります)。

```
66 packages checked; 1913 advisories cached in /Users/you/Library/Caches/cigua/intel (1913 new, 0 updated)

ID                   SEVERITY  KIND           PACKAGES                                                   SUMMARY
GHSA-26p8-2jq9-3vq9  critical  vulnerability  PyPI:mlflow                                                MLflow vulnerable to remote code execution on unauthenticated servers ...
...
```

同期で OSV に送るのは、パッケージ名、エコシステム、バージョンだけ
です。その後、`inventory`、`posture`、`bom` はキャッシュを使って
オフラインで動作します。

次に、2 つの AI パッケージのバージョンを固定した小さなアプリを
作ります。

```sh
mkdir -p /tmp/cigua-guide/app
printf 'litellm==1.82.7\ntransformers==4.30.0\nrequests==2.32.3\n' \
  > /tmp/cigua-guide/app/requirements.txt
./bin/cigua posture --path /tmp/cigua-guide/app
```

次のように表示されます。

![cigua posture が transformers と litellm を既知の脆弱性あり、litellm 1.82.7 を悪意ありとしてフラグ付けする様子](../assets/guides/06-posture.png)

```
SEVERITY  DETECTION   LOCATION                       SOURCE   MESSAGE
critical  CG-POS-012  requirements.txt#transformers  posture  PyPI transformers 4.30.0 has 29 known vulnerabilities (GHSA-29pf-2h5f-8g72, GHSA-37mw-44qp-f5jm, ...
critical  CG-POS-012  requirements.txt#litellm       posture  PyPI litellm 1.82.7 has 20 known vulnerabilities (GHSA-3cv6-jpf6-8222, GHSA-4g5m-c9r5-49xf, GHSA-...
critical  CG-POS-013  requirements.txt#litellm       posture  PyPI package litellm is reported malicious (MAL-2026-2144)

2 assets, 3 posture findings
```

`CG-POS-012` は既知の脆弱性を意味します。`CG-POS-013` はマルウェア
報告を意味します。litellm 1.82.7 は侵害されたリリースでした。
`requests` は AI パッケージではないため、Cigua は osv-scanner などの
汎用スキャナーに任せます。

キャッシュが 1 つのパッケージについて持つ情報を確認するには、次の
ようにします。

```sh
./bin/cigua intel list --package litellm --malicious
```

次のように表示されます。

```
ID             SEVERITY  KIND       PACKAGES      SUMMARY
MAL-2026-2144  critical  MALICIOUS  PyPI:litellm  Malicious code in litellm (PyPI)

1 of 1913 cached advisories (last sync 2026-12-02T22:00:03Z)
```

> **警告:** バージョンを固定してください。脆弱性や侵害されたリリースと
> 照合するには、インストールされたバージョンが必要です。バージョンが
> 固定されていないパッケージは、すべてのバージョンが悪意のある場合に
> のみフラグが付きます。

## 7. ポスチャで CI にゲートをかける

`--fail-on` は、コマンドを失敗させる最低の重大度を指定します。

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo --fail-on high
echo "exit code: $?"
```

手順 4 の 4 件の検出結果が表示され、続いて次が表示されます。

```
exit code: 1
```

重大度 `high` の平文シークレットの検出結果により、ゲートが失敗
します。緩く始めるには `--fail-on critical` を使い、残件を修正した
ら厳しくしてください。

## 8. PolicyReport を書き出す

Kyverno の Policy Reporter などの Kubernetes ツールは、
`wgpolicyk8s.io` の PolicyReport 形式を読み取ります。検出結果を
その形式で書き出します。

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo \
  --policyreport /tmp/cigua-guide/policyreport.yaml
head -17 /tmp/cigua-guide/policyreport.yaml
```

検出結果の表、続いて `PolicyReports written to
/tmp/cigua-guide/policyreport.yaml`、そして次が表示されます。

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

各結果には修復方法が含まれます。クラスターでは、Cigua オペレーター
がこれらのレポートを最新に保ちます。

## さらに進むには: クラスター、トラフィック、クラウド

このガイドでは実行しません。同じ `inventory`、`bom`、`posture`
コマンドは、他のソースも指定できます。

| フラグ | 検出対象 |
|---|---|
| `--cluster` | 現在の kubeconfig のクラスター内のモデルサーバー、LLM ゲートウェイ、MCP サーバー、エージェント |
| `--otlp spans.jsonl --gateway-host HOST` | OpenTelemetry のスパンに現れる LLM 呼び出し。ゲートウェイを迂回する呼び出しを含む |
| `--custodian DIR` | Cloud Custodian の出力にある SageMaker、Bedrock、Azure OpenAI、Vertex AI のリソース |

各ソースが何を検出するかは、
[インベントリとポスチャのリファレンス](../inventory-posture.md)を
参照してください。CI では、`intel: "true"` を指定すると
`actions/scan` アクションが脅威インテリジェンスの確認を実行します。

## トラブルシューティング

| 症状 | 対処 |
|---|---|
| `note: no threat-intel cache` | `./bin/cigua intel sync` を実行します。デフォルト以外のキャッシュは、他のコマンドに `--intel-dir` で指定します。 |
| `note: models and servers named only in these files ...` | テストがモデルを指定しているツリーや、40 を超えるモデルの一覧を持つツリーでは想定どおりです。[何が除外されるか](../inventory-posture.md#what-the-filesystem-source-does-not-list)を参照してください。Cisco AI BOM は言語モデルでコードを読み取ります。その出力は `--aibom` で追加します。`configuration files too large or not readable` の場合は、ファイルを読み取り可能にするか、5 MiB 未満に削ります。 |
| `intel sync` がタイムアウトするか失敗する | `https://api.osv.dev` への接続が必要です。プロキシ配下やオフラインでは、`--osv-url` でミラーを指定するか、同期済みのキャッシュディレクトリをコピーして `--intel-dir` を指定します。 |
| 脆弱だと分かっているパッケージに `CG-POS-012` が出ない | 正確なバージョンを固定し、パッケージが [`catalog/ai-packages.yaml`](../../catalog/ai-packages.yaml) に掲載されていることを確認します。一般的な依存関係は対象外です。 |
| `skill evaluate` の後もスキルが信頼されない | `--store` と `--trust-store` に同じファイルを指定します。評価後にスキルを編集していないかも確認します。 |

## 学んだこと

- `inventory` は AI 資産を一覧表示し、`bom` はそれを CycloneDX 1.7 の
  AI-BOM として書き出します。
- `posture` はインベントリを検出結果に変えます。修正し、`--fail-on`
  でゲートをかけ、PolicyReport としてエクスポートできます。
- `intel sync` は、脆弱な、または悪意のある AI パッケージと MCP
  サーバーをポスチャに追加し、以降の実行はオフラインで動作します。

## 次のステップ

- これらの検出結果の根拠となるアドバイザリを、オフラインまたは
  定期実行で最新に保ちます:
  [脅威インテリジェンスを最新に保つ](09-keep-threat-intel-current.ja.md)。

- [コンソールを使う](07-console.ja.md): インベントリ、ポスチャ、カバレッジを
  ブラウザーで確認します。
- [LLM アプリのレッドチーミング](05-red-team.ja.md): 見つけた
  エンドポイントを攻撃します。
- [インベントリとポスチャのリファレンス](../inventory-posture.md): すべての
  ソース、ルール、出力。
