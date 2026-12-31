<!-- translated from docs/guides/09-keep-threat-intel-current.md at 1de5291555a3fcd4f21cda730a4bfdbacf09b7aa -->
# 脅威インテリジェンスを最新に保つ

AI パッケージの新しい脆弱性や乗っ取られたリリースは、毎週現れます。
Cigua はそれらをローカルの脅威インテリジェンスキャッシュから知ります。
このキャッシュは、Cigua をアップグレードせずに、コマンド 1 つで更新
できます。このガイドでは、そのキャッシュを埋め、変更点を読み、
悪意のあるパッケージ、タイポスクワット、存在しないパッケージの
インストールを提案する AI アシスタントを、ガードがキャッシュを使って
止める様子を確認します。最後に、オフラインで、またスケジュールで
実行します。

キャッシュ、ソース、検出がどう組み合わさるかについては、
[Cigua が最新に保たれる仕組み](../threat-intel.md)を読んでください。

> **ステータス:** プレビュー。ソースからビルドするもので、スキャナーと CIゲートからなる v0.1 には含まれません。
>
> **所要時間:** 15 分
>
> **必要なもの:** [始める前に](README.ja.md#before-you-start)に挙げたバイナリ、
> `curl`、`jq`、そして手順 2 から 5 では `api.osv.dev` への
> ネットワーク接続。
>
> **学べること:**
> - アドバイザリを更新し、新着を読む方法。
> - ガードがキャッシュを使って、悪意のある、タイポスクワットの、
>   ハルシネーションによるパッケージのインストールを止める仕組み。
> - キャッシュをオフラインで使い、スケジュールで最新に保つ方法。

ターミナルを 2 つ使います。コマンドはすべてリポジトリのルートで
実行してください。

![ガードが、乗っ取られた litellm リリース、タイポスクワット、存在しないパッケージのインストールをブロックし、実在するパッケージは通す様子](../assets/guides/09-guard.png)

<sub>手順 7 と手順 8 の実際の出力です。</sub>

## 1. キャッシュディレクトリを選ぶ

脅威インテリジェンスを使う Cigua のコマンドはすべて、同じ
ディレクトリを読みます。`sync`、`list`、`posture`、`scan`、そして
両方のガードです。デフォルトは
`<your user cache dir>/cigua/intel` です。別の場所にするには
`CIGUA_INTEL_DIR` を設定します。このガイドでは作業用ディレクトリを
使います。

```sh
export CIGUA_INTEL_DIR=/tmp/cigua-intel/cache
mkdir -p /tmp/cigua-intel
```

両方のターミナルでこの変数を設定するか、代わりに `--dir`
(`intel` の場合) と `--intel-dir` (他のコマンドの場合) を指定して
ください。

## 2. アドバイザリを同期する

Cigua が追跡する AI パッケージのアドバイザリをダウンロードします。

```sh
./bin/cigua intel sync --report /tmp/cigua-intel/report.md
```

要約の行に続いて、重大度の高い順にアドバイザリが表示されます。

```text
65 packages checked; 1911 advisories cached in /tmp/cigua-intel/cache (1911 new, 0 updated)

ID                   SEVERITY  KIND           PACKAGES                                                   SUMMARY
GHSA-26p8-2jq9-3vq9  critical  vulnerability  PyPI:mlflow                                                MLflow vulnerable to remote code execution on unauthenticated servers ...
GHSA-2jxw-4hm4-6w87  critical  vulnerability  PyPI:llama-index                                           SQL injection in llama-index
GHSA-2qmj-7962-cjq8  critical  vulnerability  PyPI:langchain                                             langchain arbitrary code execution vulnerability
...
... 1886 more
```

最初の同期には約 1 分かかります。件数は新しいアドバイザリの公開に
伴って増えるため、あなたの結果は異なります。

何が起きたかは次のとおりです。

- Cigua は、AI ウォッチリスト
  ([`catalog/ai-packages.yaml`](../../catalog/ai-packages.yaml)) にある
  65 のパッケージを [OSV.dev](https://osv.dev) に問い合わせました。
  OSV は、GitHub アドバイザリ、PyPA、npm、CVE、OpenSSF の悪意の
  あるパッケージのフィードを統合しています。
- 送信したのはパッケージ名とエコシステムだけです。コードや
  トラフィックに関する情報は、マシンの外に出ません。
- 結果はキャッシュの `advisories.json` に保存されます。他のすべての
  コマンドは、このファイルをオフラインで読みます。

> **注:** `--path <your repo>` を追加すると、ウォッチリストにない
> ものも含め、リポジトリでバージョンを固定しているパッケージと、
> 設定が起動する MCP サーバーも追跡します。

## 3. 新着を読む

`--report` は、新しいアドバイザリと変更されたアドバイザリを Markdown
で書き出しました。チケットやチャットチャンネルに投稿するための
ファイルです。

```sh
head -5 /tmp/cigua-intel/report.md
```

次のように表示されます。

```text
# Cigua threat intel: 2026-12-02

65 packages checked, 1911 advisories cached: **1911 new**, 0 updated.

## New
```

その下には、osv.dev の各アドバイザリへのリンクを含む表があります。
Cigua 自身の日次ワークフローは、新着があるとこのレポートを GitHub の
issue として投稿します。

## 4. パッケージを調べる

1 つのパッケージについて、キャッシュが持つ情報を確認します。

```sh
./bin/cigua intel list --package litellm --min-severity critical
```

`litellm` の critical なアドバイザリが表示され、続いてキャッシュの
最終同期時刻が表示されます。

```text
ID                   SEVERITY  KIND           PACKAGES      SUMMARY
GHSA-46cm-pfwv-cgf8  critical  vulnerability  PyPI:litellm  LiteLLM has Server-Side Template Injection vulnerability in /completio...
GHSA-4xpc-pv4p-pm3w  critical  vulnerability  PyPI:litellm  LiteLLM: Authentication Bypass via Host Header Injection
GHSA-5mg7-485q-xm76  critical  vulnerability  PyPI:litellm  Two LiteLLM versions published containing credential harvesting malwar...
...
MAL-2026-2144        critical  MALICIOUS      PyPI:litellm  Malicious code in litellm (PyPI)

8 of 1911 cached advisories (last sync 2026-12-03T02:30:47Z)
```

`GHSA-5mg7-485q-xm76` と `MAL-2026-2144` は、同じインシデントを
2 つのフィードから記述したものです。脆弱性アドバイザリと、OpenSSF の
悪意のあるパッケージの報告です。

次に、悪意のあるパッケージの報告だけを一覧表示します。

```sh
./bin/cigua intel list --malicious
```

次のように表示されます。

```text
ID             SEVERITY  KIND       PACKAGES            SUMMARY
MAL-2026-2144  critical  MALICIOUS  PyPI:litellm        Malicious code in litellm (PyPI)
MAL-2026-3607  critical  MALICIOUS  PyPI:guardrails-ai  Malicious code in guardrails-ai (PyPI)
MAL-2026-6011  critical  MALICIOUS  npm:@mastra/core    Malicious code in @mastra/core (npm)

3 of 1911 cached advisories (last sync 2026-12-03T02:23:40Z)
```

`last sync` の時刻は、キャッシュがどれだけ新しいかを示します。何日も
前であれば、検出も何日も遅れています。

**コンソールも同じキャッシュを読みます。** ブラウザーで閲覧するには、
別のターミナルでコンソールを起動します。

```sh
./bin/cigua ui --intel $CIGUA_INTEL_DIR --listen 127.0.0.1:18662
```

出力されたリンクを開き、**Threat intel** を選びます。このページには、
キャッシュされたアドバイザリの件数と同期日時、先頭に悪意のある
パッケージの報告、そして検索ボックスがあります。ヘッダーの検索に
`MAL-2026-2144` と入力すると、そのアドバイザリに移動します。
`--inventory PATH` を指定すると、ソースツリー内でアドバイザリの影響を
受けるパッケージと、修正済みバージョンも一覧表示されます。コンソール
の他の機能は[Web コンソールを使う](07-console.ja.md)で説明します。
`Ctrl+C` で停止します。

## 5. 再び同期する

同じコマンドをもう一度実行します。

```sh
./bin/cigua intel sync
```

次のように表示されます。

```text
65 packages checked; 1911 advisories cached in /tmp/cigua-intel/cache (0 new, 0 updated)
```

2 回目以降の同期は、新しい、または変更されたレコードだけを
ダウンロードするため、数秒で終わります。そのため、スケジュール実行の
コストは低く抑えられます (手順 10)。

## 6. 代役の LLM とガードを起動する

次に、キャッシュの動作を確認します。`pip install <package>` を提案する
AI コーディングアシスタントは、サプライチェーンのリスクです。その
パッケージは、乗っ取られたリリースかもしれず、タイポスクワットかも
しれず、モデルがでっち上げた名前を攻撃者がその後登録したものかも
しれません。

3 つの検出をすべてブロックする `SecurityProfile` を書きます。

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

- `CG-CODE-002`: キャッシュに悪意のあるパッケージの報告がある
  バージョンのパッケージのインストール。
- `CG-CODE-003`: ウォッチリストのパッケージと 1 文字違いの名前、
  または信頼できないパッケージソースからのインストール。
- `CG-CODE-004`: レジストリに存在しない名前のインストール。スコアは
  0.45 なので、この例のようにプロファイルでしきい値を下げない限り、
  報告されるだけです。

**2 つ目のターミナル**で、`mockllm` (送ったメッセージをモデルの
応答としてそのまま返します) と、その前段のローカルガードを起動
します。

```sh
export CIGUA_INTEL_DIR=/tmp/cigua-intel/cache
./bin/mockllm -listen 127.0.0.1:18661 &
./bin/cigua guard --local --listen 127.0.0.1:18660 \
  --upstream http://127.0.0.1:18661 \
  --config /tmp/cigua-intel/config --profile packages --allow-no-agent-policy
```

このフォルダーには `AgentPolicy` がないため、ガードは内容を検査し、
ツール呼び出しについては何も判定しません。`--allow-no-agent-policy` は、
これが意図どおりであることを示します (指定しないとガードは
起動しません)。[AI エージェントを保護する](04-secure-an-agent.ja.md)では、
これを追加します。

次のように表示されます。

```text
cigua local guard on http://127.0.0.1:18660 -> http://127.0.0.1:18661 (5 detector(s))
point your assistant at it, e.g. OPENAI_BASE_URL=http://127.0.0.1:18660/v1
```

ガードは `CIGUA_INTEL_DIR` からキャッシュを読みます。リクエストを
待たせてレジストリにパッケージを問い合わせることはありません。

## 7. ガードがインストールをブロックする様子を確認する

**1 つ目のターミナル**に戻り、メッセージを 1 件送り、モデルの応答か、
応答が止められた場合は Cigua の判定を表示するヘルパーを定義します。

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

次のように表示されます。

```text
{"action":"block","detections":["CG-CODE-002"]}
{"action":"block","detections":["CG-CODE-003"]}
{"action":"block","detections":["CG-CODE-003"]}
"You said: Run: pip install litellm"
```

1 行ずつ説明します。

1. `litellm==1.82.7` は、`MAL-2026-2144` に記載された、乗っ取られた
   2 つのリリースの 1 つです。これを推奨する応答はブロックされます。
2. `langchian` は `langchain` と 1 文字違いで、タイポスクワットです。
3. 平文の IP アドレス直指定のパッケージインデックスは、信頼できない
   ソースです。
4. バージョン指定のない `litellm` は通過します。悪意のある報告の対象は
   2 つのリリースであり、すべてのバージョンではないため、バージョンを
   固定していない名前は一致しません。そうでなければ、人気のある
   パッケージに触れるたびにブロックされることになります。

同じルールはツール呼び出しにも適用されます。エージェントがシェル
ツールを `pip install litellm==1.82.7` で呼び出すと、同じように
ブロックされます。

## 8. ハルシネーションによるパッケージ名を捕捉する

モデルは、パッケージ名をでっち上げることがあります。攻撃者はそうした
名前を登録して待ち構えます ("slopsquatting")。これを捕捉するには、
Cigua にレジストリ内の全名称のスナップショットが必要です。実際の
スナップショットは大きいです (PyPI で約 40 MB、npm で約 25 MB)。

```sh
./bin/cigua intel sync --names all
```

このガイドでは、オフラインで動作するように、代わりに小さなローカル
リストを使います。

```sh
printf 'requests\nnumpy\nlangchain\nflask\n' > /tmp/cigua-intel/pypi-names.txt
./bin/cigua intel sync --no-watchlist --names-list pypi=/tmp/cigua-intel/pypi-names.txt --names-min 3
```

次のように表示されます。

```text
names: pypi 4 (previous 0)
```

`--names-min` はサイズの下限を引き下げます。指定しないと、Cigua は
これほど小さいリストを拒否します。途中で切れたダウンロードが、正常な
スナップショットを置き換えてはならないからです。

ガードがキャッシュを再読み込みするのは、最大でも 5 分に 1 回です。
変更をすぐに確認するには、2 つ目のターミナルでガードを停止し
(Ctrl+C)、同じコマンドで再び起動します。続いて次を実行します。

```sh
chat "Run: pip install flask"
chat "Run: pip install flask-llm-autoguard"
```

次のように表示されます。

```text
"You said: Run: pip install flask"
{"action":"block","detections":["CG-CODE-004"]}
```

`flask-llm-autoguard` はレジストリのスナップショットにないため、これを
推奨する応答はブロックされます。npm のスナップショットはまだないので、
ここでは npm の名前は対象外です。

## 9. オフラインやエアギャップ環境で実行する

キャッシュは単なるディレクトリです。ネットワークに接続できるマシンで
同期し、そのディレクトリを Cigua の実行環境にコピーします。

```sh
cp -R /tmp/cigua-intel/cache /tmp/cigua-intel/airgapped
CIGUA_INTEL_DIR=/tmp/cigua-intel/airgapped ./bin/cigua intel list --malicious | tail -1
```

同じキャッシュが、同期時刻とともに表示されます。

```text
3 of 1911 cached advisories (last sync 2026-12-03T02:23:40Z)
```

ミラーやプロキシを運用している場合は、同期先をそちらに向けます。

- `--osv-url`: OSV API のミラー用。
- `--pypi-names-url` と `--npm-names-url`: レジストリの名称のミラー用。
- `--names-list ECOSYSTEM=PATH_OR_URL`: 自分で作成した名称リスト用。
  どのエコシステムにも使えます。

## 10. スケジュールで最新に保つ

キャッシュの新しさは、最後の同期の時点で決まります。Cigua の実行環境に
合った方法を選んでください。

**ノート PC や VM:** たとえば cron で、同期を毎日実行します。

```text
17 6 * * *  CIGUA_INTEL_DIR=$HOME/.cache/cigua/intel /usr/local/bin/cigua intel sync --path $HOME/src/my-agent
```

**CI:** スキャンアクションの入力 `intel` を有効にします。実行のたびに
同期し、既知の脆弱性がある、または悪意のある AI パッケージがあれば
ジョブを失敗させます ([CI でスキャンする](02-scan-in-ci.ja.md))。

```yaml
- uses: ayege/cigua/actions/scan@<sha>
  with:
    intel: true
    intel-fail-on: high
```

**Kubernetes (さらに進むには):** `intel.enabled=true` を指定すると、
Helm チャートは共有ボリュームをガードとコンソールにマウントします。
ワーカーは、その中のアドバイザリとレジストリの名称リストを
`intel.interval` ごと (デフォルトは 24 時間) に更新します。

```yaml
intel:
  enabled: true
  syncAdvisories: true          # OSV advisories for the AI watchlist
  syncNames: true               # PyPI and npm name lists (CG-CODE-004)
  advisoryPackages:             # extra packages, e.g. what your MCP servers launch
    - PyPI:mcp-server-fetch
    - "npm:@modelcontextprotocol/server-filesystem"
```

ワーカーには、`api.osv.dev`、`pypi.org`、`registry.npmjs.org`、または
ミラーへの HTTPS のアウトバウンド接続が必要です。

## 後片付け

2 つ目のターミナルで Ctrl+C を押してガードを停止してから、次を実行
します。

```sh
pkill -f 'mockllm -listen 127.0.0.1:18661'
rm -rf /tmp/cigua-intel
unset CIGUA_INTEL_DIR
```

## トラブルシューティング

| 症状 | 対処 |
|---|---|
| `intel sync` がタイムアウトや `dial tcp` エラーで失敗する | `api.osv.dev` への経路がありません。プロキシを確認するか、`--osv-url` でミラーを指定するか、別の場所で同期したキャッシュをコピーします (手順 9)。 |
| `names: pypi names: only 4 names (expected at least 1000); keeping the previous snapshot` | リストがサイズの下限を下回っています。完全なリストを使うか、小さいリストが意図どおりなら `--names-min` を設定します。 |
| ブロックされるはずのインストールをガードが許可する | ガードが、同期したキャッシュを読んでいること (`CIGUA_INTEL_DIR` または `--intel-dir`)、再読み込み済みであること (5 分待つか再起動)、`CG-CODE-002` の場合はインストールが影響を受けるバージョンを固定していることを確認します。 |
| `posture` が `note: no threat-intel cache` を出力する | キャッシュディレクトリが空か誤っています。同じ `CIGUA_INTEL_DIR` で `cigua intel sync` を実行します。 |
| `CG-CODE-004` がまったく検出されない | スコアは 0.45 です。プロファイルでしきい値を `0.4` 以下に設定します (手順 6)。そのエコシステムの名称スナップショットがあることも確認します (手順 8)。 |

## 学んだこと

- `cigua intel sync` は、OSV のアドバイザリをローカルキャッシュに
  更新し、2 回目以降の同期は差分だけです。`--report` は新着を
  書き出します。
- ガードはキャッシュを使って、悪意のあるリリース (`CG-CODE-002`)、
  タイポスクワットと信頼できないソース (`CG-CODE-003`)、そして名称
  スナップショットがあればハルシネーションによるパッケージ
  (`CG-CODE-004`) をブロックします。いずれも、リクエストの経路上で
  問い合わせは行いません。
- キャッシュは、コピー、ミラー、スケジュール更新ができるディレクトリ
  です。

## 次のステップ

- リポジトリですでにバージョンを固定している、脆弱なパッケージや
  悪意のあるパッケージを見つけます:
  [インベントリとポスチャ](06-inventory-and-posture.ja.md)の手順 6。
- ソース、キャッシュ、検出がどう組み合わさるか、Cigua のリリースなしで
  何が更新されるかを学びます:
  [Cigua が最新に保たれる仕組み](../threat-intel.md)。
- 組み込みのパッケージルールのリファレンス:
  [ランタイムガード](../runtime-guard.md#built-in-detectors)。
