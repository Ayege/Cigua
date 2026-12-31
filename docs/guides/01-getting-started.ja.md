<!-- translated from docs/guides/01-getting-started.md at 1a093ba99c4c2150948618cb531620942a6e5ad3 -->
# Cigua をはじめる

このチュートリアルでは、Cigua をインストールし、実行できることを確認し、小さな
エージェントリポジトリを 2 つスキャンし、検出結果を読んで修正し、ご自身の
リポジトリに Cigua をセットアップして、CI に追加します。サンプルリポジトリの
一方は問題だらけです(悪意あるモデルファイル、汚染された MCP ツール、漏えいした
API キー)。もう一方はクリーンです。

すべてお使いのマシンで実行します。Docker、Kubernetes、LLM の API キーは不要
です。このガイドのスキャンはネットワーク呼び出しを行いません。

> **ステータス:** v0.1(v0.1.0 としてリリースされたスキャナーと CIゲート)の一部です。
>
> **所要時間:** 20 分
>
> **必要なもの:** このリポジトリのクローン、Go 1.21 以降、`make`。モデルファイルのスキャンには Python 3.10 以降(`python3`)が必要です(pickle スキャナーは Python スクリプトです。標準の macOS の `python3` は 3.9 です)
>
> **学べること:**
> - Cigua をインストールし、`cigua doctor` でインストールを確認する方法
> - リポジトリをスキャンし、検出結果を読んで修正する方法
> - 合否ゲートが終了コードを決める仕組み
> - `cigua init` でリポジトリと GitHub Actions に Cigua を追加する方法
> - リポジトリにすでにある検出結果を受け入れる方法

## 1. Cigua をインストールする

このガイドはクローン内のサンプルリポジトリをスキャンするため、そのクローンから
Cigua をビルドします。v0.1.0 リリースはクローンなしでインストールできます(下の
一覧)。リポジトリのルートで実行します。

```sh
make build
./bin/cigua version
```

Go 1.21 以降(`go.mod` が固定している Go 1.27 ツールチェーンを取得します)と
`make` が必要です。

バージョンと、バイナリをビルドしたコミットが表示されるはずです(git の
チェックアウト外でビルドしたバイナリは、バージョンのみを表示します)。

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` は、`cigua` と組み込みスキャナーを `bin/` に出力します。お使いの
Go が古い場合は、Go ツールチェーンが固定された Go バージョンを取得します。

<details markdown="1">
<summary>v0.1.0 リリースをインストールする</summary>

いずれの方法でも、両方のリファレンススキャナーを備えた同じ `cigua` が入ります。
これらの方法でインストールした場合は、このガイドで `./bin/cigua` となっている
箇所で `cigua` を使ってください。

| インストール方法 | コマンド | 必要なもの |
|---|---|---|
| インストーラー(Linux、macOS) | リリースタグからダウンロードした後、`CIGUA_VERSION=0.1.0 sh install-cigua.sh` | `curl`、`cosign` |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.0 scan .` | Docker |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.0` | Go 1.21 以降(`go.mod` が固定している Go 1.27 ツールチェーンを取得します)、Python 3.10 以降 |
| Homebrew | `brew install Ayege/tap/cigua` | Homebrew |

正確なインストーラーのコマンドは
[README](../../README.ja.md#start-here-scan-a-repository) にあります。
インストーラーは、ダウンロードしたものがリリースワークフローが署名した
チェックサムと一致しなければ、何もインストールしません。Docker イメージは
ユーザー 65532 として動作します。Linux では、マウントしたフォルダーに
`cigua.sarif` を書き込む `cigua ci` のために、`docker run` に自分のユーザーを
指定してください(`--user "$(id -u):$(id -g)"`)。

</details>

## 2. Cigua が実行できることを確認する

```sh
./bin/cigua doctor
```

`cigua doctor` は、各スキャナーを空のフォルダーに対して実行し、プロファイルを
読み込み、`cigua ci` が書き出すファイルの書き込みを試します。ネットワーク呼び
出しは行わず、作成したものは削除します。`go install` で入れた `cigua` は、最初の
スキャンと同様に、組み込みの pickle スキャナーをキャッシュフォルダーに書き出し
ます(ADR-0078)。正常なマシンでは次のようになります(パスやバージョンは異なり
ます。`go install` で入れた `cigua` は横にスキャナーファイルを持たず、
`built into cigua` と表示します)。

```text
ok    version        cigua 0.0.0-dev (go1.27.5, linux/amd64, commit 1a2b3c4d5e6f)
ok    agent-config   /home/you/Cigua/bin/cigua-agent-config-scanner
ok    pickle         /home/you/Cigua/bin/cigua-pickle-scanner, Python 3.13.1
ok    profile        built-in default loads (profile default, fail on high)
ok    output         can write cigua.sarif in /home/you/Cigua
ok    network        not needed: a scan reads files and calls no service

All checks passed. Next: cigua scan .
```

問題がある場合は、その行に `FAIL` と表示され、次の行に直し方が示されます。
たとえば `python3` がない場合は次のとおりです(3.10 より古い `python3` では
`python3 is Python 3.9.6` と同じ修正方法が表示されます)。

```text
FAIL  pickle         /home/you/Cigua/bin/cigua-pickle-scanner: python3 not found
      fix: install Python 3.10 or later (Debian 12 or Ubuntu 22.04 and later: apt install python3; macOS: brew install python; ...)
```

修正が必要なものがなければ終了コードは `0`、それ以外は `1` です。

## 3. 脆弱なリポジトリをスキャンする

[`examples/vulnerable-agent-repo`](../../examples/vulnerable-agent-repo) は、
典型的な AI エージェントのプロジェクトのようなもので、MCP クライアント設定、
MCP ツールマニフェスト、Agent Skill、`AGENTS.md`、システムプロンプト、モデル
ファイルがあります。それぞれに問題が潜んでいます。スキャンします。

```sh
./bin/cigua scan examples/vulnerable-agent-repo
```

深刻度順に並んだ 22 件の検出結果と、失敗したゲートが表示されるはずです。

![cigua scan のターミナル出力: critical から low まで 22 件の検出結果の表と、8 件の理由を示す "Gate FAILED (profile default, fail on high)"](../assets/guides/01-scan.png)

各行が 1 件の検出結果です。

| 列 | 意味 |
|---|---|
| `SEVERITY` | `critical`、`high`、`medium`、`low` のいずれか |
| `DETECTION` | `CG-SC-001` のような検出 ID。Cigua のすべての面(CLI、CI、ランタイムガード、コンソール)で同じ ID を使う |
| `LOCATION` | ファイルと行 |
| `SOURCE` | 検出したスキャナー: モデルファイルは `pickle`、MCP 設定、スキル、`AGENTS.md`、プロンプトは `agent-config` |
| `MESSAGE` | 何が問題かの平易な説明 |

たとえば次の行は、モデルファイルが読み込まれた瞬間にシェルコマンドを実行する
ことを示しています。

```text
critical  CG-SC-001  examples/vulnerable-agent-repo/models/classifier.pkl  pickle  pickle imports os.system: arbitrary code execution when loaded
```

## 4. 検出 ID を調べる

検出 ID は 1 つのカタログに由来します。スキャンで出た 2 つの critical の ID を
調べます。

```sh
./bin/cigua catalog | grep -E 'CG-SC-001|CG-SC-008'
```

次のように表示されるはずです。

```text
CG-SC-001   critical  supply_chain     Unsafe deserialization in model file  [LLM03:2025 LLM04:2025 LLM04:2026 LLM05:2026 ASI04 AML.T0011.000 AML.T0010 AML.T0148]
CG-SC-008   critical  supply_chain     MCP tool poisoning (instructions hidden in tool metadata)  [LLM01:2025 LLM01:2026 ASI04 AML.T0110.000]
```

角括弧内は、各検出を公開フレームワークに対応付けたものです。

- `LLM01:2025`: OWASP Top 10 for LLM Applications 2025。既存のレポート向けに
  残している
- `LLM01:2026`: OWASP Top 10 for LLM Applications 2026 の同じリスク
- `ASI04`: OWASP Top 10 for Agentic Applications
- `AML.T0110.000`: MITRE ATLAS の手法(AI Agent Tool Poisoning:
  Definition and Instructions)

セキュリティチームに検出結果を報告するときや、管理策に対応付けるときは、これら
の ID を使ってください。全 77 個の ID を一覧表示するには、`grep` を付けずに
`./bin/cigua catalog` を実行します。

## 5. ゲートを理解する

スキャンの終了コードを確認します。

```sh
./bin/cigua scan examples/vulnerable-agent-repo > /dev/null 2>&1; echo "exit code: $?"
```

次のように表示されるはずです。

```text
exit code: 1
```

理由はスキャンの最後の行に示されます。

```text
Gate FAILED (profile default, fail on high):
  - critical CG-SC-001 at examples/vulnerable-agent-repo/models/classifier.pkl (pickle)
  ...
```

*ゲート* は、スキャンが合格かどうかを決めます。既定の `SecurityProfile` は、
深刻度が `high` 以上の検出結果があれば失敗します。medium と low の検出結果は
報告されますが、スキャンは失敗しません。このしきい値は
[リポジトリをスキャンして CI をゲートする](02-scan-in-ci.ja.md)で変更します。

終了コードは、すべてのスキャンコマンドで共通です。

| 終了コード | 意味 |
|---|---|
| `0` | ゲートに合格した |
| `1` | ゲートが失敗した |
| `2` | Cigua が実行できなかった(誤ったパス、誤ったプロファイル)。失敗するスキャナーは `2` にならない: スキャンされていないファイルはクリーンではないため、ゲートは失敗(`1`)し、そのスキャナー名を示す |

## 6. クリーンなリポジトリをスキャンする

[`examples/clean-agent-repo`](../../examples/clean-agent-repo) には、同じ種類の
ファイルが安全に書かれています。スキャンします。

```sh
./bin/cigua scan examples/clean-agent-repo; echo "exit code: $?"
```

次のように表示されるはずです。

```text
No findings.
note: there is no skill indicator feed in the cache: skills were checked by the rules alone, not against known malicious skills (docs/threat-intel.md)
exit code: 0
```

この note は正常で、結果は変わりません。
[既知の悪意あるスキル](../threat-intel.md#known-malicious-skills)のフィードは
まだ公開されていません。Cigua はこれをスキャンごとに 1 回、stderr に出力し、
`--no-indicators` で無効にできます。

## 7. ご自身のプロジェクトの検出結果を読んで修正する

次に、ご自身のリポジトリに Cigua を向けます。

```sh
./bin/cigua scan /path/to/your/project
```

よくある最初の検出結果は、トークンを保持し、バージョン指定なしでサーバーを起動
する MCP 設定です。どのようなものか見るために、作成してみます。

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

次のように表示されるはずです。

```text
SEVERITY  DETECTION  LOCATION                     SOURCE        MESSAGE
high      CG-SC-005  /tmp/my-project/.mcp.json:6  agent-config  plaintext GitHub token
medium    CG-SC-010  /tmp/my-project/.mcp.json:3  agent-config  MCP server "github": package @modelcontextprotocol/server-github is not pinned to a version (supp...

Gate FAILED (profile default, fail on high):
  - high CG-SC-005 at /tmp/my-project/.mcp.json (agent-config)
```

問題は 2 つあります。

- `CG-SC-005`: リポジトリを読める人は誰でもトークンを使えます。
- `CG-SC-010`: `npx -y` は、その日の最新バージョンのサーバーを実行します。
  そのパッケージが乗っ取られると、アシスタントは乗っ取られたコードを実行
  します。

両方を修正します。トークンは環境変数から読み、バージョンを固定します。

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

次のように表示されるはずです。

```text
No findings.
```

終わったらサンプルを削除します: `rm -rf /tmp/my-project`。

> **ヒント:** プロジェクトで Cigua が見逃したものや、誤った検出結果があれば、
> [Issue を作成してください](https://github.com/Ayege/Cigua/issues)。
> 見逃した攻撃と誤検知は Bench のテストケースになります。

## 8. リポジトリに Cigua をセットアップする

`cigua init` は、リポジトリに必要な 2 つのファイル、初期の `SecurityProfile` と
GitHub Actions ワークフローを書き出します。スキャンしたいリポジトリの最上位で
実行します。まず、何が書き出されるかを確認します。

```sh
cd /path/to/your/project
cigua init --dry-run
```

プロファイル `.cigua/profile.yaml`(`default` サンプルプロファイルで、`high` で
ゲートが失敗します。`medium` や、どのスキャナーも読めなかったモデルファイルでも
失敗させるには `--profile strict` を使います)と、ワークフロー
`.github/workflows/cigua.yml` が表示されるはずです。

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

ジョブは `contents: read` と `security-events: write`(code scanning への検出
結果のアップロード用)を要求し、トークンを保持せずにチェックアウトし、両方の
Action をコミット全体に固定します。Cigua のリリースビルドは自身のリリース
コミットを指定します。別のものを指定するには
`--action-ref <40-character SHA>` を渡します。タグは移動できるため、タグや短い
SHA は拒否されます。次にファイルを書き出します。

```sh
cigua init
```

`cigua init` はファイルを上書きしません。既存のファイルは `kept` と報告され、
`--force` で置き換えます。何かを書き込む前にすべてのフォルダーを確認し、
`.github` や `.cigua` がリポジトリ外へのリンクであるか、フォルダーでない場合は
何も書き込みません。書き出したものと次のコマンドを表示します。

```text
wrote .cigua/profile.yaml
wrote .github/workflows/cigua.yml

Next: cigua scan --profile .cigua/profile.yaml .
```

`cigua scan .` だけでは組み込みの既定プロファイルが使われ、これは同じ内容の
ファイルです。自分のプロファイルを使うには `--profile` を指定します。Action は
`.cigua/profile.yaml` を読みます。ここから先は
[リポジトリをスキャンして CI をゲートする](02-scan-in-ci.ja.md)で扱います。

## 9. リポジトリにすでにある検出結果を受け入れる

1 年間運用してきたリポジトリには、すでに検出結果があります。そのすべてで失敗
するゲートは無効化されてしまいます。`cigua baseline` は現時点の検出結果を
ファイルに書き出し、`cigua ci --baseline` は新しいものだけで失敗するように
なります。

```sh
./bin/cigua baseline examples/vulnerable-agent-repo -o /tmp/cigua-baseline.json
./bin/cigua ci examples/vulnerable-agent-repo --baseline /tmp/cigua-baseline.json --sarif ''
```

2 つ目のコマンドは次で終わります。

```text
RESULT: PASS
```

採用するには、ベースラインファイルをコミットします。所有者と有効期限を持つ
例外と、pull request が追加したものだけで失敗させるモードは、
[リポジトリをスキャンして CI をゲートする](02-scan-in-ci.ja.md#10-turn-the-gate-on-in-an-existing-repository)で
説明しています。

## 10. CI 版のスキャンを実行する

`cigua ci` は同じスキャンに加えて、CI ジョブに必要なものを出力します。プロ
ファイルを示すヘッダー、code scanning 向けの SARIF ファイル、明確な `RESULT`
行です。

```sh
./bin/cigua ci examples/clean-agent-repo --sarif /tmp/cigua.sarif
```

次のように表示されるはずです。

```text
Cigua 0.0.0-dev | profile default | plugins built-in | fail on high

No findings.
note: there is no skill indicator feed in the cache: skills were checked by the rules alone, not against known malicious skills (docs/threat-intel.md)

RESULT: PASS
```

SARIF レポートは `/tmp/cigua.sarif` にあります。`--sarif` を指定しない場合、
`cigua ci` はカレントディレクトリに `cigua.sarif` を書き出します。GitHub
Actions では、`cigua init` が書き出したワークフロー(手順 8)が、すべての pull
request でこのスキャンを実行し、SARIF を code scanning にアップロードし、ゲートが
失敗するとチェックを失敗させます。

## 11. Cigua がカバーする範囲を確認する

何も見つけないスキャナーは、正しいものを探している場合にのみ安心できます。
`cigua coverage` はすべての検出 ID を一覧表示し、どのようにカバーされているかを
示します。

```sh
./bin/cigua coverage
```

最後の行が結果の要約です。

```text
3 deterministic, 10 covered, 10 below target, 27 not covered. Nothing is shown as protected without evidence (ADR-0018).
```

設定がなければ、多くの ID は `not-covered` です。その大部分は、プロンプト
インジェクションなどの実行時の脅威で、ランタイムガードとそのポリシーが必要
です。違いを見るには、`coverage` にサンプルのガード設定を指定します。

```sh
./bin/cigua coverage --config examples/guard/config --plugins examples/guard/plugins.yaml
```

![サンプルのガード設定を使った cigua coverage のターミナル出力: 検出 ID ごとに 1 行で状態が deterministic、covered、below-target、not-covered と表示され、要約は 7 deterministic、10 covered、12 below target、18 not covered](../assets/guides/01-coverage.png)

ここではそのファイルの 2 つのプラグインは何も実行されていないため、それらの
ID は configured only と表示されます。

```text
7 deterministic, 10 covered, 12 below target, 18 not covered. Nothing is shown as protected without evidence (ADR-0018).
3 more are configured only: a plugin that is not known to answer is no coverage (pass --probe to ask the Detector plugins).
```

各状態の意味は次のとおりです。

| 状態 | 意味 |
|---|---|
| `deterministic` | `AgentPolicy` などのルールが強制する。分類器に依存しない |
| `covered` | 検出器またはスキャナーが対応し、測定した目標を満たす |
| `below-target` | 検出器はあるが、未測定か目標に届かない。`NOTE` 列がどちらかを示す |
| `configured` | `--plugins` のプラグインは目標を満たすはずだが、応答することを示すものがない。`--probe` を指定すると各 Detector プラグインに問い合わせ、応答したものは `covered` と評価される |
| `not-covered` | この構成では何も対応していない |

最後の行は、構成そのものに関するポスチャの検出結果の数です。たとえば
`CG-POS-020` は、critical の検出が分類器のみに依存し、背後に決定的な制御が
ないことを意味します。

> **Note:** "Measured on internal suites only" は、Cigua がその検出器を外部
> データセットではなく、自前のシードデータでテストしたことを意味します。検出器
> の測定方法は [Cigua Bench](../bench.md) を参照してください。

## トラブルシューティング

| 症状 | 対処 |
|---|---|
| `make build` が `go: command not found` で失敗する | [go.dev/dl](https://go.dev/dl/) から Go 1.21 以降をインストールする |
| `stat <path>: no such file or directory` と終了コード `2` | リポジトリのルートからコマンドを実行するか、絶対パスを指定する |
| ゲートの理由に `scanner ... failed` の行がある | スキャナーが実行できなかったため、Cigua はゲートを失敗させる: スキャンされていないファイルはクリーンではない。`cigua doctor` を実行すると、スキャナー名と対処が示される。`python3` がない場合、行は `python3 not found: the pickle scanner ... needs it` となり、3.10 より古い `python3` では `python3 is Python 3.9.6: the pickle scanner ... needs Python 3.10 or later` となる。確認できなかったモデルファイルは `CG-SC-011` の検出結果として一覧に表示される |
| `cigua: command not found` | `./bin/cigua` を使うか、`bin/` を `PATH` に追加する: `export PATH="$PWD/bin:$PATH"`。インストーラーはインストール先のパス(`./.cigua/bin/cigua`)を表示する |
| `cigua init` があるファイルに `kept` と表示する | そのファイルは存在し、`init` は上書きしない。内容を確認するか、置き換えるには `cigua init --force` を実行する |

## 学んだこと

- `cigua scan` は、危険な MCP 設定、汚染されたツールやスキル、漏えいした鍵、
  悪意あるモデルファイルを見つけ、それぞれを検出 ID として報告します。
- `cigua doctor` はインストールを確認し、各問題の直し方を示します。
- `SecurityProfile` ゲートは検出結果を終了コードに変換します: `0` は合格、
  `1` は失敗、`2` は Cigua が実行できなかったことを示します。
- `cigua init` はゲートと GitHub Actions 向けにリポジトリをセットアップし、
  `cigua baseline` はすでにある検出結果を受け入れます。
- `cigua coverage` は、保護されているものとされていないものを、エビデンスと
  ともに示します。

## 次のステップ

| ガイド | 行うこと |
|---|---|
| [リポジトリをスキャンして CI をゲートする](02-scan-in-ci.ja.md) | ゲートを調整し、独自のルールを追加し、pre-commit と GitHub Actions で Cigua を実行する |
| [LLM アプリを保護する](03-protect-an-llm-app.ja.md) | ランタイムガードを LLM の前段に置く |
| [エージェントを保護する](04-secure-an-agent.ja.md) | エージェントが呼び出してよいツールを制御する |
| [アプリをレッドチーミングする](05-red-team.ja.md) | アプリを攻撃し、0–100 のリスクスコアを得る |
| [インベントリとポスチャ](06-inventory-and-posture.ja.md) | コードベース内の AI 資産を見つけ、そのポスチャを確認する |
| [コンソールを使う](07-console.ja.md) | Web コンソールを開く |
| [コンプライアンスのエビデンスを作成する](08-compliance-evidence.ja.md) | 署名付きエビデンスレポートを生成する |

リファレンス: [機能マップ](../feature-map.md) · [アーキテクチャ](../architecture.md)。
