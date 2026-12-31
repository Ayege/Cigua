---
hide:
  - navigation
  - toc
---
<!-- translated from docs/index.md at f6c96bbac73da9d1f665e1eb9831e4a4bfa87124 -->

<div class="cg-hero" markdown>

![Cigua](assets/logo-animated.svg#only-light){ .cg-hero__logo }
![Cigua](assets/logo-animated-dark.svg#only-dark){ .cg-hero__logo }

# 汚染された AI ツールをマージ前に捕捉する

Cigua は、AI エージェント向けのオープンソースのサプライチェーンスキャナーです。
1 つのコマンドと 1 つの CIゲートが、エージェントのスキル、MCP 設定、モデル
ファイルを、インストールやデプロイの前に読み取ります。

[20 分で始める](guides/01-getting-started.ja.md){ .md-button .md-button--primary }
[結果を見る](scanner-results.ja.md){ .md-button }
[FAQ を読む](faq.ja.md){ .md-button }

<p class="cg-hero__facts">Apache-2.0 · 既定でオフライン · アカウント不要 · 検出結果は GitHub code scanning 向けの SARIF</p>

</div>

![examples/vulnerable-agent-repo に対する cigua ci: 22 件の検出結果と RESULT: FAIL](assets/scan.png){ .cg-shot }

<p class="cg-caption">実際の出力: <a href="https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo">examples/vulnerable-agent-repo</a> に対する <code>cigua ci</code>。</p>

!!! note "Pre-1.0：v0.1.0 は最初のリリースです"

    v0.1.0 はリリース済みです([インストール](install.ja.md))。内容はスキャナーと
    CIゲートです。ここにあるその他のものはすべて
    [プレビュー](#beyond-the-scanner-preview)です。プロジェクトのメンテナーは
    1 人で、外部のセキュリティ監査はまだ受けていません。完了していることは
    [ロードマップ](roadmap.md)に、完了していないことは
    [既知の課題](known-gaps.md)に記載しています。

## Cigua が確認するもの

エージェントは他者のファイルから組み立てられます。レビュアーはこれらをテキスト
として読みますが、エージェントは命令やコードとして扱います。

<div class="grid cards" markdown>

-   **モデルファイル**

    ---

    ファイルの読み込み時に実行されるコード: pickle の import、Keras の Lambda
    レイヤー、サンドボックスを脱出するチャットテンプレート。どのスキャナーも
    読めない形式は、黙って合格させるのではなく一覧に表示します。

-   **MCP 設定**

    ---

    ダウンロードしたものをシェルにパイプする、ホストのソケットを持つコンテナを
    起動するなど、必要以上のものを起動するサーバーと、汚染されたツール説明。

-   **エージェントスキルと `AGENTS.md`**

    ---

    悪意あるスクリプトと、通常のスキルが出さない指示: 鍵を読み取り、どこかに
    送り、それを口にしないこと。

-   **シークレット**

    ---

    これらのファイルに書き込まれたトークンと API キー。

</div>

Cigua は依存関係スキャナーではありません。パッケージの CVE は調べないため、
osv-scanner、Trivy、Grype を併用してください
([違い](faq.ja.md#how-is-it-different-from-osv-scanner-trivy-or-grype))。
既定ではスキャンはオフラインです。オプトインの `--judge claude` は、スキルの
テキストを Anthropic API に送信します
([送信される内容](guides/02-scan-in-ci.ja.md#an-opt-in-llm-judge-for-skills))。

## ご自身のプロジェクトをスキャンする

```sh
brew install Ayege/tap/cigua     # macOS or Linux
cd /path/to/your/project
cigua scan .
```

Homebrew がない場合は、[インストールのページ](install.ja.md)に署名済み
インストーラー、Docker、`go install`、ソースからのビルドの方法があります。

検出結果には、ルール、ファイル、行が示されます。

```text
critical  CG-SC-004  .mcp.json:12  MCP server "installer": launch command pipes a download into a shell
critical  CG-SC-001  model.pkl     pickle imports os.system: arbitrary code execution when loaded
```

終了コードは、ゲートに合格すると `0`、失敗すると `1`、Cigua が実行できなかった
場合は `2` です。

検出結果がない場合は、リポジトリをクローンして
[`examples/vulnerable-agent-repo`](https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo)
をスキャンし、問題がある場合の様子を確認してください。

次は [20 分のチュートリアル](guides/01-getting-started.ja.md)、その後
[CI で pull request をゲートする](guides/02-scan-in-ci.ja.md)に進んでください。

## 性能はどの程度か

Cigua は、チューニングに使っていないファイルで他のオープンソーススキャナーと
並べて採点しており、負けた結果も公開しています。以下は、同じファイルに対する
他の最良のスキャナーと並べた最新の結果です(2026-12-30 時点)。

| 問い | Cigua | 他の最良のスキャナー | |
|---|---|---|---|
| **モデルファイル** | | | |
| 検出した危険なモデルリポジトリ | 100%(28 件中 28 件) | 100%(modelscan) | 🟡 同等 |
| フラグを立てた安全なモデルファイル | 0.3%(3,263 件中 9 件) | 0.6%(modelscan、3,263 件中 19 件) | 🟡 同等 |
| **MCP サーバー** | | | |
| 検出した汚染されたツール説明 | 65%(78 件中 51 件) | 59%(Cisco mcp-scanner) | 🟡 同等 |
| フラグを立てた本物のサーバー | 0.3%(1,058 件中 3 件) | 2.9%(Cisco mcp-scanner) | 🟢 優位 |
| **エージェントスキル** | | | |
| 検出したベンチマークの悪意あるスキル † | 66%(1,620 件中 1,071 件) | 56%(agent-audit) | 🟢 優位 |
| そのうち指示のみで書かれたもの † | 50%(472 件中 237 件) | 11%(Cisco skill-scanner) | 🟢 優位 |
| 検出した実環境の悪意あるスキル、ホールドアウト半分 | 3.6%(28 件中 1 件) | 28.6%(Cisco skill-scanner、28 件中 8 件) | 🔴 劣位 |

† 修正ラウンド 4 のルールで測定しています。現行ルールは、そのホールドアウト
分割で採点していません。

!!! warning "スキルのチェックだけにはまだ頼らないでください"

    最新の凍結ルールは、ルールを書く元にしていない実環境の悪意あるスキル 28 件
    中 1 件を検出しました。公開している全 14 件の比較では、Cigua は 4 件で
    優位、5 件で同等、5 件で劣位です。

バージョン、設定、信頼区間を含むすべての実行は
[スキャナーの結果](scanner-results.ja.md)にあります。

## スキャナーの特徴

<div class="grid cards" markdown>

-   **エージェントを構成するすべてを 1 回のスキャンで**

    ---

    スキル、MCP 設定、モデルファイル、シークレットを、それぞれ別のツールでは
    なく、1 つのゲートを持つ 1 つのコマンドで扱います。

-   **コードだけでなく指示も読む**

    ---

    スキルは、スクリプトがなくても平易な文章で害を及ぼせます。Cigua はスキルの
    本文を読み、通常のスキルが出さない命令を探します。

-   **オフラインで、ルールは読める形**

    ---

    既定ではアカウントもアップロードもモデル呼び出しもありません。同じ入力には
    常に同じ答えが返り、検出結果にはルールが示されます。

-   **すでに検出結果があるリポジトリ向けのゲート**

    ---

    ベースライン、所有者と有効期限を持つ例外、`new-only` は、すべてベース
    ブランチから読み込まれるため、pull request が自分自身を承認することは
    できません([CI でスキャンする](guides/02-scan-in-ci.ja.md))。

</div>

## スキャナーの先へ(プレビュー)

リリースの対象はスキャナーと CIゲートです。リポジトリには LLM アプリケーションと
エージェント向けのプレビューもあります。動作してテストされており、ソースビルド
から実行しますが、リリース成果物ではありません。

![Cigua ガードがプロンプトインジェクションをブロックし、個人データを秘匿化し、問題のないトラフィックを通す様子](assets/guard.gif){ .cg-shot }

<p class="cg-caption">実際の出力: OWASP Coraza ルール、Presidio、Hugging Face の検出器を使い、LLM の前段に置いたガード。</p>

<div class="grid cards" markdown>

-   **LLM アプリケーション**

    ---

    LLM の前段にガードを置きます。コード変更は不要で、ベース URL を新しくする
    だけです。インジェクションとジェイルブレイクをブロックし、個人データを
    秘匿化し、データの持ち出しを止めます。

    [LLM アプリを保護する](guides/03-protect-an-llm-app.ja.md) ·
    [レッドチーミングする](guides/05-red-team.ja.md)

-   **エージェントと MCP ツール**

    ---

    エージェントが呼び出してよいツールを決めます。Cigua は、特権操作や外部送信を
    行う呼び出しの引数がどの信頼できないコンテンツに由来するかを示し、その
    呼び出しそのものを人の判断まで保留します。

    [エージェントを保護する](guides/04-secure-an-agent.ja.md) ·
    [保留するものとしないもの](runtime-guard.md#what-flow-control-covers-the-coverage-statement)

-   **インベントリとコンプライアンス**

    ---

    すべてのモデル、エージェント、MCP サーバーを棚卸しし、コンソールで承認を
    判断し、署名付きのコンプライアンスエビデンスを作成します。

    [インベントリとポスチャ](guides/06-inventory-and-posture.ja.md) ·
    [コンソール](guides/07-console.ja.md) ·
    [コンプライアンス](guides/08-compliance-evidence.ja.md)

-   **公開の場で測定する検出**

    ---

    すべての検出器はプラグインで、Cigua Bench が公開データセットで採点します。
    `cigua coverage` は、脅威ごとに、ルール、測定済みの検出器、あるいは何も
    カバーしていないのかを示します。

    [Cigua Bench](bench.md) ·
    [検出器プラグインを書く](guides/10-write-a-detector-plugin.md)

</div>

## お使いの環境で動く

| 場所 | 方法 | Kubernetes は必要か |
|---|---|---|
| お使いのノート PC | `cigua` CLI、pre-commit フック、AI コーディングアシスタント向けのローカルガード | 不要 |
| CI | `cigua ci` と GitHub Action: code scanning への SARIF、合否を判定するゲート | 不要 |
| LLM の前段(プレビュー) | リバースプロキシとしてのガード、またはコードから使う Scan API | 不要 |
| 本番環境(プレビュー) | Envoy Gateway 連携、アドミッション制御、Operator、コンソール(Helm) | 必要 |

Cigua は、実績のあるオープンソースプロジェクト(OWASP Coraza、Presidio、garak、
Envoy、OPA)をラップし、お使いのツールが読む標準(OCSF、SARIF、CycloneDX、
OpenTelemetry)に対応しています。

## 参加する

- **30 分で検出器プラグインを書く:**
  [プラグインガイド](guides/10-write-a-detector-plugin.md)。プラグイン 1 つで
  最初の貢献として完結します。
- [貢献の方法](https://github.com/Ayege/Cigua/blob/main/CONTRIBUTING.md)と
  [行動規範](https://github.com/Ayege/Cigua/blob/main/CODE_OF_CONDUCT.md)を
  お読みください。
- バグを見つけた、またはアイデアがある場合は、
  [Issue を作成してください](https://github.com/Ayege/Cigua/issues)。
- 脆弱性を見つけた場合は、
  [セキュリティポリシー](https://github.com/Ayege/Cigua/blob/main/SECURITY.md)の
  説明に従って非公開で報告してください。
