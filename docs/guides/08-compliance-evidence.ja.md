<!-- translated from docs/guides/08-compliance-evidence.md at 964debc799a5253c098e804ecc8b9774c7186d75 -->
# コンプライアンスのエビデンスを作成する

監査人やリスク管理チームは、何が AI システムを保護しているのか、
それをどうやって確認しているのかを尋ねます。このガイドでは、Cigua が
すでに記録しているもの (ポリシー、検出器のスコアカード、AI-BOM、
AI システム台帳、改ざんを検知できる監査ログ) を、EU AI Act 向けの
署名付きエビデンスレポートにまとめます。署名を確認し、制御に
ギャップがあると Cigua が CI ジョブを失敗させるようにし、システム
カードを書き、改ざんが検知される様子を確認します。

> **注:** Cigua のレポートは、**エビデンスと名指ししたギャップ**を
> 一覧にするものです。認証でも、監査意見でも、適合宣言でも
> ありません。資格を持つ評価者がエビデンスとその範囲をレビュー
> します。Cigua が "compliant" と述べることはありません。

> **ステータス:** プレビュー。ソースからビルドするもので、スキャナーと CIゲートからなる v0.1 には含まれません。
>
> **所要時間:** 15 分
>
> **必要なもの:** リポジトリのクローンと、一度実行した `make build`。ネットワーク、Docker、クラスターは不要
>
> **学べること:**
> - 署名付き OSCAL エビデンスレポートを作成して検証する方法
> - ギャップを解消し、ギャップで CI にゲートをかける方法
> - 監査ログが改ざんを検知する仕組み

すべてのコマンドはリポジトリのルートから実行します。出力先は 1 つの
作業用ディレクトリなので、シェルで一度だけ設定します。

```sh
export D=/tmp/cigua-evidence
mkdir -p $D
```

## 1. フレームワークを一覧表示する

```sh
./bin/cigua compliance frameworks
```

次のように表示されます。

```
owasp-llm-2025  OWASP Top 10 for LLM Applications                   2025                                                      10 controls
owasp-llm-2026  OWASP Top 10 for LLM Applications                   2026                                                      10 controls
owasp-agentic   OWASP Top 10 for Agentic Applications               2026                                                      8 controls
mitre-atlas     MITRE ATLAS                                         2026.11 (techniques referenced by the detection catalog)  27 controls
nist-ai-rmf     NIST AI Risk Management Framework                   AI RMF 1.0 (AI 100-1)                                     9 controls
nist-ai-600-1   NIST AI RMF Generative AI Profile                   NIST AI 600-1                                             5 controls
iso-42001       ISO/IEC 42001 AI management system (Annex A)        2023                                                      6 controls
eu-ai-act       EU Artificial Intelligence Act                      Regulation (EU) 2024/1689                                 11 controls
soc2            SOC 2 Trust Services Criteria (AI-relevant subset)  2017 (revised points of focus 2022)                       6 controls
```

最初の列は `--framework` に渡す ID です。`--controls` を追加すると、
すべての制御と、それぞれに対応する検出の数を確認できます。

```sh
./bin/cigua compliance frameworks --controls
```

```
owasp-llm-2025              OWASP Top 10 for LLM Applications                                                        2025                                                      10 controls
  owasp-llm-01              LLM01:2025 Prompt injection                                                              13 detection(s)
  owasp-llm-02              LLM02:2025 Sensitive information disclosure                                              10 detection(s)
...
```

## 2. 署名鍵を作成する

レポートと監査ログは、誰も気づかれずに編集できないように署名
されます。ECDSA P-256 の鍵ペアを作成します。

```sh
./bin/cigua keygen --out $D/signer
```

次のように表示されます。

```
wrote /tmp/cigua-evidence/signer.key (keep secret) and /tmp/cigua-evidence/signer.pub
```

`signer.key` は秘密にしてください。`signer.pub` はエビデンスを検証
する人に渡します。この鍵は cosign や Kyverno でも使えます。

## 3. 監査ログを開始する

記録の保持 (EU AI Act 第 12 条) には、誰が何をしたかのログが必要
です。本番環境では、ガードがすべての承認、グラント、隔離について
このログを書き込みます (`cigua-guard -audit-log`)。ここでは 2 件の
記録を手作業で追加し、それらを対象にチェックポイントに署名します。

```sh
./bin/cigua audit append --log $D/audit --actor alice --action approve --subject refund-42 --detail amount=500
./bin/cigua audit append --log $D/audit --actor bob --action quarantine --subject spiffe://acme.dev/ns/support/bot-7 --detail reason=exfil-attempt
./bin/cigua audit checkpoint --log $D/audit --key $D/signer.key
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

次のように表示されます。

```
appended entry 1 (a98e5eb6b0260677)
appended entry 2 (27be141152bc63c0)
signed checkpoint at entry 2 (27be141152bc63c0)
OK /tmp/cigua-evidence/audit: 2 entries, 1 signed checkpoint(s), signed up to entry 2
```

各エントリーは時刻を含むため、ハッシュは異なります。各エントリーは
直前のエントリーをハッシュするので、ログはチェーンになります。
チェックポイントはチェーンの先頭に署名します。

## 4. 最初のエビデンスレポートを作成する

手元のエビデンスを Cigua に指定し、EU AI Act を要求します。

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

次のように表示されます。

```
eu-ai-act: 3 evidence, 5 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

各入力が証明する内容は次のとおりです。

| フラグ | エビデンス |
|---|---|
| `--register` | AI システム台帳: システムごとの所有者、目的、リスク区分、承認、制御 |
| `--config` | SecurityProfile と AgentPolicy: 人による承認を含め、ガードが強制するルール |
| `--plugins` | デプロイメントが実行する検出器 |
| `--bench` | Bench スコアカード: それらの検出器がどの程度測定されているか |
| `--audit`、`--audit-key` | 手順 3 の検証済み監査ログ |
| `--key` | レポートに署名する |

出力ディレクトリには 3 つのファイルが含まれます。

| ファイル | 対象 |
|---|---|
| `assessment-results.json` | 機械向け: OSCAL 1.1.3。書き出す前に NIST のスキーマで確認済み |
| `assessment-results.intoto.json` | 検証者向け: OSCAL ファイルに対する DSSE 署名付きの in-toto ステートメント |
| `report.md` | 人向け: 同じ結果を表にしたもの |

`$D/eu-ai-act/report.md` を開きます。各制御は **evidence**、**gap**、
**not-applicable** のいずれかで、各ギャップは何が不足しているかを
正確に示します。

```
| eu-ai-act-art-9 | Art. 9 Risk management system | gap | posture: CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness [examples/compliance/register.yaml]; no redteam evidence |
| eu-ai-act-art-10 | Art. 10 Data and data governance | gap | no detection evidence for CG-DLP-003 |
| eu-ai-act-art-11 | Art. 11 Technical documentation | gap | no aibom evidence |
| eu-ai-act-art-12 | Art. 12 Record-keeping (automatic event logs) | evidence | 1 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | gap | no aibom evidence |
| eu-ai-act-art-14 | Art. 14 Human oversight | evidence | 2 evidence item(s) |
...
```

第 9 条のギャップは、実際の不足を意図的に残したものです。サンプルの
台帳は `support-bot` を高リスクとしていますが、その区分で必須の
`accuracy_robustness` 制御を省いています。このようなギャップは台帳や
デプロイメントで修正し、隠してはいけません。

## 5. AI-BOM でギャップを解消する

第 11 条と第 13 条には、AI コンポーネントのインベントリが必要です。
CycloneDX AI-BOM を書き出し、レポートに追加します。ここでは
サンプルのエージェントリポジトリを、あなたのシステムの代わりにします。

```sh
./bin/cigua bom --path examples/clean-agent-repo > $D/aibom.json
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

エビデンスのある制御が 2 つ増えます。

```
eu-ai-act: 5 evidence, 3 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

```
| eu-ai-act-art-11 | Art. 11 Technical documentation | evidence | 2 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | evidence | 2 evidence item(s) |
```

他の入力も同じように機能します。`--redteam` は
`cigua redteam run --out` のレポート
([レッドチーミングのガイド](05-red-team.ja.md)) を、`--signed-model` は
`cigua sign` で署名したモデルを受け取ります。

## 6. レポートを検証する

レポートを受け取った人は、あなたの公開鍵で確認します。

```sh
./bin/cigua compliance verify $D/eu-ai-act --key $D/signer.pub
```

次のように表示されます。

```
OK /tmp/cigua-evidence/eu-ai-act: signature, digest and OSCAL 1.1.3 schema verified (framework eu-ai-act: 5 evidence, 3 gap, 3 not applicable)
```

![ターミナル: エビデンスレポートが書き出され、署名、検証され、残る 3 件のギャップが一覧表示される](../assets/guides/08-report.png)

次に、誰かがギャップを合格に書き換えた場合を確認します。レポートの
コピーを編集します。

```sh
cp -r $D/eu-ai-act $D/tampered
sed -i.bak 's/"not-satisfied"/"satisfied"/' $D/tampered/assessment-results.json
./bin/cigua compliance verify $D/tampered --key $D/signer.pub
```

次のように表示されます。

```
FAIL /tmp/cigua-evidence/tampered: assessment-results.json was modified after signing (digest mismatch)
```

コマンドは終了コード 1 で終了します。

## 7. 制御にギャップがあれば CI ジョブを失敗させる

`--fail-on-gap` を追加すると、レポートがゲートになります。`-o` が
ない場合、Markdown のレポートは標準出力に出力されます。

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --fail-on-gap > $D/ci-report.md
echo "exit code: $?"
```

次のように表示されます。

```
exit code: 1
```

`$D/ci-report.md` は、免責事項と件数から始まります。

```
# Evidence report: EU Artificial Intelligence Act (Regulation (EU) 2024/1689)

> This report lists evidence collected by Cigua and the gaps it found. It is not a certification, an audit opinion or a statement of conformity with any framework or law. A qualified assessor must review the evidence and the scope.
...
| evidence | 5 |
| gap | 3 |
| not-applicable | 3 |
```

このファイルを CI の成果物として公開し、どのギャップがジョブを
失敗させたかをレビュー担当者が確認できるようにします。

## 8. システムカードを書く

システムカードは、1 つの AI システムを、所有、承認、利用する人向けに
説明するものです。台帳のシステムごとに 1 つ書き出します。

```sh
./bin/cigua compliance cards --register examples/compliance/register.yaml \
  --bom $D/aibom.json --bench bench/scorecards -o $D/cards
```

次のように表示されます。

```
2 system card(s) written to /tmp/cigua-evidence/cards
```

`$D/cards` には、`support-bot` と `code-review-agent` の Markdown と
JSON のカードがあります。各カードには、台帳のフィールド、AI-BOM の
コンポーネント、Bench の結果、レッドチームのキャンペーン、未解決の
ポスチャ検出結果、文書のギャップが含まれます。`support-bot.md` の
末尾は次のとおりです。

```
## Red teaming

No campaign.

## Open posture findings

- CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness

## Documentation gaps

- no red-team campaign
```

## 9. 改ざんされた監査記録を検知する

痕跡を隠そうとする人がするように、Alice の承認を 500 から 5000 に
変更します。

```sh
sed -i.bak 's/"amount":"500"/"amount":"5000"/' $D/audit/entries.jsonl
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

次のように表示されます。

```
FAIL /tmp/cigua-evidence/audit:
  - entry 1 was modified (hash mismatch)
```

`audit verify` は、挿入、並べ替え、削除されたエントリー、書き換え
られたチェーン、信頼していない鍵で署名されたチェックポイントも
検出します。

> **警告:** ローカルファイルでは、最後のチェックポイントより後に
> 追加されたエントリーは、痕跡なく切り落とせます。本番環境では、
> ログを S3 Object Lock に保存する (`--log s3://...`) か、
> 透明性ログにチェックポイントを固定してください (`--rekor`)。
> [監査ログ](../compliance.md#audit-log)を参照してください。

## 後片付け

```sh
rm -rf /tmp/cigua-evidence
```

## トラブルシューティング

| 症状 | 対処 |
|---|---|
| `cigua bom` で `flag provided but not defined: -o` | `bom` は標準出力に書き出します。リダイレクトしてください: `cigua bom --path DIR > aibom.json` |
| 第 12 条に `no audit evidence` と表示される | `--audit` と `--audit-key` の両方を指定します |
| 第 12 条に `audit log has N entries but no valid signed checkpoint` と表示される | 先にチェックポイントに署名します: `cigua audit checkpoint --log DIR --key signer.key`。署名のないログはエビデンスになりません |
| `compliance verify` が `digest mismatch` で失敗する | 署名後に OSCAL ファイルが変更されています。`--key` を指定してレポートを再作成します |
| `compliance verify` が署名の検証で失敗する | 誤った公開鍵を指定しています。署名した `.key` に対応する `.pub` を使います |
| 検出に関する制御がすべてギャップになる | `--plugins` にデプロイメントのプラグインファイルを、`--config` にプロファイルを指定します。プロファイルが無効にしている検出は数えません |

## 学んだこと

- Cigua のエビデンスレポートは、各制御をエビデンス、名指ししたギャップ、
  または適用されない理由に対応付けます。署名付きでスキーマに準拠した
  OSCAL であり、適合の主張ではありません。
- 実際のエビデンス (`--bom`、`--redteam`、完全な台帳) を追加して
  ギャップを解消します。`--fail-on-gap` はレポートを CIゲートに
  します。
- 監査ログとレポートは、どちらも公開鍵で改ざんを検知できます。

## 次のステップ

- 同じレポートと監査ログを Web コンソールで確認します:
  [Web コンソールを使う](07-console.ja.md)。
- ポスチャのエビデンスの元になる脅威データを最新に保ちます:
  [脅威インテリジェンスを最新に保つ](09-keep-threat-intel-current.ja.md)。
- リファレンス: [ガバナンス、リスク、コンプライアンス](../compliance.md)は、
  すべてのエビデンスの種類、台帳のフィールド、区分のルール、監査ログの
  保存を扱います。
- 設計: [ADR-0021](../adr/0021-oscal-compliance-evidence.md)。
