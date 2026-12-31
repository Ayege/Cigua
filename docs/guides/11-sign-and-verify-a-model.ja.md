<!-- translated from docs/guides/11-sign-and-verify-a-model.md at 7f668b7d6d7c2c44cd54b393cf05856da650c602 -->
# モデルに署名して検証する

モデルファイルは、これから実行するコードです。学習からデプロイまでの
間に、誰かが重みファイルを差し替えたり、pickle を追加したり、設定を
編集したりした場合は、読み込む前に知りたいはずです。このガイドでは、
自分の鍵でモデルディレクトリに署名し、検証します。続いて、変更された
ファイル、追加されたファイル、削除されたファイル、他人の鍵で作られた
署名、偽造された署名を Cigua が検知する様子を確認します。いずれも
`CG-SC-003`、"Unsigned or unverified model" で失敗します。

> **ステータス:** プレビュー。ソースからビルドするもので、スキャナーと CIゲートからなる v0.1 には含まれません。
>
> **所要時間:** 10 分
>
> **必要なもの:** [始める前に](README.ja.md#before-you-start)に挙げたバイナリ
> (`make build` で十分)、`jq`、`python3`。ネットワーク、Docker、
> クラスターは不要。
>
> **学べること:**
> - `cigua sign` がモデルのすべてのファイルを署名付きマニフェストに
>   記録する仕組み。
> - `cigua verify` が署名とファイルを確認する方法と、各失敗の意味。
> - 鍵をローテーションする方法と、ファイルを意図的に署名の対象から
>   除外する方法。

すべてのコマンドはリポジトリのルートから実行します。出力先は 1 つの
作業用ディレクトリなので、シェルで一度だけ設定します。

```sh
export M=/tmp/cigua-model
mkdir -p $M/model
```

## 署名の仕組み

`cigua sign` は、
[OpenSSF model-signing](https://github.com/sigstore/model-transparency)
(OMS v1.0) のレイアウトに従います。モデルのすべてのファイルを
SHA-256 でハッシュし、名前とダイジェストの一覧を in-toto
ステートメントに書き込み、そのステートメントに ECDSA P-256 の鍵で
DSSE エンベロープとして署名します。subject のダイジェストは順序付きの
一覧全体を対象とするため、1 バイトの変更、ファイルの追加や欠落が
あれば値が変わります。

`cigua verify` はその逆を行います。信頼する公開鍵に対して
エンベロープを確認し、次にディスク上のファイルを再びハッシュして、
署名された一覧と比較します。どちらの確認も失敗する可能性があり、
いずれも `CG-SC-003` を報告します。

## 1. モデルを作成する

実際のモデルディレクトリの小さな代役を使います。設定、重みファイル、
トークナイザーです。

```sh
cat > $M/model/config.json <<'EOF'
{"model_type": "bert", "hidden_size": 768, "num_labels": 2}
EOF
printf 'fake weights for the guide\n' > $M/model/model.safetensors
cat > $M/model/tokenizer.json <<'EOF'
{"version": "1.0", "model": {"type": "WordPiece"}}
EOF
ls $M/model
```

次のように表示されます。

```text
config.json
model.safetensors
tokenizer.json
```

実際のモデルも、サイズや形式にかかわらず同じように扱えます。

## 2. 署名鍵を作成する

```sh
./bin/cigua keygen --out $M/signer
```

次のように表示されます。

```text
wrote /tmp/cigua-model/signer.key (keep secret) and /tmp/cigua-model/signer.pub
```

`signer.key` は秘密鍵です (ファイルモード 0600)。CI のシークレット
ストアや鍵管理サービスに保管してください。`signer.pub` は、検証する
全員に渡す公開鍵です。どちらも PEM ファイルで、cosign や Kyverno も
読み取れます。

## 3. モデルに署名する

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

次のように表示されます。

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

署名は、モデルの隣に `<path>.sig.json` として書き出されます。別の
場所に書き出すには `-o` を使います。`cigua sign` は、シンボリック
リンクを含むディレクトリを拒否します。リンクは、署名対象のツリーの
外のファイルを指せるためです。`.git` はスキップします。

## 4. 署名の中身を確認する

エンベロープのペイロードは、base64 でエンコードされた署名済みの
ステートメントです。デコードして、何に署名したかを確認します。

```sh
jq -r .payload $M/model.sig.json | base64 -d |
  jq '{subject, resources: [.predicate.resources[] | {name, digest}]}'
```

次のように表示されます。

```text
{
  "subject": [
    {
      "name": "model",
      "digest": {
        "sha256": "40bd70c718474a334f4b3875ff8f34a3e8f8c619b001cb221345120b4222f3ae"
      }
    }
  ],
  "resources": [
    {
      "name": "config.json",
      "digest": "679a93de747d7d6b7916882e2b045f78b96884f4bbff094a6fac5e1e5c388a2c"
    },
    {
      "name": "model.safetensors",
      "digest": "3f76e1eaab82f5bb93a3cc492f9005f5fcd7cdefb953ddc645c6f16a753989d9"
    },
    {
      "name": "tokenizer.json",
      "digest": "57e581c3649293a7eace115171ac0e4ea5fa44ca2d0eef5f6504cc5c9970ce18"
    }
  ]
}
```

すべてのファイルが、それぞれのダイジェストとともに列挙されます。
subject のダイジェストはその一覧のハッシュで、`cigua sign` が短縮
形式で出力した値です。

## 5. モデルを検証する

```sh
./bin/cigua verify $M/model --key $M/signer.pub
```

次のように表示されます。

```text
OK /tmp/cigua-model/model: signature and contents verified
```

これが、モデルを読み込んだりデプロイしたりする前に実行すべき確認
です。

## 6. ファイルを変更する

異なる挙動を望む攻撃者がするように、設定の値を 1 つ編集します。

```sh
cp $M/model/config.json $M/config.json.orig
sed -i.bak 's/"num_labels": 2/"num_labels": 3/' $M/model/config.json && rm $M/model/config.json.bak
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

次のように表示されます。

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: modified "config.json" (CG-SC-003)
exit 1
```

![ターミナル：署名済みモデルに対して cigua verify が OK を表示。config.json の値を 1 つ変更すると FAIL を表示し、変更されたファイルを CG-SC-003 とともに示して終了コード 1 で終了する](../assets/guides/11-verify.png)

メッセージは、署名されたリソースと異なる各ファイルの名前を、引用符
付きで、種類ごとに最大 8 件まで示します。元のファイルに戻すと、
モデルは再び検証に成功します。

```sh
cp $M/config.json.orig $M/model/config.json
./bin/cigua verify $M/model --key $M/signer.pub
```

```text
OK /tmp/cigua-model/model: signature and contents verified
```

## 7. ファイルを追加または削除する

新しいファイルも、変更されたファイルと同様に確実に検知します。モデル
ディレクトリに pickle を置き、確認してから取り除きます。

```sh
printf 'not really a pickle\n' > $M/model/extra.pkl
./bin/cigua verify $M/model --key $M/signer.pub
rm $M/model/extra.pkl
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: added "extra.pkl" (CG-SC-003)
```

次に、ファイルをディレクトリの外に移動し、確認してから戻します。

```sh
mv $M/model/tokenizer.json $M/tokenizer.json
./bin/cigua verify $M/model --key $M/signer.pub
mv $M/tokenizer.json $M/model/tokenizer.json
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: removed "tokenizer.json" (CG-SC-003)
```

名前は署名のリソースから取得します。リソースは署名の対象なので、署名の
検証に成功した後でのみ読み取ります。最終的な判定はマニフェストの
ダイジェストが行います。ファイルの一覧が一致しても、ダイジェストが
一致しなければ失敗します。

## 8. 別の鍵で再署名する

ファイルを変更できる攻撃者は、`cigua sign` も実行できます。重みを
差し替え、署名を自分の鍵で作ったものに置き換えます。

```sh
./bin/cigua keygen --out $M/attacker
printf 'poisoned weights\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/attacker.key -o $M/model.sig.json
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

次のように表示されます。

```text
wrote /tmp/cigua-model/attacker.key (keep secret) and /tmp/cigua-model/attacker.pub
signed /tmp/cigua-model/model (3 files, manifest sha256:35f4cf6ded26) -> /tmp/cigua-model/model.sig.json
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

署名そのものは有効ですが、攻撃者の鍵に対してのみです。検証では
`--key` で渡した鍵だけを信頼するため、差し替えは失敗します。そのため
公開鍵は、モデルの隣に置かれたものではなく、自分が管理するソースから
取得しなければなりません。

重みを元に戻し、自分の鍵で再び署名します。

```sh
printf 'fake weights for the guide\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/signer.key
```

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

## 9. 署名を偽造する

秘密鍵のない攻撃者にできるもう 1 つの手段は、署名済みのステートメント
を編集して、望むダイジェストを列挙させることです。ペイロード内の
ダイジェストを 1 つ変更し、古い署名のバイト列は残します。

```sh
python3 - $M/model.sig.json <<'EOF'
import base64, json, sys
path = sys.argv[1]
env = json.load(open(path))
st = json.loads(base64.b64decode(env["payload"]))
st["predicate"]["resources"][1]["digest"] = "0" * 64
env["payload"] = base64.b64encode(json.dumps(st).encode()).decode()
json.dump(env, open(path, "w"))
EOF
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

次のように表示されます。

```text
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

署名はペイロードを対象とするため、どんな編集も署名を壊します。続ける
には、モデルに署名し直します。

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

## 10. 鍵をローテーションする

`--key` は繰り返し指定できます。信頼する鍵のいずれかが一致すれば
署名の検証は成功するので、ローテーション中は古い鍵と新しい鍵の両方を
信頼します。

```sh
./bin/cigua keygen --out $M/signer-2026
./bin/cigua verify $M/model --key $M/signer-2026.pub --key $M/signer.pub
```

次のように表示されます。

```text
wrote /tmp/cigua-model/signer-2026.key (keep secret) and /tmp/cigua-model/signer-2026.pub
OK /tmp/cigua-model/model: signature and contents verified
```

新しいモデルには新しい鍵で署名し、デプロイ中のモデルに古い署名を持つ
ものがなくなったら、古い公開鍵を削除します。

## 11. 変更されうるファイルを除外する

モデルカードのように、署名後に変更されてもモデルの動作が変わらない
ファイルがあります。そうしたファイルは `--ignore` で除外します。
ファイル名かパターンを指定でき、繰り返し指定できます。

```sh
cat > $M/model/README.md <<'EOF'
# fraud-classifier
Fine-tuned BERT. Owner: ml-platform.
EOF
./bin/cigua sign $M/model --key $M/signer.key --ignore README.md
echo "Evaluation: F1 0.91 on the 2026-12 holdout." >> $M/model/README.md
./bin/cigua verify $M/model --key $M/signer.pub
```

次のように表示されます。

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
OK /tmp/cigua-model/model: signature and contents verified
```

除外リストは署名済みステートメントの一部なので、検証する人も攻撃者も
リストを広げることはできません。

```sh
jq -r .payload $M/model.sig.json | base64 -d | jq -c .predicate.serialization
```

```text
{"allow_symlinks":false,"hash_type":"sha256","ignore_paths":["README.md"],"method":"files"}
```

除外は最小限にしてください。除外したファイルは一切確認されないため、
モデルが読み込むものは決して除外しないでください。

## 12. CI とデプロイ前に使う

`cigua verify` は、パイプラインが判断に使える終了コードで終了します。

| 終了コード | 意味 |
|---|---|
| 0 | 信頼する鍵で署名の検証に成功し、すべてのファイルが一致した |
| 1 | `FAIL ... (CG-SC-003)`: 信頼できない、または壊れた署名、あるいは変更されたファイル |
| 2 | `--key` の指定漏れや署名ファイルが読み取れないなどの使い方の誤り |

```sh
./bin/cigua verify $M/model; echo "exit $?"
```

```text
usage: cigua verify MODEL_PATH --key signer.pub [--signature model.sig.json]
exit 2
```

したがって、デプロイのステップは 1 行で済みます。モデルをプッシュ
または読み込む前に `cigua verify MODEL --key signer.pub` を実行
します。署名は秘密鍵がある学習やリリースのジョブで行い、他のすべての
場所では公開鍵だけで検証します。

## さらに進むには

- **レジストリ内のモデル。** `cigua verify` は、レジストリの参照
  (`hf://`、`mlflow://`、`kfmr://`、`oci://`、または https の URL) も
  受け付けます。モデルは一時ディレクトリにダウンロードされ、
  ローカルのモデルと同じように確認されます。ローカルの
  `<path>.sig.json` はないため、署名ファイルは `--signature` で指定
  します。
  [モデルレジストリ](../integrations.md#model-registries)を参照してください。
- **Kubernetes でのアドミッション。** クラスターでは、モデルは通常
  modelcar イメージとして配布されます。`ScanPolicy` は Kyverno の
  `ImageValidatingPolicy` にレンダリングされ、Pod の起動前にイメージの
  cosign 署名とスキャンのアテステーションを確認します
  ([ADR-0005](../adr/0005-kyverno-imagevalidatingpolicy.md))。手順 2 の
  鍵ペアは、cosign が読める形式です。

## 後片付け

```sh
rm -rf /tmp/cigua-model
```

## トラブルシューティング

| 症状 | 対処 |
|---|---|
| `no signature verified against a trusted key` | 指定していない鍵で署名されたか、ペイロードが編集されています。`--key` が署名に使った鍵の公開鍵を指していることを確認します |
| `model contents do not match the signature: modified ...` (または `added`、`removed`) | 示されたファイルが署名後に変更、追加、削除されています。元に戻すか、自分の変更なら署名し直します |
| `symlink ... is not allowed in a signed model` | リンクをリンク先のファイルに置き換えるか、モデルディレクトリの外に移動します |
| `open .../model.sig.json: no such file or directory` | 署名がモデルの隣にありません。`--signature FILE` で指定します |
| `--signature is required for a registry reference` | レジストリのモデルにはローカルの署名パスがありません。署名ファイルを明示的に指定します |
| `base64: invalid option -- d` | 古い macOS では `base64 -D` を使います |

## 学んだこと

- `cigua sign` は、モデルのすべてのファイルをハッシュして OMS
  マニフェストに記録し、署名します。そのため、ファイルの変更、追加、
  削除があると検証に失敗します。
- `cigua verify` は、渡した鍵だけを信頼します。別の鍵で作られた署名や
  編集されたペイロードは、`CG-SC-003` として失敗します。
- 鍵のローテーションは `--key` の繰り返し指定で行います。`--ignore` は
  ファイルを署名の対象から除外し、その指定自体も署名されます。

## 次のステップ

- スキャンでプルリクエストにゲートをかけ、SARIF をアップロードします:
  [CI でリポジトリをスキャンする](02-scan-in-ci.ja.md)。
- エビデンスに署名し、改ざんを検知できる監査ログを保持します:
  [コンプライアンスのエビデンスを作成する](08-compliance-evidence.ja.md)。
- サプライチェーンが扱うその他の内容 (スキャン、アテステーション、
  アドミッション):
  [アーキテクチャ](../architecture.md)と[機能マップ](../feature-map.md)。
