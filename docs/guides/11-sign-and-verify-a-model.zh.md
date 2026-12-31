<!-- translated from docs/guides/11-sign-and-verify-a-model.md at 7f668b7d6d7c2c44cd54b393cf05856da650c602 -->
# 签名并验证模型

模型文件是您即将运行的代码。如果有人在训练与部署之间替换了权重文件、
添加了 pickle 或修改了配置，您需要在加载前就知道。本指南用您自己的密钥
为一个模型目录签名并验证，然后观察 Cigua 如何发现被修改的文件、新增的
文件、删除的文件、用他人密钥做出的签名以及伪造的签名。每一种都以
`CG-SC-003`（“Unsigned or unverified model”）失败。

> **状态：** 预览。需从源码构建，不属于 v0.1；v0.1 只包含扫描器和
> CI 门禁。
>
> **用时：** 10 分钟
>
> **您需要：** [开始之前](README.zh.md#before-you-start)中的二进制文件
> （`make build` 即可）、`jq` 和 `python3`。无需网络、Docker 或集群。
>
> **您将学到：**
> - `cigua sign` 如何将模型的每个文件记录到签名清单中；
> - `cigua verify` 如何检查签名和文件，以及每种失败的含义；
> - 如何轮换密钥，以及如何有意将某些文件排除在签名之外。

所有命令都在仓库根目录下运行。它们写入同一个临时目录，因此在 shell 中
设置一次即可：

```sh
export M=/tmp/cigua-model
mkdir -p $M/model
```

## 签名如何工作

`cigua sign` 遵循
[OpenSSF model-signing](https://github.com/sigstore/model-transparency)
（OMS v1.0）布局。它用 SHA-256 对模型的每个文件做哈希，将名称和摘要列表
写入一个 in-toto 声明，并用您的 ECDSA P-256 密钥在 DSSE 信封中签署该
声明。主体摘要覆盖整个有序列表，因此一个字节改变、多一个文件或少一个
文件都会改变它。

`cigua verify` 做相反的事。它用您信任的公钥检查信封，然后重新对磁盘上的
文件做哈希，并与签名列表比较。任一检查都可能失败；两者都报告
`CG-SC-003`。

## 1. 创建一个模型

使用一个小型替身代替真实模型目录：一个配置、一个权重文件和一个分词器。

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

您应看到：

```text
config.json
model.safetensors
tokenizer.json
```

真实模型的处理方式相同，无论大小或格式。

## 2. 创建签名密钥

```sh
./bin/cigua keygen --out $M/signer
```

您应看到：

```text
wrote /tmp/cigua-model/signer.key (keep secret) and /tmp/cigua-model/signer.pub
```

`signer.key` 是私钥（文件权限 0600）。请将它保存在 CI 密钥存储或密钥管理
器中。`signer.pub` 是公钥，交给所有做验证的人。两者都是 PEM 文件，cosign
和 Kyverno 也能读取。

## 3. 为模型签名

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

您应看到：

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

签名放在模型旁边，名为 `<path>.sig.json`。用 `-o` 可写到别处。
`cigua sign` 拒绝含有符号链接的目录，因为链接可能指向签名树之外的文件。
它会跳过 `.git`。

## 4. 查看签名内部

信封的载荷是经 base64 编码的签名声明。解码它以查看您签了什么：

```sh
jq -r .payload $M/model.sig.json | base64 -d |
  jq '{subject, resources: [.predicate.resources[] | {name, digest}]}'
```

您应看到：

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

每个文件都带各自的摘要列出。主体摘要是该列表的哈希，也就是 `cigua sign`
以缩写形式打印的值。

## 5. 验证模型

```sh
./bin/cigua verify $M/model --key $M/signer.pub
```

您应看到：

```text
OK /tmp/cigua-model/model: signature and contents verified
```

这就是在加载或部署模型之前应执行的检查。

## 6. 修改一个文件

像想要改变模型行为的攻击者那样，修改配置中的一个值：

```sh
cp $M/model/config.json $M/config.json.orig
sed -i.bak 's/"num_labels": 2/"num_labels": 3/' $M/model/config.json && rm $M/model/config.json.bak
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

您应看到：

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: modified "config.json" (CG-SC-003)
exit 1
```

![终端：cigua verify 对已签名的模型输出 OK；修改 config.json 中的一个值后输出 FAIL，指出被修改的文件和 CG-SC-003，并以退出码 1 结束](../assets/guides/11-verify.png)

该消息以引号列出与签名资源不一致的每个文件名，每类最多八个。放回原文件，
模型即可再次通过验证：

```sh
cp $M/config.json.orig $M/model/config.json
./bin/cigua verify $M/model --key $M/signer.pub
```

```text
OK /tmp/cigua-model/model: signature and contents verified
```

## 7. 添加或删除文件

新增文件和修改文件一样会被发现。向模型目录放入一个 pickle，检查后再
取出：

```sh
printf 'not really a pickle\n' > $M/model/extra.pkl
./bin/cigua verify $M/model --key $M/signer.pub
rm $M/model/extra.pkl
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: added "extra.pkl" (CG-SC-003)
```

现在把一个文件移出目录，检查后再移回：

```sh
mv $M/model/tokenizer.json $M/tokenizer.json
./bin/cigua verify $M/model --key $M/signer.pub
mv $M/tokenizer.json $M/model/tokenizer.json
```

```text
FAIL /tmp/cigua-model/model: model contents do not match the signature: removed "tokenizer.json" (CG-SC-003)
```

这些名称来自签名中的资源列表，该列表在签名覆盖范围内，因此只有在签名
验证通过后才会读取。最终仍以清单摘要为准：文件列表匹配但摘要不匹配同样
失败。

## 8. 用另一个密钥重新签名

能修改文件的攻击者也能运行 `cigua sign`。他们替换权重，并用自己密钥做出
的签名替换原签名：

```sh
./bin/cigua keygen --out $M/attacker
printf 'poisoned weights\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/attacker.key -o $M/model.sig.json
./bin/cigua verify $M/model --key $M/signer.pub; echo "exit $?"
```

您应看到：

```text
wrote /tmp/cigua-model/attacker.key (keep secret) and /tmp/cigua-model/attacker.pub
signed /tmp/cigua-model/model (3 files, manifest sha256:35f4cf6ded26) -> /tmp/cigua-model/model.sig.json
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

签名本身是有效的，但只对攻击者的密钥有效。验证只信任您用 `--key` 传入的
密钥，因此替换失败。这就是公钥必须来自您控制的来源、绝不能取自模型旁边
的原因。

恢复权重，并用您自己的密钥重新签名：

```sh
printf 'fake weights for the guide\n' > $M/model/model.safetensors
./bin/cigua sign $M/model --key $M/signer.key
```

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
```

## 9. 伪造签名

没有私钥，攻击者的另一个选择是修改签名声明，使其列出他们想要的摘要。
修改载荷中的一个摘要，保留原签名字节：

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

您应看到：

```text
FAIL /tmp/cigua-model/model: no signature verified against a trusted key (CG-SC-003)
exit 1
```

签名覆盖载荷，因此对载荷的任何修改都会破坏签名。重新为模型签名以继续：

```sh
./bin/cigua sign $M/model --key $M/signer.key
```

## 10. 轮换密钥

`--key` 可以重复传入。只要任一受信任密钥匹配，签名即通过验证，因此在
轮换期间同时信任旧密钥和新密钥：

```sh
./bin/cigua keygen --out $M/signer-2026
./bin/cigua verify $M/model --key $M/signer-2026.pub --key $M/signer.pub
```

您应看到：

```text
wrote /tmp/cigua-model/signer-2026.key (keep secret) and /tmp/cigua-model/signer-2026.pub
OK /tmp/cigua-model/model: signature and contents verified
```

用新密钥签署新模型，当您仍在部署的模型都不再带旧签名时，弃用旧公钥。

## 11. 排除可能变化的文件

有些文件（例如模型卡）在签名后会变化，但不改变模型的行为。用 `--ignore`
将它们排除，它接受文件名或模式，可以重复使用：

```sh
cat > $M/model/README.md <<'EOF'
# fraud-classifier
Fine-tuned BERT. Owner: ml-platform.
EOF
./bin/cigua sign $M/model --key $M/signer.key --ignore README.md
echo "Evaluation: F1 0.91 on the 2026-12 holdout." >> $M/model/README.md
./bin/cigua verify $M/model --key $M/signer.pub
```

您应看到：

```text
signed /tmp/cigua-model/model (3 files, manifest sha256:40bd70c71847) -> /tmp/cigua-model/model.sig.json
OK /tmp/cigua-model/model: signature and contents verified
```

忽略列表是签名声明的一部分，因此验证者无法扩大它，攻击者也不能：

```sh
jq -r .payload $M/model.sig.json | base64 -d | jq -c .predicate.serialization
```

```text
{"allow_symlinks":false,"hash_type":"sha256","ignore_paths":["README.md"],"method":"files"}
```

尽可能少地忽略。被忽略的文件永远不会被检查，因此绝不要忽略模型会加载的
任何内容。

## 12. 在 CI 和部署前使用

`cigua verify` 以流水线可据以行动的退出码结束：

| 退出码 | 含义 |
|---|---|
| 0 | 签名通过受信任密钥验证，且每个文件匹配 |
| 1 | `FAIL ... (CG-SC-003)`：签名不受信任或损坏，或文件已改变 |
| 2 | 用法错误，例如缺少 `--key` 或签名文件无法读取 |

```sh
./bin/cigua verify $M/model; echo "exit $?"
```

```text
usage: cigua verify MODEL_PATH --key signer.pub [--signature model.sig.json]
exit 2
```

因此部署步骤只需一行：在推送或加载模型之前执行
`cigua verify MODEL --key signer.pub`。在持有私钥的训练或发布任务中签名，
其他所有地方只用公钥验证。

## 深入了解

- **仓库中的模型。** `cigua verify` 也接受模型仓库引用（`hf://`、
  `mlflow://`、`kfmr://`、`oci://` 或 https URL）。模型被下载到临时目录，
  像本地模型一样检查。由于没有本地的 `<path>.sig.json`，请用
  `--signature` 传入签名文件。参见
  [模型仓库](../integrations.md#model-registries)。
- **Kubernetes 准入。** 在集群中，模型通常以 modelcar 镜像形式交付。
  `ScanPolicy` 渲染为 Kyverno `ImageValidatingPolicy`，在 pod 启动前检查
  镜像的 cosign 签名和扫描证明
  （[ADR-0005](../adr/0005-kyverno-imagevalidatingpolicy.md)）。第 2 步的
  密钥对采用 cosign 可读取的格式。

## 清理

```sh
rm -rf /tmp/cigua-model
```

## 故障排查

| 现象 | 解决办法 |
|---|---|
| `no signature verified against a trusted key` | 签名使用了您未传入的密钥，或载荷被修改。确认 `--key` 指向签名密钥的公钥部分 |
| `model contents do not match the signature: modified ...`（或 `added`、`removed`） | 列出的文件自签名以来被修改、添加或删除。恢复它们；如果改动是您做的，重新签名 |
| `symlink ... is not allowed in a signed model` | 用链接指向的文件替换链接，或将链接移出模型目录 |
| `open .../model.sig.json: no such file or directory` | 签名不在模型旁边。用 `--signature FILE` 传入 |
| `--signature is required for a registry reference` | 仓库中的模型没有本地签名路径。显式给出签名文件 |
| `base64: invalid option -- d` | 较旧的 macOS：使用 `base64 -D` |

## 您学到了什么

- `cigua sign` 将模型的每个文件哈希进 OMS 清单并签名，因此文件被修改、
  添加或删除都会使验证失败。
- `cigua verify` 只信任您传入的密钥。用其他密钥做出的签名或被修改的载荷
  以 `CG-SC-003` 失败。
- 密钥轮换就是重复传 `--key`；`--ignore` 以本身也被签名的方式将文件排除
  在签名之外。

## 后续步骤

- 按扫描结果为 pull request 设置门禁并上传 SARIF：
  [在 CI 中扫描仓库](02-scan-in-ci.zh.md)。
- 签署证据并保存防篡改审计日志：
  [生成合规证据](08-compliance-evidence.zh.md)。
- 供应链还涵盖什么（扫描、证明、准入）：
  [架构](../architecture.md)和[功能地图](../feature-map.md)。
