<!-- translated from docs/guides/08-compliance-evidence.md at 964debc799a5253c098e804ecc8b9774c7186d75 -->
# 生成合规证据

审计人员和风险团队会问：什么在保护您的 AI 系统，您又如何知道这一点。
本指南将 Cigua 已经记录的内容转化为一份针对 EU AI Act 的签名证据报告：
策略、检测器记分卡、AI-BOM、AI 系统登记册和防篡改审计日志。您将验证
签名、让 Cigua 在某个控制项存在缺口时使 CI 任务失败、编写系统卡，并观察
篡改如何被发现。

> **注意：** Cigua 报告列出**证据和具名缺口**。它不是认证、审计意见或
> 符合性声明。应由合格的评估人员审查这些证据及其范围。Cigua 从不宣称
> “合规”。

> **状态：** 预览。需从源码构建，不属于 v0.1；v0.1 只包含扫描器和
> CI 门禁。
>
> **用时：** 15 分钟
>
> **您需要：** 仓库的一个克隆，并运行过一次 `make build`。无需网络、
> Docker 或集群
>
> **您将学到：**
> - 如何写出并验证一份签名的 OSCAL 证据报告
> - 如何补齐缺口并按缺口为 CI 设置门禁
> - 审计日志如何检测篡改

所有命令都在仓库根目录下运行。它们写入同一个临时目录，因此在 shell 中
设置一次即可：

```sh
export D=/tmp/cigua-evidence
mkdir -p $D
```

## 1. 列出框架

```sh
./bin/cigua compliance frameworks
```

您应看到：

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

第一列是传给 `--framework` 的 ID。加上 `--controls` 可查看每个控制项以及
有多少检测为其服务：

```sh
./bin/cigua compliance frameworks --controls
```

```
owasp-llm-2025              OWASP Top 10 for LLM Applications                                                        2025                                                      10 controls
  owasp-llm-01              LLM01:2025 Prompt injection                                                              13 detection(s)
  owasp-llm-02              LLM02:2025 Sensitive information disclosure                                              10 detection(s)
...
```

## 2. 创建签名密钥

报告和审计日志都经过签名，因此任何人都无法在不被察觉的情况下修改它们。
创建一个 ECDSA P-256 密钥对：

```sh
./bin/cigua keygen --out $D/signer
```

您应看到：

```
wrote /tmp/cigua-evidence/signer.key (keep secret) and /tmp/cigua-evidence/signer.pub
```

请妥善保密 `signer.key`。将 `signer.pub` 交给验证您证据的人。该密钥也可
用于 cosign 和 Kyverno。

## 3. 开始一份审计日志

记录保存（EU AI Act Art. 12）需要一份记录谁做了什么的日志。在生产环境中，
guard 为每次审批、授权和隔离写入该日志（`cigua-guard -audit-log`）。这里
您手动添加两条记录，然后对它们签署一个检查点：

```sh
./bin/cigua audit append --log $D/audit --actor alice --action approve --subject refund-42 --detail amount=500
./bin/cigua audit append --log $D/audit --actor bob --action quarantine --subject spiffe://acme.dev/ns/support/bot-7 --detail reason=exfil-attempt
./bin/cigua audit checkpoint --log $D/audit --key $D/signer.key
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

您应看到：

```
appended entry 1 (a98e5eb6b0260677)
appended entry 2 (27be141152bc63c0)
signed checkpoint at entry 2 (27be141152bc63c0)
OK /tmp/cigua-evidence/audit: 2 entries, 1 signed checkpoint(s), signed up to entry 2
```

您的哈希值会不同，因为每个条目都包含其时间。每个条目都对前一个条目做
哈希，因此日志是一条链。检查点对链头签名。

## 4. 写出第一份证据报告

让 Cigua 指向您已有的证据，并要求生成 EU AI Act 报告：

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

您应看到：

```
eu-ai-act: 3 evidence, 5 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

每个输入证明什么：

| 标志 | 证据 |
|---|---|
| `--register` | 您的 AI 系统登记册：每个系统的负责人、用途、风险等级、审批和控制措施 |
| `--config` | SecurityProfile 和 AgentPolicy：guard 强制执行的规则，包括人工审批 |
| `--plugins` | 该部署运行哪些检测器 |
| `--bench` | Bench 记分卡：这些检测器被测量得有多好 |
| `--audit`、`--audit-key` | 第 3 步中经过校验的审计日志 |
| `--key` | 为报告签名 |

输出目录包含三个文件：

| 文件 | 面向 |
|---|---|
| `assessment-results.json` | 机器：OSCAL 1.1.3，写出前已按 NIST schema 校验 |
| `assessment-results.intoto.json` | 验证方：对 OSCAL 文件的 DSSE 签名 in-toto 声明 |
| `report.md` | 人员：以表格呈现的同样结果 |

打开 `$D/eu-ai-act/report.md`。每个控制项为 **evidence**、**gap** 或
**not-applicable**，每个缺口都准确说明缺少什么：

```
| eu-ai-act-art-9 | Art. 9 Risk management system | gap | posture: CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness [examples/compliance/register.yaml]; no redteam evidence |
| eu-ai-act-art-10 | Art. 10 Data and data governance | gap | no detection evidence for CG-DLP-003 |
| eu-ai-act-art-11 | Art. 11 Technical documentation | gap | no aibom evidence |
| eu-ai-act-art-12 | Art. 12 Record-keeping (automatic event logs) | evidence | 1 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | gap | no aibom evidence |
| eu-ai-act-art-14 | Art. 14 Human oversight | evidence | 2 evidence item(s) |
...
```

Art. 9 缺口是真实且有意安排的：示例登记册将 `support-bot` 标记为高风险，
却漏掉了该等级要求的 `accuracy_robustness` 控制项。应在登记册或部署中
修复这类缺口，绝不要掩盖它们。

## 5. 用 AI-BOM 补齐一个缺口

Art. 11 和 Art. 13 需要 AI 组件清单。写出 CycloneDX AI-BOM 并将其加入
报告。这里用示例智能体仓库代替您的系统：

```sh
./bin/cigua bom --path examples/clean-agent-repo > $D/aibom.json
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

您应看到有证据的控制项多了两个：

```
eu-ai-act: 5 evidence, 3 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

```
| eu-ai-act-art-11 | Art. 11 Technical documentation | evidence | 2 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | evidence | 2 evidence item(s) |
```

其他输入的用法相同：`--redteam` 接受一份 `cigua redteam run --out` 报告
（[红队测试指南](05-red-team.zh.md)），`--signed-model` 接受一个用
`cigua sign` 签名的模型。

## 6. 验证报告

收到报告的人用您的公钥检查它：

```sh
./bin/cigua compliance verify $D/eu-ai-act --key $D/signer.pub
```

您应看到：

```
OK /tmp/cigua-evidence/eu-ai-act: signature, digest and OSCAL 1.1.3 schema verified (framework eu-ai-act: 5 evidence, 3 gap, 3 not applicable)
```

![终端：证据报告已写出、签名并通过验证，列出剩余的三个缺口](../assets/guides/08-report.png)

现在看看如果有人把缺口改成通过会发生什么。修改报告的一个副本：

```sh
cp -r $D/eu-ai-act $D/tampered
sed -i.bak 's/"not-satisfied"/"satisfied"/' $D/tampered/assessment-results.json
./bin/cigua compliance verify $D/tampered --key $D/signer.pub
```

您应看到：

```
FAIL /tmp/cigua-evidence/tampered: assessment-results.json was modified after signing (digest mismatch)
```

该命令以退出码 1 结束。

## 7. 控制项有缺口时让 CI 任务失败

添加 `--fail-on-gap` 使报告成为门禁。不带 `-o` 时，Markdown 报告输出到
标准输出：

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --fail-on-gap > $D/ci-report.md
echo "exit code: $?"
```

您应看到：

```
exit code: 1
```

`$D/ci-report.md` 以免责声明和计数开头：

```
# Evidence report: EU Artificial Intelligence Act (Regulation (EU) 2024/1689)

> This report lists evidence collected by Cigua and the gaps it found. It is not a certification, an audit opinion or a statement of conformity with any framework or law. A qualified assessor must review the evidence and the scope.
...
| evidence | 5 |
| gap | 3 |
| not-applicable | 3 |
```

将该文件作为 CI 制品发布，让审查者看到是哪个缺口使任务失败。

## 8. 编写系统卡

系统卡向拥有、审批或使用某个 AI 系统的人描述该系统。为登记册中的每个
系统写一张：

```sh
./bin/cigua compliance cards --register examples/compliance/register.yaml \
  --bom $D/aibom.json --bench bench/scorecards -o $D/cards
```

您应看到：

```
2 system card(s) written to /tmp/cigua-evidence/cards
```

`$D/cards` 中为 `support-bot` 和 `code-review-agent` 各有一张 Markdown 卡
和一张 JSON 卡。每张卡包含登记册字段、AI-BOM 组件、Bench 结果、红队活动、
未解决的态势发现项和文档缺口。`support-bot.md` 的结尾：

```
## Red teaming

No campaign.

## Open posture findings

- CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness

## Documentation gaps

- no red-team campaign
```

## 9. 发现被篡改的审计记录

像掩盖踪迹的人可能做的那样，把 Alice 的审批金额从 500 改为 5000：

```sh
sed -i.bak 's/"amount":"500"/"amount":"5000"/' $D/audit/entries.jsonl
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

您应看到：

```
FAIL /tmp/cigua-evidence/audit:
  - entry 1 was modified (hash mismatch)
```

`audit verify` 还能发现插入、重排和删除的条目、被重写的链，以及由您不
信任的密钥签署的检查点。

> **警告：** 在本地文件中，最后一个检查点之后添加的条目可以被截掉而不留
> 痕迹。生产环境中，请将日志存储在 S3 Object Lock 上
> （`--log s3://...`），或将检查点锚定到透明日志中（`--rekor`）。参见
> [审计日志](../compliance.md#audit-log)。

## 清理

```sh
rm -rf /tmp/cigua-evidence
```

## 故障排查

| 现象 | 解决办法 |
|---|---|
| `cigua bom` 报 `flag provided but not defined: -o` | `bom` 写到标准输出。重定向即可：`cigua bom --path DIR > aibom.json` |
| Art. 12 显示 `no audit evidence` | 同时传入 `--audit` 和 `--audit-key` |
| Art. 12 显示 `audit log has N entries but no valid signed checkpoint` | 先签署检查点：`cigua audit checkpoint --log DIR --key signer.key`。未签名的日志不是证据 |
| `compliance verify` 以 `digest mismatch` 失败 | OSCAL 文件在签名后发生了变化。用 `--key` 重新写出报告 |
| `compliance verify` 签名验证失败 | 您传了错误的公钥。使用与签名所用 `.key` 匹配的 `.pub` |
| 每个检测类控制项都是缺口 | 用 `--plugins` 传入您部署的插件文件，用 `--config` 传入您的配置档。被配置档禁用的检测不计入 |

## 您学到了什么

- Cigua 证据报告将每个控制项映射到证据、具名缺口或不适用的理由。它是
  经过签名、符合 schema 的 OSCAL，而不是符合性声明。
- 您通过添加真实证据（`--bom`、`--redteam`、完整的登记册）来补齐缺口，
  `--fail-on-gap` 将报告变为 CI 门禁。
- 审计日志和报告都能借助您的公钥检测篡改。

## 后续步骤

- 在 Web 控制台中查看同样的报告和审计日志：
  [使用 Web 控制台](07-console.zh.md)。
- 让态势证据背后的威胁数据保持最新：
  [保持威胁情报最新](09-keep-threat-intel-current.zh.md)。
- 参考：[治理、风险与合规](../compliance.md)涵盖每种证据类型、登记册
  字段、等级规则和审计日志存储。
- 设计：[ADR-0021](../adr/0021-oscal-compliance-evidence.md)。
