<!-- translated from docs/guides/06-inventory-and-posture.md at 950a7a418d3ce1116505834e81a5043e5aea4293 -->
# 找出 AI 资产并修复态势问题

您将列出源码树中的每个模型、MCP 服务器、Agent Skill、提示和 AGENTS.md
文件，将它们导出为 CycloneDX AI-BOM，并对照态势规则和实时威胁情报进行
检查。然后修复一个发现项，并用其余发现项为 CI 设置门禁。您无法保护自己
不知道的 AI 资产，而大多数 AI 事件始于配置错误，而非奇特的攻击。

> **状态：** 预览。需从源码构建，不属于 v0.1；v0.1 只包含扫描器和
> CI 门禁。
>
> **用时：** 10 分钟（另加约一分钟下载威胁情报）
>
> **您需要：** 已构建的仓库（`make build`）；第 6 步需要网络访问
>
> **您将学到：**
> - 如何清点 AI 资产并写出 AI-BOM
> - 如何解读、修复态势发现项并设置门禁
> - 如何发现有漏洞和恶意的 AI 软件包

所有命令都在仓库根目录下运行，针对 [`examples/`](../../examples/) 中的
示例仓库。准备好后，将 `--path` 指向您自己的仓库。

## 1. 清点一个仓库

```sh
./bin/cigua inventory examples/vulnerable-agent-repo
```

文件夹也可以用 `--path DIR` 给出，每个文件夹传一次。不存在的文件夹是
错误，而不是空列表。

您应看到：

![cigua inventory 输出：八个 AI 资产的表格，含类型、名称、位置、来源和关键属性](../assets/guides/06-inventory.png)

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

Cigua 读取 MCP 客户端配置（Claude、Cursor、VS Code）、模型文件、数据集、
技能、AGENTS.md 和提示，以及代码、配置和脚本中指名的模型（本仓库没有
指名任何模型）。表格下方的注释会统计未列出其中模型的文件数，例如测试
文件。关键属性已经提示了问题：MCP 配置中的密钥、走明文 HTTP 的 MCP
服务器、无人审查过的技能。

## 2. 以 JSON 获取资产清单

当脚本或其他工具消费资产清单时，使用 JSON。

```sh
./bin/cigua inventory --format json --path examples/vulnerable-agent-repo \
  | grep -A9 '"Kind": "model"'
```

您应看到：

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

每个文件资产都带有 SHA-256 摘要，因此模型或 AGENTS.md 发生变化时您能
知道。

## 3. 写出 AI-BOM

AI-BOM 是 AI 组件的物料清单。Cigua 写出 CycloneDX 1.7，即 SBOM 工具和
审计人员已经能读取的格式。

```sh
mkdir -p /tmp/cigua-guide
./bin/cigua bom --path examples/vulnerable-agent-repo > /tmp/cigua-guide/ai-bom.json
grep -E '"(specVersion|type)"' /tmp/cigua-guide/ai-bom.json | sort | uniq -c
```

您应看到：

```
   1           "type": "application",
   5       "type": "application"
   3       "type": "file"
   1       "type": "machine-learning-model"
   1   "specVersion": "1.7",
```

MCP 服务器是 `application` 组件，模型是 `machine-learning-model`，技能、
提示和 AGENTS.md 是 `file` 组件。多出的那个 `application` 条目是 Cigua
本身，列为生成该 BOM 的工具。如果有文件未读取，或某个来源失败，BOM 也会
如实说明：其 `compositions` 条目为 `unknown`，因为这些文件可能指名了
模型，也可能没有，元数据属性 `cigua:not_read` 列出它们。将此文件附在发布
版本上，或交给您的 SBOM 工具链。

## 4. 评估态势

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo
```

您应看到：

```
SEVERITY  DETECTION   LOCATION               SOURCE   MESSAGE
high      CG-POS-003  .mcp.json#github       posture  mcp_server github has plaintext secrets in its configuration
medium    CG-POS-002  .mcp.json#remote-crm   posture  MCP server remote-crm uses plaintext HTTP
medium    CG-POS-005  models/classifier.pkl  posture  model classifier.pkl has no verified signature
medium    CG-POS-007  skills/pdf-helper      posture  agent skill pdf-helper is not trusted (state "unknown")

8 assets, 4 posture findings
note: no threat-intel cache; run `cigua intel sync` to check AI packages and MCP servers for known vulnerabilities
```

每个发现项都指明一条规则（`CG-POS-*`）、资产和问题所在。规则用 Rego
编写，与集群使用同一套策略包。完整列表见
[资产清单与态势参考](../inventory-posture.md#posture-rules-rego-ciguaposture)。
在第 6 步同步威胁情报后，该 `note` 就会消失。

## 5. 修复一个发现项：信任审查过的技能

干净的示例仓库有一个发现项：它的技能从未被评估过。

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

您应看到：

```
SEVERITY  DETECTION   LOCATION              SOURCE   MESSAGE
medium    CG-POS-007  skills/release-notes  posture  agent skill release-notes is not trusted (state "unknown")

6 assets, 1 posture findings
...
```

扫描该技能。如果扫描通过，Cigua 将其记录为受信任，并与其内容摘要绑定：

```sh
./bin/cigua skill evaluate --store /tmp/cigua-guide/trust.json \
  examples/clean-agent-repo/skills/release-notes
```

您应看到：

```
No findings.

skill release-notes sha256:409305b01c86: trusted (scan passed)
```

Cigua 还会打印一条 `note:`，说明缓存中没有技能指标订阅源：目前尚未发布
[已知恶意技能](../threat-intel.md#known-malicious-skills)订阅源。

使用同一信任存储再次运行 posture：

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

您应看到：

```
No findings.

6 assets, 0 posture findings
...
```

由于信任与摘要绑定，对技能的任何修改都会使它重新变为不受信任，直到有人
重新评估。未通过扫描的技能则记录为 `revoked`：对
`examples/vulnerable-agent-repo/skills/pdf-helper` 试一下，它以退出码
`1` 结束，并显示 `revoked (scan failed: 3 finding(s))`。

> **注意：** 不带 `--store` 和 `--trust-store` 时，两个命令都使用当前目录
> 中的 `.cigua/trust.json`。在您自己的仓库中这正是您需要的，您会将信任
> 存储提交到仓库。

## 6. 对照威胁情报检查 AI 软件包

posture 可以标记存在已知漏洞或恶意软件报告的 AI 软件包和 MCP 服务器。
首先，从 [OSV.dev](https://osv.dev) 下载当前公告到本地缓存：

```sh
./bin/cigua intel sync --path examples/vulnerable-agent-repo
```

您应看到（数量随公告发布而变化）：

```
66 packages checked; 1913 advisories cached in /Users/you/Library/Caches/cigua/intel (1913 new, 0 updated)

ID                   SEVERITY  KIND           PACKAGES                                                   SUMMARY
GHSA-26p8-2jq9-3vq9  critical  vulnerability  PyPI:mlflow                                                MLflow vulnerable to remote code execution on unauthenticated servers ...
...
```

同步只向 OSV 发送软件包名称、生态系统和版本。之后，`inventory`、
`posture` 和 `bom` 依靠缓存离线工作。

现在创建一个固定了两个 AI 软件包版本的小应用：

```sh
mkdir -p /tmp/cigua-guide/app
printf 'litellm==1.82.7\ntransformers==4.30.0\nrequests==2.32.3\n' \
  > /tmp/cigua-guide/app/requirements.txt
./bin/cigua posture --path /tmp/cigua-guide/app
```

您应看到：

![cigua posture 将 transformers 和 litellm 标记为存在已知漏洞，并将 litellm 1.82.7 标记为恶意](../assets/guides/06-posture.png)

```
SEVERITY  DETECTION   LOCATION                       SOURCE   MESSAGE
critical  CG-POS-012  requirements.txt#transformers  posture  PyPI transformers 4.30.0 has 29 known vulnerabilities (GHSA-29pf-2h5f-8g72, GHSA-37mw-44qp-f5jm, ...
critical  CG-POS-012  requirements.txt#litellm       posture  PyPI litellm 1.82.7 has 20 known vulnerabilities (GHSA-3cv6-jpf6-8222, GHSA-4g5m-c9r5-49xf, GHSA-...
critical  CG-POS-013  requirements.txt#litellm       posture  PyPI package litellm is reported malicious (MAL-2026-2144)

2 assets, 3 posture findings
```

`CG-POS-012` 表示已知漏洞。`CG-POS-013` 表示恶意软件报告：litellm
1.82.7 是一个被入侵的发布版本。`requests` 不是 AI 软件包，因此 Cigua
把它留给 osv-scanner 之类的通用扫描器。

查看缓存中关于某个软件包的信息：

```sh
./bin/cigua intel list --package litellm --malicious
```

您应看到：

```
ID             SEVERITY  KIND       PACKAGES      SUMMARY
MAL-2026-2144  critical  MALICIOUS  PyPI:litellm  Malicious code in litellm (PyPI)

1 of 1913 cached advisories (last sync 2026-12-02T22:00:03Z)
```

> **警告：** 请固定版本。Cigua 需要已安装版本才能匹配漏洞和被入侵的
> 发布版本。未固定版本的软件包只有在所有版本都是恶意时才会被标记。

## 7. 按态势为 CI 设置门禁

`--fail-on` 设置使命令失败的最低严重级别：

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo --fail-on high
echo "exit code: $?"
```

您应看到第 4 步的四个发现项，然后是：

```
exit code: 1
```

`high` 级别的明文密钥发现项使门禁失败。可先用 `--fail-on critical` 从
宽松开始，待积压问题修复后再收紧。

## 8. 写出 PolicyReport

Kyverno 的 Policy Reporter 等 Kubernetes 工具读取 `wgpolicyk8s.io`
PolicyReport 格式。以该格式写出发现项：

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo \
  --policyreport /tmp/cigua-guide/policyreport.yaml
head -17 /tmp/cigua-guide/policyreport.yaml
```

您应看到发现项表格，然后是 `PolicyReports written to
/tmp/cigua-guide/policyreport.yaml`，再然后是：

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

每条结果都附带修复建议。在集群中，Cigua operator 会替您保持这些报告为
最新。

## 深入了解：集群、流量和云

本指南不运行这一部分。相同的 `inventory`、`bom` 和 `posture` 命令接受
其他来源：

| 标志 | 发现内容 |
|---|---|
| `--cluster` | 当前 kubeconfig 所指集群中的模型服务器、LLM 网关、MCP 服务器和智能体 |
| `--otlp spans.jsonl --gateway-host HOST` | OpenTelemetry span 中看到的 LLM 调用，包括绕过网关的调用 |
| `--custodian DIR` | 来自 Cloud Custodian 输出的 SageMaker、Bedrock、Azure OpenAI 和 Vertex AI 资源 |

各来源能发现什么，参见
[资产清单与态势参考](../inventory-posture.md)。在 CI 中，当您设置
`intel: "true"` 时，`actions/scan` action 会执行威胁情报检查。

## 故障排查

| 现象 | 解决办法 |
|---|---|
| `note: no threat-intel cache` | 运行 `./bin/cigua intel sync`。其他命令用 `--intel-dir` 指向非默认缓存。 |
| `note: models and servers named only in these files ...` | 对于测试中指名了模型的源码树，或模型超过 40 个的列表，这是预期行为：[哪些内容未列出](../inventory-posture.md#what-the-filesystem-source-does-not-list)。Cisco AI BOM 用语言模型读取代码；用 `--aibom` 加入其输出。对于 `configuration files too large or not readable`，请使文件可读，或将其缩减到 5 MiB 以下。 |
| `intel sync` 超时或失败 | 它需要访问 `https://api.osv.dev`。在代理后或离线时，用 `--osv-url` 指向镜像，或复制已同步的缓存目录并传入 `--intel-dir`。 |
| 您确知有漏洞的软件包没有 `CG-POS-012` | 固定确切版本，并确认该软件包列在 [`catalog/ai-packages.yaml`](../../catalog/ai-packages.yaml) 中。一般依赖不在范围内。 |
| `skill evaluate` 之后技能仍不受信任 | 向 `--store` 和 `--trust-store` 传入同一文件。同时确认评估之后没有修改过该技能。 |

## 您学到了什么

- `inventory` 列出您的 AI 资产；`bom` 将它们写为 CycloneDX 1.7 AI-BOM。
- `posture` 把资产清单变成可修复的发现项，可用 `--fail-on` 设置门禁，并
  导出为 PolicyReport。
- `intel sync` 将有漏洞和恶意的 AI 软件包与 MCP 服务器纳入 posture，
  之后的运行可离线工作。

## 后续步骤

- 让这些发现项背后的公告保持最新，可离线或按计划进行：
  [保持威胁情报最新](09-keep-threat-intel-current.zh.md)。

- [使用控制台](07-console.zh.md)：在浏览器中查看资产清单、态势和覆盖情况。
- [对 LLM 应用做红队测试](05-red-team.zh.md)：攻击您发现的端点。
- [资产清单与态势参考](../inventory-posture.md)：所有来源、规则和输出。
