<!-- translated from docs/guides/09-keep-threat-intel-current.md at 1de5291555a3fcd4f21cda730a4bfdbacf09b7aa -->
# 保持威胁情报最新

AI 软件包的新漏洞和被劫持的发布版本每周都在出现。Cigua 从本地威胁情报
缓存中了解它们，您用一条命令即可刷新缓存，无需升级 Cigua。本指南将填充
该缓存，阅读变化内容，并观察 guard 如何利用它阻止 AI 助手建议安装恶意
软件包、仿冒拼写包或不存在的软件包。最后让它离线运行并按计划运行。

关于缓存、来源和检测如何协同工作，请阅读
[Cigua 如何保持最新](../threat-intel.md)。

> **状态：** 预览。需从源码构建，不属于 v0.1；v0.1 只包含扫描器和
> CI 门禁。
>
> **用时：** 15 分钟
>
> **您需要：** [开始之前](README.zh.md#before-you-start)中的二进制文件、
> `curl`、`jq`，以及第 2 至 5 步访问 `api.osv.dev` 的网络。
>
> **您将学到：**
> - 如何刷新公告并阅读新增内容；
> - guard 如何利用缓存阻止安装恶意、仿冒拼写和幻觉出来的软件包；
> - 如何离线运行缓存并按计划保持最新。

您将使用两个终端。所有命令都在仓库根目录下运行。

![guard 阻止安装被劫持的 litellm 版本、一个仿冒拼写包和一个不存在的软件包，同时放行一个真实软件包](../assets/guides/09-guard.png)

<sub>来自第 7 步和第 8 步的真实输出。</sub>

## 1. 选择缓存目录

每个使用威胁情报的 Cigua 命令都读取同一目录：`sync`、`list`、`posture`、
`scan` 和两种 guard。默认是 `<your user cache dir>/cigua/intel`。设置
`CIGUA_INTEL_DIR` 可把它放到别处。本指南使用一个临时目录：

```sh
export CIGUA_INTEL_DIR=/tmp/cigua-intel/cache
mkdir -p /tmp/cigua-intel
```

在两个终端中都设置该变量，或改用 `--dir`（用于 `intel`）和
`--intel-dir`（用于其他命令）。

## 2. 同步公告

下载 Cigua 追踪的 AI 软件包的公告：

```sh
./bin/cigua intel sync --report /tmp/cigua-intel/report.md
```

您应看到一行摘要，然后是按严重程度从高到低排列的公告：

```text
65 packages checked; 1911 advisories cached in /tmp/cigua-intel/cache (1911 new, 0 updated)

ID                   SEVERITY  KIND           PACKAGES                                                   SUMMARY
GHSA-26p8-2jq9-3vq9  critical  vulnerability  PyPI:mlflow                                                MLflow vulnerable to remote code execution on unauthenticated servers ...
GHSA-2jxw-4hm4-6w87  critical  vulnerability  PyPI:llama-index                                           SQL injection in llama-index
GHSA-2qmj-7962-cjq8  critical  vulnerability  PyPI:langchain                                             langchain arbitrary code execution vulnerability
...
... 1886 more
```

首次同步大约需要一分钟。数量随新公告发布而增长，因此您的数字会不同。

发生了什么：

- Cigua 向 [OSV.dev](https://osv.dev) 查询了其 AI 监视列表
  （[`catalog/ai-packages.yaml`](../../catalog/ai-packages.yaml)）上的 65
  个软件包。OSV 汇集 GitHub 公告、PyPA、npm、CVE 和 OpenSSF 恶意软件包
  订阅源。
- 只发送了软件包名称和生态系统。您的代码和流量中的任何内容都不会离开您
  的机器。
- 结果写入缓存中的 `advisories.json`。其他所有命令离线读取该文件。

> **注意：** 加上 `--path <your repo>`，还可追踪您仓库固定的软件包和其
> 配置启动的 MCP 服务器，即使它们不在监视列表上。

## 3. 阅读新增内容

`--report` 将新增和变更的公告写成 Markdown。您可以把这个文件发到工单或
聊天频道：

```sh
head -5 /tmp/cigua-intel/report.md
```

您应看到：

```text
# Cigua threat intel: 2026-12-02

65 packages checked, 1911 advisories cached: **1911 new**, 0 updated.

## New
```

其下是一个表格，附每条公告在 osv.dev 上的链接。当有新内容时，Cigua 自身
的每日工作流会将该报告发布为 GitHub issue。

## 4. 查询软件包

查看缓存中关于某个软件包的信息：

```sh
./bin/cigua intel list --package litellm --min-severity critical
```

您应看到 `litellm` 的严重级别公告，然后是缓存的上次同步时间：

```text
ID                   SEVERITY  KIND           PACKAGES      SUMMARY
GHSA-46cm-pfwv-cgf8  critical  vulnerability  PyPI:litellm  LiteLLM has Server-Side Template Injection vulnerability in /completio...
GHSA-4xpc-pv4p-pm3w  critical  vulnerability  PyPI:litellm  LiteLLM: Authentication Bypass via Host Header Injection
GHSA-5mg7-485q-xm76  critical  vulnerability  PyPI:litellm  Two LiteLLM versions published containing credential harvesting malwar...
...
MAL-2026-2144        critical  MALICIOUS      PyPI:litellm  Malicious code in litellm (PyPI)

8 of 1911 cached advisories (last sync 2026-12-03T02:30:47Z)
```

`GHSA-5mg7-485q-xm76` 和 `MAL-2026-2144` 是两个订阅源对同一事件的描述：
一条漏洞公告和一份 OpenSSF 恶意软件包报告。

现在只列出恶意软件包报告：

```sh
./bin/cigua intel list --malicious
```

您应看到：

```text
ID             SEVERITY  KIND       PACKAGES            SUMMARY
MAL-2026-2144  critical  MALICIOUS  PyPI:litellm        Malicious code in litellm (PyPI)
MAL-2026-3607  critical  MALICIOUS  PyPI:guardrails-ai  Malicious code in guardrails-ai (PyPI)
MAL-2026-6011  critical  MALICIOUS  npm:@mastra/core    Malicious code in @mastra/core (npm)

3 of 1911 cached advisories (last sync 2026-12-03T02:23:40Z)
```

`last sync` 时间告诉您缓存有多新。如果它是几天前的，您的检测就落后了
几天。

**控制台读取同一缓存。** 要在浏览器中浏览它，请在另一个终端启动控制台：

```sh
./bin/cigua ui --intel $CIGUA_INTEL_DIR --listen 127.0.0.1:18662
```

打开它打印的链接，然后进入 **Threat intel**。该页面显示缓存了多少公告、
何时同步，恶意软件包报告排在最前，还有一个搜索框：在页眉搜索中输入
`MAL-2026-2144` 即可跳到该公告。带 `--inventory PATH` 时，页面还会列出
您源码树中受公告影响的软件包及修复版本。
[使用 Web 控制台](07-console.zh.md)介绍控制台的其余部分。按 `Ctrl+C` 停止
它。

## 5. 再次同步

再次运行同一命令：

```sh
./bin/cigua intel sync
```

您应看到：

```text
65 packages checked; 1911 advisories cached in /tmp/cigua-intel/cache (0 new, 0 updated)
```

之后的同步只下载新增或变更的记录，只需几秒。因此按计划运行的成本很低
（第 10 步）。

## 6. 启动替身 LLM 和 guard

现在看看缓存如何起作用。建议执行 `pip install <package>` 的 AI 编程助手
是一种供应链风险：该软件包可能是被劫持的发布版本、仿冒拼写包，或模型
杜撰、此后已被攻击者注册的名称。

编写一个阻止全部三种检测的 `SecurityProfile`：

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

- `CG-CODE-002`：安装缓存中有恶意软件包报告的软件包版本。
- `CG-CODE-003`：安装与监视列表软件包名称仅一处编辑之差的名称，或从不
  受信任的软件包源安装。
- `CG-CODE-004`：安装其软件仓库中不存在的名称。它的分数为 0.45，因此除非
  像本例这样在配置档中调低阈值，否则只做报告。

在**第二个终端**中启动 `mockllm`（它将您的消息原样作为模型回复返回）和
位于其前面的本地 guard：

```sh
export CIGUA_INTEL_DIR=/tmp/cigua-intel/cache
./bin/mockllm -listen 127.0.0.1:18661 &
./bin/cigua guard --local --listen 127.0.0.1:18660 \
  --upstream http://127.0.0.1:18661 \
  --config /tmp/cigua-intel/config --profile packages --allow-no-agent-policy
```

该文件夹中没有 `AgentPolicy`，因此 guard 只检查内容，不对任何工具调用
做决定；`--allow-no-agent-policy` 表示这是有意为之（不加它 guard 不会
启动）。[保护 AI 智能体](04-secure-an-agent.zh.md)会添加一个。

您应看到：

```text
cigua local guard on http://127.0.0.1:18660 -> http://127.0.0.1:18661 (5 detector(s))
point your assistant at it, e.g. OPENAI_BASE_URL=http://127.0.0.1:18660/v1
```

guard 从 `CIGUA_INTEL_DIR` 读取缓存。它绝不会在请求等待期间到软件仓库
查询软件包。

## 7. 观察 guard 阻止安装

回到**第一个终端**，定义一个辅助函数，发送一条消息并打印模型的回复；
当回复被拦下时，打印 Cigua 的判定：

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

您应看到：

```text
{"action":"block","detections":["CG-CODE-002"]}
{"action":"block","detections":["CG-CODE-003"]}
{"action":"block","detections":["CG-CODE-003"]}
"You said: Run: pip install litellm"
```

逐行说明：

1. `litellm==1.82.7` 是 `MAL-2026-2144` 中两个被劫持版本之一。推荐它的
   回复被阻止。
2. `langchian` 与 `langchain` 仅一处编辑之差，是仿冒拼写包。
3. 明文、裸 IP 地址上的软件包索引是不受信任的来源。
4. 不带版本的 `litellm` 通过。该恶意报告涵盖两个版本，而非所有版本，因此
   未固定版本的名称不匹配。否则每次提及热门软件包都会被阻止。

同样的规则也适用于工具调用：智能体用 shell 工具执行
`pip install litellm==1.82.7`，会以同样方式被阻止。

## 8. 捕获幻觉出来的软件包名称

模型有时会杜撰软件包名称。攻击者注册这些名称并守株待兔
（“slopsquatting”）。要捕获它们，Cigua 需要软件仓库中全部名称的快照。
真实快照很大（PyPI 约 40 MB，npm 约 25 MB）：

```sh
./bin/cigua intel sync --names all
```

本指南改用一个很小的本地列表，以便离线工作：

```sh
printf 'requests\nnumpy\nlangchain\nflask\n' > /tmp/cigua-intel/pypi-names.txt
./bin/cigua intel sync --no-watchlist --names-list pypi=/tmp/cigua-intel/pypi-names.txt --names-min 3
```

您应看到：

```text
names: pypi 4 (previous 0)
```

`--names-min` 降低大小下限。没有它，Cigua 会拒绝这么小的列表，因为被截断
的下载绝不能替换完好的快照。

guard 最多每 5 分钟重新读取一次缓存。要立即看到变化，在第二个终端停止
guard（Ctrl+C）并用相同命令重新启动。然后：

```sh
chat "Run: pip install flask"
chat "Run: pip install flask-llm-autoguard"
```

您应看到：

```text
"You said: Run: pip install flask"
{"action":"block","detections":["CG-CODE-004"]}
```

`flask-llm-autoguard` 不在软件仓库快照中，因此推荐它的回复被阻止。这里
跳过 npm 名称，因为还没有 npm 快照。

## 9. 离线或在气隙环境中运行

缓存是一个普通目录。在有网络的机器上同步，然后将目录复制到 Cigua 运行
之处：

```sh
cp -R /tmp/cigua-intel/cache /tmp/cigua-intel/airgapped
CIGUA_INTEL_DIR=/tmp/cigua-intel/airgapped ./bin/cigua intel list --malicious | tail -1
```

您应看到相同的缓存及其同步时间：

```text
3 of 1911 cached advisories (last sync 2026-12-03T02:23:40Z)
```

如果您运行镜像或代理，可让同步改为指向它：

- `--osv-url` 用于 OSV API 镜像；
- `--pypi-names-url` 和 `--npm-names-url` 用于软件仓库名称镜像；
- `--names-list ECOSYSTEM=PATH_OR_URL` 用于您自行生成的名称列表，适用于
  任何生态系统。

## 10. 按计划保持最新

缓存的新鲜度取决于上次同步。按 Cigua 的运行位置选择合适的方式。

**笔记本电脑或虚拟机：** 每天运行一次同步，例如用 cron：

```text
17 6 * * *  CIGUA_INTEL_DIR=$HOME/.cache/cigua/intel /usr/local/bin/cigua intel sync --path $HOME/src/my-agent
```

**CI：** 打开 scan action 的 `intel` 输入。每次运行先同步，然后在发现有
已知漏洞或恶意的 AI 软件包时使任务失败
（[在 CI 中扫描](02-scan-in-ci.zh.md)）：

```yaml
- uses: ayege/cigua/actions/scan@<sha>
  with:
    intel: true
    intel-fail-on: high
```

**Kubernetes（深入了解）：** 设置 `intel.enabled=true` 时，Helm chart 将
一个共享卷挂载到 guard 和控制台。worker 每隔 `intel.interval`（默认 24
小时）刷新其中的公告和软件仓库名称列表：

```yaml
intel:
  enabled: true
  syncAdvisories: true          # OSV advisories for the AI watchlist
  syncNames: true               # PyPI and npm name lists (CG-CODE-004)
  advisoryPackages:             # extra packages, e.g. what your MCP servers launch
    - PyPI:mcp-server-fetch
    - "npm:@modelcontextprotocol/server-filesystem"
```

worker 需要到 `api.osv.dev`、`pypi.org` 和 `registry.npmjs.org`（或镜像）
的 HTTPS 出站访问。

## 清理

在第二个终端中用 Ctrl+C 停止 guard，然后运行：

```sh
pkill -f 'mockllm -listen 127.0.0.1:18661'
rm -rf /tmp/cigua-intel
unset CIGUA_INTEL_DIR
```

## 故障排查

| 现象 | 解决办法 |
|---|---|
| `intel sync` 以超时或 `dial tcp` 错误失败 | 无法到达 `api.osv.dev`。检查代理，用 `--osv-url` 指向镜像，或复制在别处同步的缓存（第 9 步）。 |
| `names: pypi names: only 4 names (expected at least 1000); keeping the previous snapshot` | 列表低于大小下限。使用完整列表，或在有意使用小列表时设置 `--names-min`。 |
| guard 放行了您预期它会阻止的安装 | 确认 guard 读取的是您同步过的缓存（`CIGUA_INTEL_DIR` 或 `--intel-dir`），且已重新读取（等 5 分钟或重启）；对于 `CG-CODE-002`，还要确认安装命令固定了受影响的版本。 |
| `posture` 打印 `note: no threat-intel cache` | 缓存目录为空或错误。用相同的 `CIGUA_INTEL_DIR` 运行 `cigua intel sync`。 |
| `CG-CODE-004` 从不触发 | 它的分数为 0.45：在配置档中设置 `0.4` 或更低的阈值（第 6 步）。同时确认该生态系统有名称快照（第 8 步）。 |

## 您学到了什么

- `cigua intel sync` 从 OSV 将公告刷新到本地缓存，之后的同步是增量的。
  `--report` 写出新增内容。
- guard 利用缓存阻止恶意发布版本（`CG-CODE-002`）、仿冒拼写包和不受信任
  的来源（`CG-CODE-003`），有名称快照时还能阻止幻觉出来的软件包
  （`CG-CODE-004`），这一切都不在请求路径上做查询。
- 缓存是一个目录，可以复制、做镜像并按计划刷新。

## 后续步骤

- 找出仓库中已经固定的有漏洞和恶意软件包：
  [资产清单与安全态势](06-inventory-and-posture.zh.md)第 6 步。
- 了解来源、缓存和检测如何协同，以及哪些内容无需 Cigua 发布新版本即可
  更新：[Cigua 如何保持最新](../threat-intel.md)。
- 内置软件包规则的参考：
  [运行时防护](../runtime-guard.md#built-in-detectors)。
