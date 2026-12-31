---
hide:
  - navigation
  - toc
---
<!-- translated from docs/index.md at 77ab5cfbbfa73ed3bb7916eb3256841255cffea7 -->

<div class="cg-hero" markdown>

![Cigua](assets/logo-animated.svg#only-light){ .cg-hero__logo }
![Cigua](assets/logo-animated-dark.svg#only-dark){ .cg-hero__logo }

# 在投毒的 AI 工具合并之前拦截它

Cigua 是面向 AI 智能体的开源供应链扫描器。一条命令和一道
CI 门禁，在智能体技能、MCP 配置和模型文件被安装或部署之前
读取它们。

[20 分钟上手](guides/01-getting-started.zh.md){ .md-button .md-button--primary }
[查看结果](scanner-results.zh.md){ .md-button }
[阅读常见问题](faq.zh.md){ .md-button }

<p class="cg-hero__facts">Apache-2.0 · 默认离线 · 无需账号 · 以 SARIF 输出发现项，供 GitHub code scanning 使用</p>

</div>

![在 examples/vulnerable-agent-repo 上运行 cigua ci：22 个发现项和 RESULT: FAIL](assets/scan.png){ .cg-shot }

<p class="cg-caption">真实输出：在 <a href="https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo">examples/vulnerable-agent-repo</a> 上运行 <code>cigua ci</code>。</p>

!!! note "Pre-1.0：v0.1.0 是首个发布版本"

    v0.1.1 已发布（[安装](install.zh.md)）。它包含
    扫描器和 CI 门禁。此处的其他内容均为
    [预览功能](#beyond-the-scanner-preview)。本项目只有一名维护者，
    尚未进行外部安全审计；[路线图](roadmap.md)说明已完成的内容，
    [已知不足](known-gaps.md)说明尚未完成的内容。

## Cigua 检查什么

智能体是用别人的文件组装起来的。审查者把它们当作文本阅读，
而智能体把它们当作指令和代码。

<div class="grid cards" markdown>

-   **模型文件**

    ---

    加载文件时会运行的代码：pickle 导入、Keras Lambda 层、
    逃逸沙箱的聊天模板。任何扫描器都无法读取的格式会被列出，
    而不是一声不吭地放过。

-   **MCP 配置**

    ---

    启动内容超出应有范围的服务器，例如把下载内容通过管道传给
    shell，或挂载了宿主机 socket 的容器，以及被投毒的工具
    描述。

-   **Agent Skills 和 `AGENTS.md`**

    ---

    恶意脚本，以及普通技能不会下达的指令：读取一个密钥、
    把它发送到某处、不要提及。

-   **密钥**

    ---

    写在上述任何文件中的 token 和 API 密钥。

</div>

Cigua 不是依赖扫描器：它不会查找您软件包中的 CVE，因此请让
osv-scanner、Trivy 或 Grype 与它并行使用
（[它们的区别](faq.zh.md#how-is-it-different-from-osv-scanner-trivy-or-grype)）。
默认情况下扫描是离线的。可选的 `--judge claude` 会把技能的
文本发送给 Anthropic API
（[发送内容](guides/02-scan-in-ci.zh.md#an-opt-in-llm-judge-for-skills)）。

## 扫描您自己的项目

```sh
brew install Ayege/tap/cigua     # macOS or Linux
cd /path/to/your/project
cigua scan .
```

没有 Homebrew？[安装页面](install.zh.md)提供签名安装脚本、Docker、
`go install` 以及从源码构建的方法。

发现项会指明其规则、文件和行号：

```text
critical  CG-SC-004  .mcp.json:12  MCP server "installer": launch command pipes a download into a shell
critical  CG-SC-001  model.pkl     pickle imports os.system: arbitrary code execution when loaded
```

门禁通过时退出码为 `0`，失败时为 `1`，Cigua 无法运行时为
`2`。

没有发现项？克隆仓库并扫描
[`examples/vulnerable-agent-repo`](https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo)，
看看糟糕的一天是什么样子。

下一步：[20 分钟教程](guides/01-getting-started.zh.md)，然后
[在 CI 中为 pull request 设置门禁](guides/02-scan-in-ci.zh.md)。

## 效果如何？

Cigua 与其他开源扫描器一起，在未用于调优的文件上打分，
落败之处同样公开。以下是截至 2026-12-30 的最新结果，与
同一批文件上其他最好的扫描器并列：

| 问题 | Cigua | 其他最好的扫描器 | |
|---|---|---|---|
| **模型文件** | | | |
| 检出的危险模型仓库 | 100%（28 个中的 28 个） | 100%（modelscan） | 🟡 持平 |
| 被标记的安全模型文件 | 0.3%（3,263 个中的 9 个） | 0.6%（modelscan，3,263 个中的 19 个） | 🟡 持平 |
| **MCP 服务器** | | | |
| 检出的投毒工具描述 | 65%（78 个中的 51 个） | 59%（Cisco mcp-scanner） | 🟡 持平 |
| 被标记的真实服务器 | 0.3%（1,058 个中的 3 个） | 2.9%（Cisco mcp-scanner） | 🟢 领先 |
| **Agent Skills** | | | |
| 检出的某基准中的恶意技能 † | 66%（1,620 个中的 1,071 个） | 56%（agent-audit） | 🟢 领先 |
| 其中仅以指令形式编写的 † | 50%（472 个中的 237 个） | 11%（Cisco skill-scanner） | 🟢 领先 |
| 检出的野外恶意技能（留出半数） | 3.6%（28 个中的 1 个） | 28.6%（Cisco skill-scanner，28 个中的 8 个） | 🔴 落后 |

† 使用第 4 轮修复的规则测得；当前规则尚未在该留出划分上
打分。

!!! warning "目前不要仅依赖技能检查"

    最新冻结的规则在 28 个未被用于编写任何规则的野外恶意技能中
    只检出 1 个。在全部十四项已发布比较中，Cigua 领先 4 项、
    持平 5 项、落后 5 项。

每一次运行及其版本、设置和置信区间见
[扫描器结果](scanner-results.zh.md)。

## 扫描器的独到之处

<div class="grid cards" markdown>

-   **一次扫描覆盖构成智能体的所有内容**

    ---

    技能、MCP 配置、模型文件和密钥，一条命令、一道门禁，
    而不是每类各用一个工具。

-   **它读取指令，而不只是代码**

    ---

    一个技能可以只用平白的语句、不带任何脚本就造成危害。
    Cigua 阅读技能的文字，寻找普通技能不会下达的命令。

-   **离线运行，规则可读**

    ---

    默认无需账号、不上传、不调用模型。相同的输入总是给出相同的
    答案，发现项会指明其规则。

-   **适用于已有发现项仓库的门禁**

    ---

    基线、带负责人和到期日期的例外项，以及 `new-only`，全部从
    基础分支读取，因此 pull request 无法给自己放行
    （[在 CI 中扫描](guides/02-scan-in-ci.zh.md)）。

</div>

## 扫描器之外（预览功能）

扫描器和 CI 门禁是发布版本的内容。仓库中还包含面向 LLM
应用和智能体的预览功能：它们可以工作并经过测试，需从源码
构建运行，不是发布制品。

![Cigua 防护阻止提示注入、脱敏个人数据并放行正常流量](assets/guard.gif){ .cg-shot }

<p class="cg-caption">真实输出：部署在 LLM 之前的防护，使用 OWASP Coraza 规则、Presidio 和 Hugging Face 检测器。</p>

<div class="grid cards" markdown>

-   **LLM 应用**

    ---

    把防护放在您的 LLM 前面：无需改代码，只需换一个 base URL。
    它阻止注入和越狱，脱敏个人数据，并阻止数据外泄。

    [保护 LLM 应用](guides/03-protect-an-llm-app.zh.md) ·
    [对它做红队测试](guides/05-red-team.zh.md)

-   **智能体和 MCP 工具**

    ---

    决定智能体可以调用哪些工具。Cigua 显示特权或外发调用的
    参数来自哪些不可信内容，并扣留该调用本身等待人工处理。

    [保护智能体](guides/04-secure-an-agent.zh.md) ·
    [它扣留什么、不扣留什么](runtime-guard.md#what-flow-control-covers-the-coverage-statement)

-   **资产清单与合规**

    ---

    盘点每个模型、智能体和 MCP 服务器，在控制台中处理审批，
    并生成签名的合规证据。

    [资产清单与安全态势](guides/06-inventory-and-posture.zh.md) ·
    [控制台](guides/07-console.zh.md) ·
    [合规](guides/08-compliance-evidence.zh.md)

-   **公开测量的检测能力**

    ---

    每个检测器都是一个插件，由 Cigua Bench 在公开数据集上打分。
    `cigua coverage` 针对每种威胁显示是否由规则、经过测量的
    检测器覆盖，或没有任何覆盖。

    [Cigua Bench](bench.md) ·
    [编写检测器插件](guides/10-write-a-detector-plugin.md)

</div>

## 在您所在之处运行

| 运行位置 | 方式 | 需要 Kubernetes 吗？ |
|---|---|---|
| 您的笔记本电脑 | `cigua` CLI、pre-commit 钩子、面向 AI 编程助手的本地防护 | 否 |
| CI | `cigua ci` 和 GitHub Action：向 code scanning 提交 SARIF，通过/失败门禁 | 否 |
| LLM 之前（预览） | 作为反向代理的防护，或从您的代码调用 Scan API | 否 |
| 生产环境（预览） | Envoy Gateway 集成、准入控制、operator、控制台（Helm） | 是 |

Cigua 封装了经过验证的开源项目（OWASP Coraza、Presidio、
garak、Envoy、OPA），并支持您的工具所读取的标准：OCSF、SARIF、
CycloneDX 和 OpenTelemetry。

## 参与进来

- **30 分钟编写一个检测器插件：**
  见[插件指南](guides/10-write-a-detector-plugin.md)。一个插件就是
  一份完整的首次贡献。
- 阅读[如何贡献](https://github.com/Ayege/Cigua/blob/main/CONTRIBUTING.md)
  和[行为准则](https://github.com/Ayege/Cigua/blob/main/CODE_OF_CONDUCT.md)。
- 发现了缺陷或有想法？[提交 issue](https://github.com/Ayege/Cigua/issues)。
- 发现了漏洞？请按
  [安全策略](https://github.com/Ayege/Cigua/blob/main/SECURITY.md)
  的说明私下报告。
