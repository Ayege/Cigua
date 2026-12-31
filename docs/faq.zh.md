<!-- translated from docs/faq.md at 04c74b4ee848f200157f0fabcca3aba3de7ab8e9 -->
# 常见问题

对大家最先提出的问题给出简短回答，并附详情链接。

## 入门

### 用一句话说明 Cigua 做什么？

它扫描仓库中能在您机器上运行代码的 AI 工具（模型文件、
MCP 服务器、Agent Skills），并让引入它们的 pull request 失败。
同一引擎和策略也在运行时检查进出您的 LLM 和智能体的内容；
这部分是预览功能。

### v0.1 包含什么，哪些是预览功能？

v0.1 是扫描器和 CI 门禁：即 `cigua` 命令和 GitHub Action。它以
v0.1.1 发布（[安装](install.zh.md)）。运行时防护、智能体安全、
红队测试、安全态势和控制台可以工作并经过测试，但属于需从
源码构建运行的预览功能。

### 我需要 Kubernetes 吗？

不需要。CLI、CI 门禁、本地防护和 Scan API 可在任何能运行
Go 二进制的地方运行。Kubernetes 增加生产级功能：Envoy Gateway
集成、模型的准入控制、operator 以及跨防护副本的共享状态。
请从[入门](guides/01-getting-started.zh.md)开始；前九篇指南中没有
任何内容需要集群。

### 多久能看到价值？

从克隆到在您自己的仓库上看到发现项大约十五分钟
（[入门](guides/01-getting-started.zh.md)），把防护放到 LLM 前面
另需十五分钟（[保护 LLM 应用](guides/03-protect-an-llm-app.zh.md)）。

### 我必须修改应用代码吗？

如果您让流量经过防护，则不需要：把客户端的 base URL 指向它，
就像添加代理一样。如果无法添加代理，请改为从代码中调用
Scan API。两种方式都见
[保护 LLM 应用](guides/03-protect-an-llm-app.zh.md)。

### 支持哪些 LLM 提供商和协议？

OpenAI Chat Completions、Open Responses、Anthropic Messages、
Gemini，以及任何兼容 OpenAI 的端点，包括流式回复。对于智能体：
Model Context Protocol（MCP）、Agent2Agent（A2A）、Agent Skills
和 `AGENTS.md`。

## 信任与数据

### Cigua 会把我的提示词或数据发送到别处吗？

默认不会。检查在您的环境中由您运行的检测器完成，扫描不进行
任何网络调用。只有当您开启会发送内容的功能时，内容才会离开
您的网络，例如：

- **技能的 LLM 评判器**，默认关闭。`--judge claude` 会把它评定
  的每个技能的文本文件（疑似密钥的内容已脱敏）以及规则的
  发现项发送给 Anthropic API
  （[发送什么、不发送什么](guides/02-scan-in-ci.zh.md#an-opt-in-llm-judge-for-skills)）。
- **配置档**中显式启用了您网络之外的检测器。

除内容之外，运行威胁情报同步时会向 OSV.dev 发送软件包名称和
版本，并下载您请求的列表和订阅源
（[Cigua 如何保持最新](threat-intel.md)）。运行时防护当然也会把
您的流量转发到您本来就在调用的上游 LLM。

### 它免费吗？会有人把我推向付费版吗？

在您自己的组织内运行 Cigua 是免费的，无需账号，也没有使用
限制。目前存在的每种检测、执行点和插件类型都在开源项目中，
整个平台运行在您自己的基础设施上。当前已有的内容见
[路线图](roadmap.md)。

付费产品计划与它并行提供，而非取而代之：托管服务、面向团队
和审计人员的功能、更快的检测订阅源以及支持
（[战略](strategy.md#commercial-plan)）。目前尚无任何一项存在。

### Cigua 是开源的吗？我能把它放进我的产品吗？

是的，可以。许可证为 Apache License, version 2.0
（[ADR-0095](adr/0095-apache-license-with-attribution.md)）。

- 您可以运行 Cigua、修改它、把它放进产品中发布，或将其作为
  服务提供，免费且无需公开您的源代码。
- 条件是署名。如果您分发 Cigua 或基于它构建的东西，请保留
  版权声明，附上写明了 Cigua 及其作者的 `NOTICE` 文件，并标明
  您修改过的文件。
- `sdk/` 中的 SDK 和插件采用同一许可证。
- 该许可证不涵盖 Cigua 这一名称及其徽标。

### 它可以用于生产环境吗？

尚不可以。Cigua 处于 pre-1.0 阶段：它针对真实的 Envoy、
Kubernetes 和检测器插件做过端到端测试，但未经生产级加固，
接口在 1.0 之前可能变化。[路线图](roadmap.md)附证据列出已完成
的内容，[已知不足](known-gaps.md)说明尚不能工作的内容，
[backlog](backlog.md) 列出每一个未关闭的缺陷。

## 检测

### 检测效果如何？

取决于具体检查，因此 Cigua 对每一项进行测量并公布数字，
落败之处也包括在内。

- **扫描器。**与其他开源扫描器一起，在 Cigua 未用于调优的
  文件上打分。模型文件方面与其中最好的持平。在 MCP 服务器上，
  它检出的投毒工具描述数量大致相当，误报更少。Agent Skills
  检查结果参差：在某一基准的生成攻击和误报上领先，在代码中的
  危害和野外发现的技能上落后（检出 16%，对比 32%），因此目前
  不要仅依赖它
  （[扫描器结果](scanner-results.zh.md)）。
- **运行时检测器。**[Cigua Bench](bench.md) 在公开数据集上为
  每个检测器打分，`cigua coverage` 针对每种威胁显示它是达到
  目标、低于目标，还是未被覆盖。目前有些低于目标，并如此
  标注。

[已知不足](known-gaps.md)列出尚不能工作的内容。

### 当检测器漏掉攻击时会发生什么？

对于智能体，有两项控制不依赖检测。`AgentPolicy` 决定智能体
可以调用哪些工具。信息流控制显示特权或外发工具调用的参数
来自哪些不可信内容（工具结果、网页），并扣留该调用本身以供
审查。两者都是规则，因此在所有检测器关闭时也能工作。

它们有局限。流控制追踪参数值的来源以及会话是否读取过被标记
的内容；它并不推断内容影响模型的所有方式，如果模型改写了某个
值以致防护不再认得它，就是漏报。参数完全不取自不可信内容的
调用在流控制范围之外，因此必须由允许列表封堵该路径。绕过
防护的流量不受保护
（[它扣留什么](runtime-guard.md#what-flow-control-covers-the-coverage-statement)，
[保护智能体](guides/04-secure-an-agent.zh.md)）。这一思路是早期已有
的工作：CaMeL、FIDES、FORGE/SASY、Progent、MetaGrail 和 DP-Bits。

### 防护增加多少延迟？

使用基于规则的检测器（OWASP Coraza）时，一条聊天消息在 p95
约 17 ms，单个笔记本电脑进程上超过每秒 1,600 个请求。CPU 上
的 ML 检测器慢得多（数百毫秒），因此生产环境请用 GPU 提供
服务。实测数字和方法见
[运维](operations.md#load-baseline)。

### 如果检测器宕机或很慢会怎样？

每条路由都有一种故障模式。默认情况下，工具调用和工具结果
故障关闭（阻止），聊天故障放开（放行并标记）。防护无法读取的
内容（例如未知的压缩方式或超大的正文）会被拒绝。
参见[运行时防护参考](runtime-guard.md)。

### Cigua 如何了解新的漏洞和攻击？

威胁数据（例如安全公告和恶意软件包报告）每天通过
`cigua intel sync` 刷新，无需升级 Cigua。检测逻辑通过升级改进，
而升级必须通过 Bench 质量门禁。参见
[Cigua 如何保持最新](threat-intel.md)。

## 与其他工具的比较

### Cigua 与 LLM Guard、NeMo Guardrails 或 Presidio 有何不同？

Cigua 不替代它们，而是运行它们。检测器是插件，因此
Presidio、Hugging Face 分类器和 OWASP Coraza 规则已经在同一套
策略之后运行，还可以添加其他检测器。Cigua 在它们周围增加的
是：确定性的智能体控制，在网关、CI 和准入环节的强制执行，对
每个检测器的公开测量，以及标准输出。

### 它与 garak 或 PyRIT 有何不同？

garak 和 PyRIT 生成攻击。Cigua 的红队测试对您的端点运行攻击，
给出 0 到 100 的风险评分，在出现回归时为 pull request 设置
门禁，并用与运行时防护相同的检测器判定攻击。garak 作为
Cigua 的扫描器插件运行
（[对您的应用做红队测试](guides/05-red-team.zh.md)）。

### 它与 osv-scanner、Trivy 或 Grype 有何不同？

那些工具扫描您的全部依赖项，您应该继续使用它们。Cigua 覆盖
它们看不到的部分：由 MCP 客户端配置启动的软件包、被投毒的
MCP 工具、恶意的 Agent Skills 和模型文件，以及助手在运行时
试图安装的 AI 软件包。Cigua 读取它们的 SARIF，而不是与它们
竞争。

### 它与商业 AI 安全平台相比如何？

它覆盖相同的领域：AI 网关、运行时保护、智能体安全、供应链、
红队测试、安全态势和合规证据。区别在于它是开源的、完全在您
的环境中运行、公布其检测数据，并使用开放标准（OCSF、SARIF、
CycloneDX、OSCAL），因此您的发现项可进入您已有的工具。

## 参与贡献

### 我可以如何帮忙？

最快上手的首个贡献是一个检测器插件：
[编写检测器插件](guides/10-write-a-detector-plugin.md)大约需要
30 分钟。漏报或误报的报告同样宝贵：
[提交 issue](https://github.com/Ayege/Cigua/issues)。请先阅读
[CONTRIBUTING.md](https://github.com/Ayege/Cigua/blob/main/CONTRIBUTING.md)。

### 在哪里报告 Cigua 自身的安全问题？

请按
[安全策略](https://github.com/Ayege/Cigua/blob/main/SECURITY.md)
的说明私下报告。不要公开提交 issue。
