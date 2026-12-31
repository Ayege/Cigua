<!-- translated from docs/guides/README.md at 803c050c552771267a650410064e4bd67a0b632b -->
# Cigua 指南

面向使用 Cigua 保护 AI 应用和智能体的人员的分步指南，以及
面向修改 Cigua 的人员的操作指南。每篇指南从头到尾覆盖一项
任务，在您自己的机器上完成。

初次接触 Cigua？请从[入门](01-getting-started.zh.md)开始。其后的
指南彼此独立，您可以直接跳到需要的那一篇：

- **您发布 LLM 应用：**指南 3、5 和 13。
- **您构建智能体或 MCP 工具：**指南 4、9、13 和 21。
- **您负责 CI 或供应链：**指南 2、6、9 和 11。
- **您运营平台或安全团队：**指南 6、7、8 和 12。
- **您想参与贡献：**指南 10，然后是其他[操作指南](#how-tos-for-contributors-and-maintainers)，即指南 14 到 20。

### 用户指南

面向运行 Cigua 的人员的任务。**v0.1** 是扫描器和 CI 门禁：
指南 1 和 2。其余每篇指南都涉及**预览功能**，需从源码构建，
不属于 v0.1。

| # | 指南 | 您将 | 时间 | 状态 |
|---|---|---|---|---|
| 1 | [入门](01-getting-started.zh.md) | 构建 Cigua、阅读一个发现项、检查覆盖情况，然后扫描并修复您自己的项目 | 20 分钟 | v0.1 |
| 2 | [在 CI 中扫描仓库](02-scan-in-ci.zh.md) | 根据扫描结果为 pull request 设置门禁、上传 SARIF 并编写您自己的配置档 | 20 分钟 | v0.1 |
| 3 | [保护 LLM 应用](03-protect-an-llm-app.zh.md) | 把防护放在 LLM 前面，看它阻止注入并脱敏个人数据 | 15 分钟 | 预览 |
| 4 | [保护智能体](04-secure-an-agent.zh.md) | 用 `AgentPolicy`、审批和紧急停止开关控制智能体的工具调用 | 20 分钟 | 预览 |
| 5 | [对您的应用做红队测试](05-red-team.zh.md) | 攻击您自己的端点，阅读风险评分并为回归设置门禁 | 15 分钟 | 预览 |
| 6 | [资产清单与安全态势](06-inventory-and-posture.zh.md) | 查找代码中的 AI 资产、写出 AI-BOM 并检查安全态势规则 | 10 分钟 | 预览 |
| 7 | [使用 Web 控制台](07-console.zh.md) | 打开控制台：处理需要关注的事项、决定审批、审查工具调用、路由和供应链 | 20 分钟 | 预览 |
| 8 | [生成合规证据](08-compliance-evidence.zh.md) | 写出签名的证据报告、系统卡片和防篡改审计日志 | 15 分钟 | 预览 |
| 9 | [保持威胁情报最新](09-keep-threat-intel-current.zh.md) | 刷新安全公告，看防护阻止恶意、仿冒名称和幻觉出来的安装，离线及按计划运行 | 15 分钟 | 预览 |
| 11 | [签名并验证模型](11-sign-and-verify-a-model.zh.md) | 对模型目录签名并验证，看被改动、新增或删除的文件、不受信任的密钥和伪造签名如何以 CG-SC-003 失败 | 10 分钟 | 预览 |
| 12 | [搜索发现项和决定](12-search-findings-and-decisions.zh.md) | 存储防护的发现项和决定，然后用 `cigua findings` 和 `cigua decisions` 搜索、解释、计数和导出 | 15 分钟 | 预览 |
| 13 | [检查图像、文档和音频](13-inspect-images-documents-and-audio.zh.md) | 在提示词和 MCP 回复中附加 PDF 和图像，看文件中的隐藏指令和个人数据被阻止，并处理没有提取器能读取的部分 | 15 分钟 | 预览 |
| 21 | [试用流控制](21-try-flow-control.zh.md) | 观看本地防护放行一个正常调用、扣留一个由网页选定的调用，并在审批后放行一次 | 5 分钟 | 预览 |
| 22 | [从资产追踪事件](22-follow-an-incident.md) | 将被扣留的调用与其参数来源的内容归为一组，查看该事件优先级的理由，并从资产走到其发现和事件，再返回 | 10 分钟 | 预览 |

### 面向贡献者和维护者的操作指南

面向修改 Cigua 的人员的任务：插件、目录、规则、提供商、
发布。指南 10、14、16、17 和 20 用于扩展某项预览功能。

| # | 指南 | 您将 | 时间 |
|---|---|---|---|
| 10 | [编写检测器插件](10-write-a-detector-plugin.md) | 用 Python 添加您自己的检测、验证它、在防护之后运行它并用 Bench 测量 | 30 分钟 |
| 14 | [用 Go 编写检测器插件](14-write-a-go-detector-plugin.md) | 在独立的 Go module 中构建 IBAN 检测器、通过 `cigua plugin verify`、在防护之后用它脱敏并做单元测试 | 30 分钟 |
| 15 | [添加检测 id](15-add-a-detection-id.md) | 添加目录条目、满足目录的映射测试、添加一致性样本，并在 `cigua catalog` 和覆盖情况中看到它 | 20 分钟 |
| 16 | [编写安全态势规则](16-write-a-posture-rule.md) | 编写一条针对资产清单的 Rego 安全态势规则，测试正反两面，并用 `cigua posture` 看它触发 | 20 分钟 |
| 17 | [添加 LLM 提供商](17-add-an-llm-provider.md) | 找出为新的提供商路由、传输格式或红队目标需要修改的文件、函数和测试 | 30 分钟 |
| 18 | [发布版本](18-cut-a-release.md) | 提升版本号、演练 chart、打标签，并像用户那样验证签名的二进制、镜像、chart 和 SDK | 1 小时 |
| 19 | [撰写 ADR](19-write-an-adr.md) | 判断一项变更是否需要 ADR，然后编号、撰写、索引、检查和修订它 | 15 分钟 |
| 20 | [添加告警通道](20-add-an-alert-channel.md) | 先编写 Discord 通道测试，再观看运行中的存储向 Discord 替身投递告警 | 30 分钟 |

## 开始之前

每篇指南都在本地运行。您需要：

- Go 1.21 或更高版本（构建过程会获取固定的工具链）、`git`、
  `make` 和 `curl`。
- 本仓库的一个克隆。所有命令都在其根目录运行。
- 构建一次的二进制文件：

  ```sh
  make build
  go build -o bin/cigua-guard ./cmd/cigua-guard
  go build -o bin/mockllm ./hack/mockllm
  go build -o bin/mockmcp ./hack/mockmcp
  (cd plugins/coraza-detector && go build -o ../../bin/coraza-detector .)
  ```

  对于指南 1、2、6、8、11 以及 15 到 21，`make build` 就足够了；它还会构建 `toy-detector` 和 `toy-extractor`，指南 12 和 13 会运行它们。其他指南还使用：
  - `cigua-guard`，即集群内防护，在本地运行（指南 3、4、7、12
    和 13）；
  - `mockllm` 和 `mockmcp`，LLM API 和 MCP 服务器的小型替身，
    因此您不需要 API 密钥（指南 3、4、5、9、10 和 14）；
  - `coraza-detector`，OWASP Coraza + Core Rule Set 检测器插件
    （指南 3）。
- 指南 3、4、9、11、12、13、14 和 20 需要 `jq`，指南 10 需要 [`uv`](https://docs.astral.sh/uv/)。
- 指南 18（发布版本）需要：维护者权限、`helm` 和 `cosign`。它的
  测试只运行本地步骤：chart 演练及其引用的事实。

除非指南另有说明，否则都不需要 Docker、Kubernetes 或网络访问。
需要集群的步骤标记为**进一步探索**，并链接到参考文档。

## 这些指南如何保持正确

这些指南中的每条命令和每段输出都来自真实运行，每张图片也是
如此。[`hack/docs/guides/`](../../hack/docs/guides/) 中每篇指南
对应的测试脚本按相同顺序运行相同命令，并检查指南所展示的
输出。用以下命令运行全部脚本：

```sh
make docs-test
```

每次运行的 id、时间、路径和哈希值各不相同，`...` 或 `…`
表示省略或缩短的内容，因此您的输出不会与代码块逐字符一致：
测试检查的是保持不变的部分。

## 更新或添加指南

本文件夹中的 Markdown 文件是唯一来源。同样的文件显示在
GitHub 和文档站点上，因此您从不需要编辑两次。

要修改一篇指南：

1. 编辑 `docs/guides/NN-name.md`。在站点上，每页顶部的铅笔图标
   会在 GitHub 上打开该文件。
2. 如果您改动了命令或其输出，请在
   `hack/docs/guides/NN-name.sh` 中修改相同步骤并运行：
   `bash hack/docs/guides/NN-name.sh`。
3. 如果某张图片展示的输出发生了变化，请在仓库根目录重新渲染：
   `vhs hack/docs/guides/tapes/NN-name.tape`。提交前打开 PNG
   检查。每个 tape 都从 `hack/demo/theme.tape` 加载外观
   （Palm canopy 配色，[品牌指南](../brand.md#recordings-and-charts)）；
   单个 tape 只设置自己的尺寸和打字速度。
4. 用 `make docs-serve` 预览站点，并打开
   <http://127.0.0.1:8000>。保存时页面会自动重新加载。

添加一篇指南时，还需要：

- 沿用现有指南的结构：时间、所需条件和学习内容框，编号步骤，
  每条命令后的“您应该看到”代码块，然后是故障排除、您学到了
  什么和后续步骤；
- 添加测试脚本 `hack/docs/guides/NN-name.sh`，以
  `source "$(dirname "$0")/lib.sh"` 开头、以 `pass` 结尾；
- 把该指南添加到上面对应的表格以及
  [`mkdocs.yml`](../../mkdocs.yml) 的 `nav` 中。

## 发布站点

站点由 `docs/` 用 MkDocs 构建
（[ADR-0034](../adr/0034-documentation-site.md)）。您无需手动发布。
在每个 pull request 上，`docs` 工作流以严格链接检查构建站点并
运行 `make docs-test`。当变更合并到 `main` 时，工作流把站点
发布到 GitHub Pages，但仅当两项检查都通过时。

要像 CI 那样在本地构建站点，运行 `make docs-site`。输出写入
`site/`，该目录被 git 忽略。

## 参考

指南展示如何完成一项任务。要了解各部分如何工作以及每个选项，
请参见参考文档：
[运行时防护](../runtime-guard.md) ·
[智能体安全](../agent-security.md) ·
[红队测试](../red-teaming.md) ·
[资产清单与安全态势](../inventory-posture.md) ·
[Cigua 如何保持最新](../threat-intel.md) ·
[控制台](../console.md) ·
[合规](../compliance.md) ·
[搜索](../query.md) ·
[运维](../operations.md)。
