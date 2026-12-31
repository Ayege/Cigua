<!-- translated from docs/guides/01-getting-started.md at ea50e4ec06b3ae1a7edda36f83c8a5c992336acf -->
# Cigua 入门

在本教程中，您将安装 Cigua、检查它能否运行、扫描两个小型
智能体仓库、阅读一个发现项并修复它、在您自己的仓库中设置
Cigua，并将其加入 CI。其中一个示例仓库问题百出（一个恶意
模型文件、一个被投毒的 MCP 工具、一个泄露的 API 密钥）。
另一个是干净的。

一切都在您的机器上运行。您不需要 Docker、Kubernetes 或 LLM
API 密钥。本指南中的扫描不进行任何网络调用。

> **状态：**属于 v0.1，即扫描器和 CI 门禁，以 v0.1.1 发布。
>
> **时间：**20 分钟
>
> **您需要：**本仓库的一个克隆、Go 1.21 或更高版本以及 `make`。扫描模型文件需要 Python 3.10 或更高版本（`python3`）（pickle 扫描器是一个 Python 脚本；原装 macOS 的 `python3` 是 3.9）
>
> **您将学到：**
> - 如何安装 Cigua 并用 `cigua doctor` 检查安装
> - 如何扫描仓库、阅读发现项并修复它
> - 通过/失败门禁如何决定退出码
> - 如何用 `cigua init` 把 Cigua 添加到您的仓库和 GitHub Actions
> - 如何接受仓库已有的发现项

## 1. 安装 Cigua

本指南扫描克隆中的示例仓库，因此从该克隆构建 Cigua。v0.1.1
发布版本无需克隆即可安装（见下面的列表）。在仓库根目录执行：

```sh
make build
./bin/cigua version
```

您需要 Go 1.21 或更高版本（它会获取 `go.mod` 固定的 Go 1.27
工具链）和 `make`。

您应该看到版本号，以及构建该二进制所用的提交
（在 git 检出目录之外构建的二进制只打印版本号）：

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` 将 `cigua` 及其内置扫描器写入 `bin/`。如果您的
Go 版本较旧，Go 工具链会获取固定的 Go 版本。

<details markdown="1">
<summary>安装 v0.1.1 发布版本</summary>

每种方式都提供带有两个参考扫描器的同一个 `cigua`。如果您用
其中某种方式安装，请在本指南写 `./bin/cigua` 之处使用
`cigua`。

| 安装方式 | 命令 | 需要 |
|---|---|---|
| 安装脚本（Linux、macOS） | 从发布标签下载后执行 `CIGUA_VERSION=0.1.1 sh install-cigua.sh` | `curl`、`cosign` |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.1 scan .` | Docker |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.1` | Go 1.21 或更高版本（它会获取 `go.mod` 固定的 Go 1.27 工具链）、Python 3.10 或更高版本 |
| Homebrew | `brew install Ayege/tap/cigua` | Homebrew |

[README](../../README.zh.md#start-here-scan-a-repository) 中有确切的
安装脚本命令。除非下载内容与发布工作流签名的校验和一致，
否则安装脚本不安装任何东西。Docker 镜像以用户 65532 运行：
在 Linux 上，对会向挂载文件夹写入 `cigua.sarif` 的 `cigua ci`，
请让 `docker run` 使用您的用户
（`--user "$(id -u):$(id -g)"`）。

</details>

## 2. 检查 Cigua 能否运行

```sh
./bin/cigua doctor
```

`cigua doctor` 在一个空文件夹上运行每个扫描器，加载配置档，
并尝试写出 `cigua ci` 会写的文件。它不进行任何网络调用，并
删除自己创建的内容；来自 `go install` 的 `cigua` 会像首次扫描
那样，把内置的 pickle 扫描器写入您的缓存文件夹（ADR-0078）。
健康的机器看起来如下（您的路径和版本会不同；来自
`go install` 的 `cigua` 旁边没有扫描器文件，会显示
`built into cigua`）：

```text
ok    version        cigua 0.0.0-dev (go1.27.5, linux/amd64, commit 1a2b3c4d5e6f)
ok    agent-config   /home/you/Cigua/bin/cigua-agent-config-scanner
ok    pickle         /home/you/Cigua/bin/cigua-pickle-scanner, Python 3.13.1
ok    profile        built-in default loads (profile default, fail on high)
ok    output         can write cigua.sarif in /home/you/Cigua
ok    network        not needed: a scan reads files and calls no service

All checks passed. Next: cigua scan .
```

出现问题时，该行显示 `FAIL`，下一行说明如何修复。例如没有
`python3` 时（低于 3.10 的 `python3` 会显示
`python3 is Python 3.9.6` 和同样的修复方法）：

```text
FAIL  pickle         /home/you/Cigua/bin/cigua-pickle-scanner: python3 not found
      fix: install Python 3.10 or later (Debian 12 or Ubuntu 22.04 and later: apt install python3; macOS: brew install python; ...)
```

无需修复时退出码为 `0`，否则为 `1`。

## 3. 扫描一个有漏洞的仓库

[`examples/vulnerable-agent-repo`](../../examples/vulnerable-agent-repo)
看起来像一个典型的 AI 智能体项目：一个 MCP 客户端配置、一个
MCP 工具清单、一个 Agent Skill、一个 `AGENTS.md`、一个系统
提示词和一个模型文件。每个都藏有问题。扫描它：

```sh
./bin/cigua scan examples/vulnerable-agent-repo
```

您应该看到 22 个按严重级别排序的发现项，以及一个失败的门禁：

![cigua scan 的终端输出：从 critical 到 low 的 22 个发现项表格，随后是带八条原因的 "Gate FAILED (profile default, fail on high)"](../assets/guides/01-scan.png)

每一行是一个发现项：

| 列 | 含义 |
|---|---|
| `SEVERITY` | `critical`、`high`、`medium` 或 `low` |
| `DETECTION` | 检测 id，例如 `CG-SC-001`。Cigua 的每个界面（CLI、CI、运行时防护、控制台）使用相同的 id |
| `LOCATION` | 文件和行号 |
| `SOURCE` | 找到它的扫描器：`pickle` 用于模型文件，`agent-config` 用于 MCP 配置、技能、`AGENTS.md` 和提示词 |
| `MESSAGE` | 用平实语言说明问题所在 |

例如，这一行表示模型文件一旦被人加载就会运行 shell 命令：

```text
critical  CG-SC-001  examples/vulnerable-agent-repo/models/classifier.pkl  pickle  pickle imports os.system: arbitrary code execution when loaded
```

## 4. 查询检测 id

检测 id 来自同一个目录。查询扫描中的两个 critical id：

```sh
./bin/cigua catalog | grep -E 'CG-SC-001|CG-SC-008'
```

您应该看到：

```text
CG-SC-001   critical  supply_chain     Unsafe deserialization in model file  [LLM03:2025 LLM04:2025 LLM04:2026 LLM05:2026 ASI04 AML.T0011.000 AML.T0010 AML.T0148]
CG-SC-008   critical  supply_chain     MCP tool poisoning (instructions hidden in tool metadata)  [LLM01:2025 LLM01:2026 ASI04 AML.T0110.000]
```

方括号把每项检测映射到公开框架：

- `LLM01:2025`：OWASP Top 10 for LLM Applications 2025，为现有
  报告保留
- `LLM01:2026`：OWASP Top 10 for LLM Applications 2026 中的同一
  风险
- `ASI04`：OWASP Top 10 for Agentic Applications
- `AML.T0110.000`：一项 MITRE ATLAS 技术（AI Agent Tool Poisoning:
  Definition and Instructions）

当您向安全团队报告发现项或将其映射到某项控制时，请使用这些
id。不带 `grep` 运行 `./bin/cigua catalog` 可列出全部 77 个 id。

## 5. 理解门禁

检查扫描的退出码：

```sh
./bin/cigua scan examples/vulnerable-agent-repo > /dev/null 2>&1; echo "exit code: $?"
```

您应该看到：

```text
exit code: 1
```

扫描的最后几行说明了原因：

```text
Gate FAILED (profile default, fail on high):
  - critical CG-SC-001 at examples/vulnerable-agent-repo/models/classifier.pkl (pickle)
  ...
```

*门禁*决定一次扫描是否通过。默认的 `SecurityProfile` 在任何
严重级别为 `high` 或更高的发现项上失败。medium 和 low 发现项
会被报告，但不会使扫描失败。您可以在
[扫描仓库并设置 CI 门禁](02-scan-in-ci.zh.md)中修改此阈值。

所有扫描命令的退出码相同：

| 退出码 | 含义 |
|---|---|
| `0` | 门禁通过 |
| `1` | 门禁失败 |
| `2` | Cigua 无法运行（路径错误、配置档错误）。扫描器失败不会给出 `2`：未扫描的文件不算干净的文件，因此门禁失败（`1`）并指明该扫描器 |

## 6. 扫描一个干净的仓库

[`examples/clean-agent-repo`](../../examples/clean-agent-repo) 包含
同类文件，但写法安全。扫描它：

```sh
./bin/cigua scan examples/clean-agent-repo; echo "exit code: $?"
```

您应该看到：

```text
No findings.
note: there is no skill indicator feed in the cache: skills were checked by the rules alone, not against known malicious skills (docs/threat-intel.md)
exit code: 0
```

该提示是正常的，不影响结果：目前尚未发布
[已知恶意技能](../threat-intel.md#known-malicious-skills)订阅源。
Cigua 每次扫描在 stderr 上打印一次，`--no-indicators` 可将其
关闭。

## 7. 阅读您自己项目中的发现项并修复

现在让 Cigua 指向您的某个仓库：

```sh
./bin/cigua scan /path/to/your/project
```

常见的首个发现项是一个持有 token 并启动未指定版本服务器的
MCP 配置。要看看是什么样子，请创建一个：

```sh
mkdir -p /tmp/my-project
cat > /tmp/my-project/.mcp.json <<'EOF'
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"}
    }
  }
}
EOF
./bin/cigua scan /tmp/my-project
```

您应该看到：

```text
SEVERITY  DETECTION  LOCATION                     SOURCE        MESSAGE
high      CG-SC-005  /tmp/my-project/.mcp.json:6  agent-config  plaintext GitHub token
medium    CG-SC-010  /tmp/my-project/.mcp.json:3  agent-config  MCP server "github": package @modelcontextprotocol/server-github is not pinned to a version (supp...

Gate FAILED (profile default, fail on high):
  - high CG-SC-005 at /tmp/my-project/.mcp.json (agent-config)
```

两个问题：

- `CG-SC-005`：任何能读取该仓库的人都可以使用该 token。
- `CG-SC-010`：`npx -y` 运行的是当天该服务器的最新版本。如果
  该软件包被劫持，您的助手就会运行被劫持的代码。

两者都修复：从环境变量读取 token，并固定版本：

```sh
cat > /tmp/my-project/.mcp.json <<'EOF'
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"}
    }
  }
}
EOF
./bin/cigua scan /tmp/my-project
```

您应该看到：

```text
No findings.
```

完成后删除该示例：`rm -rf /tmp/my-project`。

> **提示：**在您的项目中发现了 Cigua 漏掉的问题，或某个错误的
> 发现项？[提交 issue](https://github.com/Ayege/Cigua/issues)。
> 漏报的攻击和误报会成为 Bench 测试用例。

## 8. 在您的仓库中设置 Cigua

`cigua init` 写出仓库所需的两个文件：一个初始
`SecurityProfile` 和一个 GitHub Actions 工作流。在您要扫描的
仓库顶层运行它。先看看它将写出什么：

```sh
cd /path/to/your/project
cigua init --dry-run
```

您应该看到配置档 `.cigua/profile.yaml`，即 `default` 示例配置档
（在 `high` 时使门禁失败；使用 `--profile strict` 可在 `medium`
以及任何扫描器都无法读取的模型文件上失败），以及工作流
`.github/workflows/cigua.yml`：

```text
--- would write .github/workflows/cigua.yml
name: cigua
on:
  pull_request:
  push:
    branches: [main]

# No token permission by default; the job asks for what it needs.
permissions: {}
```

该作业申请 `contents: read` 和 `security-events: write`（用于向
code scanning 上传发现项），检出时不保留 token，并把两个
action 固定到完整提交。发布版本的 Cigua 写入它自身的发布提交；
传入 `--action-ref <40-character SHA>` 可指定其他提交。标签或短
SHA 会被拒绝，因为标签可以被移动。然后写出文件：

```sh
cigua init
```

`cigua init` 从不覆盖文件：已存在的文件报告为 `kept`，
`--force` 会替换它。它在写任何内容之前检查每个文件夹，当
`.github` 或 `.cigua` 是指向仓库之外的链接或不是文件夹时，
什么都不写。它打印写了什么以及下一条命令：

```text
wrote .cigua/profile.yaml
wrote .github/workflows/cigua.yml

Next: cigua scan --profile .cigua/profile.yaml .
```

单独运行 `cigua scan .` 使用内置的默认配置档，即同一个文件；
传入 `--profile` 以使用您的配置档。Action 读取
`.cigua/profile.yaml`。
[扫描仓库并设置 CI 门禁](02-scan-in-ci.zh.md)从这里继续。

## 9. 接受仓库已有的发现项

运行了一年的仓库已经存在发现项，而对全部这些发现项都失败的
门禁会被关掉。`cigua baseline` 把您现有的发现项写入一个文件，
之后 `cigua ci --baseline` 只在新增内容上失败：

```sh
./bin/cigua baseline examples/vulnerable-agent-repo -o /tmp/cigua-baseline.json
./bin/cigua ci examples/vulnerable-agent-repo --baseline /tmp/cigua-baseline.json --sarif ''
```

第二条命令以此结尾：

```text
RESULT: PASS
```

提交基线文件即可采用它。带负责人和到期日期的例外项，以及
仅在 pull request 新增内容时让它失败的模式，见
[扫描仓库并设置 CI 门禁](02-scan-in-ci.zh.md#10-turn-the-gate-on-in-an-existing-repository)。

## 10. 运行扫描的 CI 版本

`cigua ci` 运行同样的扫描，并加上 CI 作业所需的内容：带配置档
的表头、用于 code scanning 的 SARIF 文件以及清晰的 `RESULT`
行。

```sh
./bin/cigua ci examples/clean-agent-repo --sarif /tmp/cigua.sarif
```

您应该看到：

```text
Cigua 0.0.0-dev | profile default | plugins built-in | fail on high

No findings.
note: there is no skill indicator feed in the cache: skills were checked by the rules alone, not against known malicious skills (docs/threat-intel.md)

RESULT: PASS
```

SARIF 报告位于 `/tmp/cigua.sarif`。不带 `--sarif` 时，
`cigua ci` 把 `cigua.sarif` 写到当前目录。在 GitHub Actions 中，
`cigua init` 写出的工作流（步骤 8）在每个 pull request 上运行此
扫描，把 SARIF 上传到 code scanning，并在门禁失败时让检查
失败。

## 11. 检查 Cigua 的覆盖范围

一个什么都没发现的扫描器，只有在它查找的是正确内容时才令人
安心。`cigua coverage` 列出每个检测 id 并说明其覆盖方式：

```sh
./bin/cigua coverage
```

最后几行总结结果：

```text
3 deterministic, 10 covered, 10 below target, 27 not covered. Nothing is shown as protected without evidence (ADR-0018).
```

未做任何配置时，许多 id 为 `not-covered`。其中多数是运行时
威胁（例如提示注入），需要运行时防护及其策略。让 `coverage`
指向示例防护配置以查看差别：

```sh
./bin/cigua coverage --config examples/guard/config --plugins examples/guard/plugins.yaml
```

![使用示例防护配置时 cigua coverage 的终端输出：每个检测 id 一行，状态为 deterministic、covered、below-target 或 not-covered，摘要为 7 个 deterministic、10 个 covered、12 个低于目标、18 个未覆盖](../assets/guides/01-coverage.png)

这里没有任何东西运行该文件中的两个插件，因此它们的 id 显示
为仅已配置：

```text
7 deterministic, 10 covered, 12 below target, 18 not covered. Nothing is shown as protected without evidence (ADR-0018).
3 more are configured only: a plugin that is not known to answer is no coverage (pass --probe to ask the Detector plugins).
```

各状态的含义：

| 状态 | 含义 |
|---|---|
| `deterministic` | 由规则强制执行，例如 `AgentPolicy`。它不依赖分类器 |
| `covered` | 由检测器或扫描器处理，且达到其实测目标 |
| `below-target` | 存在检测器，但未经测量或未达目标。`NOTE` 列说明是哪种 |
| `configured` | `--plugins` 中的某个插件本可达到目标，但没有证据表明它会应答。传入 `--probe` 询问每个 Detector 插件；应答的插件评为 `covered` |
| `not-covered` | 此配置下没有任何东西处理它 |

最后一行统计关于配置本身的安全态势发现项。例如
`CG-POS-020` 表示某项 critical 检测仅依赖分类器，背后没有
确定性控制。

> **注意：**“Measured on internal suites only”表示 Cigua 仅在
> 自己的种子数据上测试过该检测器，而非外部数据集。检测器如何
> 测量见 [Cigua Bench](../bench.md)。

## 故障排除

| 症状 | 修复方法 |
|---|---|
| `make build` 失败并显示 `go: command not found` | 从 [go.dev/dl](https://go.dev/dl/) 安装 Go 1.21 或更高版本 |
| `stat <path>: no such file or directory` 且退出码为 `2` | 在仓库根目录运行命令，或传入绝对路径 |
| 门禁原因中出现 `scanner ... failed` 行 | 某个扫描器无法运行，因此 Cigua 让门禁失败：未扫描的文件不算干净。运行 `cigua doctor`：它会指明扫描器和修复方法。没有 `python3` 时该行为 `python3 not found: the pickle scanner ... needs it`，`python3` 低于 3.10 时为 `python3 is Python 3.9.6: the pickle scanner ... needs Python 3.10 or later`，它无法检查的模型文件会列为 `CG-SC-011` 发现项 |
| `cigua: command not found` | 使用 `./bin/cigua`，或把 `bin/` 加入您的 `PATH`：`export PATH="$PWD/bin:$PATH"`。安装脚本会打印安装路径（`./.cigua/bin/cigua`） |
| `cigua init` 对某个文件显示 `kept` | 文件已存在，`init` 从不覆盖。查看它，或运行 `cigua init --force` 替换它 |

## 您学到了什么

- `cigua scan` 发现有风险的 MCP 配置、被投毒的工具和技能、
  泄露的密钥以及恶意模型文件，并将每一项报告为一个检测 id。
- `cigua doctor` 检查安装并说明如何修复每个问题。
- `SecurityProfile` 门禁把发现项转化为退出码：`0` 通过，`1`
  失败，`2` Cigua 无法运行。
- `cigua init` 为仓库设置门禁和 GitHub Actions，
  `cigua baseline` 接受它已有的发现项。
- `cigua coverage` 基于证据显示什么受到保护、什么没有。

## 后续步骤

| 指南 | 您将做什么 |
|---|---|
| [扫描仓库并设置 CI 门禁](02-scan-in-ci.zh.md) | 调整门禁、添加您自己的规则，并在 pre-commit 和 GitHub Actions 中运行 Cigua |
| [保护 LLM 应用](03-protect-an-llm-app.zh.md) | 把运行时防护放在 LLM 前面 |
| [保护智能体](04-secure-an-agent.zh.md) | 控制智能体可以调用哪些工具 |
| [对您的应用做红队测试](05-red-team.zh.md) | 攻击您的应用并得到 0–100 的风险评分 |
| [资产清单与安全态势](06-inventory-and-posture.zh.md) | 查找代码库中的 AI 资产并检查其安全态势 |
| [使用控制台](07-console.zh.md) | 打开 Web 控制台 |
| [生成合规证据](08-compliance-evidence.zh.md) | 生成签名的证据报告 |

参考：[功能地图](../feature-map.md) · [架构](../architecture.md)。
