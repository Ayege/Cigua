<!-- translated from docs/install.md at 2ac7a5589929ab29325e5b9537e600012eec862b -->
# 安装 Cigua

Cigua 是一组 Go 二进制程序。大多数人只需要命令行工具
`cigua`。它扫描仓库、为 CI 设置门禁、运行本地防护并打开
控制台。

> **注意：**Cigua 处于 pre-1.0 阶段，v0.1.0 是它的首个发布版本。
> 请使用签名安装脚本或容器镜像安装（[发布版本](#the-v011-release)），
> [从源码](#from-source)构建，或使用 [`go install`](#with-go-install)
> 或 Homebrew（`brew install Ayege/tap/cigua`）。

## 从源码安装

您需要 Go 1.21 或更高版本、`git` 和 `make`。Go 会获取 Cigua
固定的确切工具链，因此较旧的 Go 1.21+ 也可以。扫描模型文件
还需要 Python 3.10 或更高版本（命令名为 `python3`），因为
pickle 扫描器是一个 Python 脚本。原装 macOS 自带的是 3.9。

```sh
git clone https://github.com/Ayege/Cigua && cd Cigua
make build
./bin/cigua version
```

您应该看到版本号，以及构建该二进制所用的提交
（在 git 检出目录之外构建的二进制只打印版本号）：

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` 将 `cigua`、broker、内置扫描器和两个参考插件写入
`bin/`。指南还需要另外几个二进制文件，列在
[开始之前](guides/README.zh.md#before-you-start)中。

要在任意位置使用 `cigua`，请把它复制到您的 `PATH` 中：

```sh
sudo install -m 0755 bin/cigua /usr/local/bin/cigua
```

## 使用 `go install`

如果您只需要 CLI，且不想克隆仓库：

```sh
go install github.com/ayege/cigua/cmd/cigua@main
```

Go 会把二进制放在 `$(go env GOPATH)/bin`。发布版本使用
`@v0.1.1`，最新提交使用 `@main`。以这种方式从 `v0.1.0`
构建的 `cigua`，执行 `cigua version` 时打印 `0.0.0-dev`；之后的
标签会打印各自的版本号。该二进制自身即可运行两个参考扫描器
（[ADR-0078](adr/0078-install-without-an-archive.md)）；模型文件
仍然需要 `python3`。

> **注意：**扫描示例和指南使用仓库中的文件
> （`examples/`）。使用 `go install` 时，请改为让 Cigua 指向您
> 自己的项目。

## v0.1.1 发布版本

每种方式都提供带有两个参考扫描器的
同一个 `cigua`。

| 安装方式 | 命令 | 备注 |
|---|---|---|
| 安装脚本（Linux、macOS） | `curl -fsSLO https://raw.githubusercontent.com/Ayege/Cigua/v0.1.1/actions/install-cigua.sh`，然后 `CIGUA_VERSION=0.1.1 sh install-cigua.sh` | 需要 `curl` 和 `cosign`。除非下载内容与签名的校验和一致，否则不安装任何东西。把 `cigua` 放在 `./.cigua/bin` |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.1 scan .` | 镜像中已包含 Python。它以用户 65532 运行：在 Linux 上，对会向挂载文件夹写入 `cigua.sarif` 的 `cigua ci`，请添加 `--user "$(id -u):$(id -g)"` |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.1` | 同[上文](#with-go-install) |
| Homebrew | `brew install Ayege/tap/cigua` | macOS 或 Linux 上的 Homebrew；它会一并安装 `python@3.13`。v0.1.0 的 formula 是根据发布文件手工编写的；之后的发布版本只有在开启其上传功能后才会自行更新 tap（[指南 18](guides/18-cut-a-release.md)） |

## 在 Kubernetes 上

Helm chart 安装防护、operator、worker 和可选的控制台：

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace
```

这样只有一个防护实例（`guard.replicas: 1`），其流状态保存在
内存中。若要多于一个或启用自动扩缩容，各防护实例必须共享该
状态：一个实例在自身内存中标记或污点化的内容，另一个实例
看不到。chart 不部署 NATS，因此在您选择以下方式之一之前，
它会拒绝渲染它们：

- **共享状态**，通过您自己的启用 JetStream 的 NATS 2.14 或更高
  版本：
  `--set guard.replicas=2 --set
  guard.flowStore.url=nats://nats.nats.svc:4222 --set
  guard.flowStore.hmacKeySecret=flow-keys`
  （[运维](operations.md#flow-state-across-replicas-nats-jetstream)，
  附其代价）。
- **接受按副本划分的状态**：`--set guard.replicas=2 --set
  guard.flowRouting=accept-split`。若一个工具调用到达的副本并非
  其会话读取内容的那个副本，则会按会话是干净的来评估；不适用于
  启用了流控制的智能体。

防护默认通过 mTLS 访问其检测器和提取器插件
（`plugins.tls`，[ADR-0046](adr/0046-plugin-output-is-untrusted.md)），
使用来自 cert-manager 的 csi-driver-spiffe 的证书。请先安装它
（[插件 mTLS](#plugin-mtls)），或者在开发集群（例如全新的 kind
集群）上选择关闭：

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace --set plugins.tls=false
```

关闭后，防护在命名空间内部以明文与其插件通信；
NetworkPolicy 仍然限制谁能访问它们，安装说明会打印一条警告。

**默认安装不检测提示注入或个人数据。**它只运行
Coraza + CRS 检测器。添加 `--set mlDetectors.enabled=true` 以启用
ml-detectors 插件（每个 pod 2 个 CPU 和 4 到 6 GiB，
[运行时防护](runtime-guard.md#ml-detectors-in-the-chart)）。目前
还没有任何发布版本发布过它的镜像：在此之前，请从仓库根目录
构建 `plugins/ml-detectors/Dockerfile`，推送到您的镜像仓库，并
设置 `mlDetectors.image.repository` 和 `mlDetectors.image.tag`。

**面向公众的聊天机器人必须选择 `untrusted`。**chart 的默认
配置档信任编写提示词的人：用户自己提示词中的提示注入或越狱
会被标记并放行。这适合面向您自己员工的助手。如果陌生人使用
该应用，请使用以下参数安装

```sh
--set defaultProfile.spec.injection.userPrompts=untrusted
```

这样此类提示词会被阻止。安装说明会不断重复这一提示，直到您
设置它。如果使用您自己的 SecurityProfile，请在其中设置
`spec.injection.userPrompts`
（[文本是谁写的](runtime-guard.md#prompt-injection-who-wrote-the-text)）。
这需要一个提示注入检测器，见上文。

防护的 NetworkPolicy 仅接受来自 Envoy Gateway 命名空间
（`envoy-gateway-system`）的 ext_proc。如果您网关的代理运行在
别处（Envoy Gateway 的 Gateway 命名空间模式，或其他网关），
请指明它们：
`--set-json 'guard.networkPolicy.extprocFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-gateway-ns"}}}]'`。

防护和 broker 的指标端口（9090）只对抓取它的 Prometheus 开放：
默认是名为 `monitoring` 的命名空间。如果您的 Prometheus 运行在
别处，请指明它，否则其抓取目标会超时：
`--set-json 'guard.networkPolicy.metricsFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-prometheus-ns"}}}]'`。
`guard.networkPolicy.metricsFromAnySource=true` 会重新放行任意
pod。参见[升级](operations.md#upgrades)。

在 Istio ambient 命名空间（`istio.io/dataplane-mode=ambient`）中，
ztunnel 以 HBONE 形式在 TCP 15008 上承载 pod 间流量，并从
`169.254.7.127` 发送 kubelet 的探针，这些都会被策略阻止：
pod 将无法就绪。设置 `networkPolicies.ambient=true` 可放行两者
（在每个限制入站的策略上，为 15008 和探针地址各添加一条入站
规则，并在防护的策略上添加一条 15008 出站规则）。默认关闭
（B428）。此后对端的所有流量都到达 15008，因此策略不再区分
pod 的端口：控制台、插件、存储和 worker 的策略仅接受它们已经
接受的对端访问 15008（broker 的：防护和 `metricsFrom`），防护的
策略则接受来自 `extprocFrom`、`scanAPIFrom`、控制台和
`metricsFrom` 的访问。

**当 `guard.networkPolicy.scanAPIFrom` 为空或
`metricsFromAnySource: true` 时，chart 拒绝 ambient。**否则防护的
策略会接受任意 pod 访问 15008，于是任何入网格的 pod 都能访问
ext_proc（9002）、Scan API 和指标（2026-12-29 在使用 Istio 1.32.1
的 kind 集群上观察到：一个并非网关的入网格 pod 从 9002 得到了
应答，而从 Coraza 插件的端口没有）。请将 `scanAPIFrom` 设置为
调用 Scan API 的 pod：

```sh
--set networkPolicies.ambient=true \
--set-json 'guard.networkPolicy.scanAPIFrom=[{"podSelector":{"matchLabels":{"app":"my-app"}}}]'
```

如果有其他机制限制谁能访问防护，可设置
`networkPolicies.ambientOpensGuardToAnyMeshPod=true` 强行安装。设置
`scanAPIFrom` 之后，它和 `metricsFrom` 指定的对端仍能访问防护的
每一个端口：ztunnel 的 mTLS 只认证调用方的网格身份，不做任何
授权，而 `namespaceSelector: {}` 这样的对端会重新放行所有
pod。要分隔端口，请添加一个 Istio AuthorizationPolicy，只允许
网关访问 9002、只允许抓取器访问 9090，或用
`guard.extprocTLS` 提供 ext_proc。防护的 HBONE 出站可达任意
入网格的 pod。

每个提取器默认都关闭（`extractors.*.enabled`），因此在您启用
某一个之前，防护对文件的处理方式如下：

- **HTML**（邮件正文、MCP 资源）按原始标记检查，并以
  `CG-PI-006` 报告：它会通过，工具结果也一样，除非某个检测器
  在其中发现问题。没有任何东西检查其中的隐藏元素。启用
  `doc-extractor` 以进行该检查，或向配置档的 `detections` 添加
  规则 `{id: CG-PI-006, action: block}`，以在工具调用和结果中
  拒绝此类 HTML；strict 示例配置档中带有该规则。
- **防护无法完整读取的 HTML**（它无法解码的字符集、超过大小
  限制的页面）以及**所有其他文件**（PDF、Office、图像、音频）
  在工具结果中会被拒绝，在提示词和回复中会被标记。

详情：[多模态检查](multimodal.md#html-without-an-extractor)。

策略（SecurityProfile、GatewayPolicy、AgentPolicy、AgentQuarantine、ResponsePlaybook）
仅在发布命名空间中生效，除非您在
`operator.policyNamespaces` 中列出其他命名空间，例如
`--set 'operator.policyNamespaces={cigua-system,platform-policies}'`
（[ADR-0047](adr/0047-policy-namespaces.md)）。operator 和控制台
通过每个这些命名空间中的 Role 读取它们，因此请在安装前创建
列出的每个命名空间（B217）。

RedTeamCampaign 仅在 `operator.campaignNamespaces`（默认：发布
命名空间）中运行，且 `spec.image` 必须是
`operator.campaignImages` 上的某个摘要（默认：chart 的镜像）。
同样请在安装前创建每个活动命名空间
（[ADR-0051](adr/0051-campaign-images-and-namespaces.md)）。

Kyverno 和 Argo Workflows 是可选的。没有 Kyverno 时，
ScanPolicy 不会被强制执行，并报告 `Ready=False`
`KyvernoNotInstalled`
（[ADR-0005](adr/0005-kyverno-imagevalidatingpolicy.md) 修订）；没有
Argo 时，RedTeamCampaign 报告 `ArgoNotInstalled`；没有
PolicyReport CRD（由 Kyverno 安装）时，安全态势发现项不会发布
（[运维](operations.md#posture-policyreports-are-missing)）。无论
如何，operator 的其余部分照常运行。后续安装的这些组件会在
一分钟内被识别（PolicyReport 在下一次资产清单运行时），无需
重启
（[运维](operations.md#a-scanpolicy-reports-kyvernonotinstalled)）。

### 防护边缘（mTLS）

默认情况下，防护以明文提供 ext_proc 且不信任任何对端，因此
`helm install` 在没有证书来源的全新集群上也能运行。内容检查
可以工作，但请求都没有身份：一旦存在 AgentPolicy，每个工具
调用都会被阻止（`CG-AG-004`），带凭据受众的路由会拒绝注入
凭据。安装说明会指出这一点。

要使用智能体身份，请用 mTLS 提供 ext_proc
（[ADR-0042](adr/0042-authenticated-guard-edge.md)）：

1. 给防护一个带有其 SPIFFE id 的证书
   （`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`）。默认
   情况下 chart 挂载 `broker.tls` 的 cert-manager
   csi-driver-spiffe 卷；若使用含 `tls.crt`、`tls.key` 和
   `ca.crt` 的 Secret，请设置
   `--set-json 'guard.extprocTLS.volume={"secret":{"secretName":"cigua-guard-tls"}}'`。
2. 给网关一个由该 `ca.crt` 中某个 CA 签发的客户端证书，以网关的
   SPIFFE id 作为 URI SAN。对于 Envoy Gateway，
   `deploy/gateway/envoy-gateway/gateway.yaml` 展示了 EnvoyProxy、
   cert-manager Certificate 和 BackendTLSPolicy。
3. 使用以下参数安装
   `--set guard.extprocTLS.enabled=true --set guard.extprocTLS.gatewayID=spiffe://cluster.local/ns/cigua-system/gateway/ai-gateway`。
   chart 拒绝没有 `gatewayID` 的 `enabled`。

此后，防护仅从持有该证书的对端读取身份和 `x-cigua-*` 头部。
它从 Envoy 的 `xds.route_name` 属性读取路由，因此网关配置必须
请求该属性
（[runtime-guard.md](runtime-guard.md#guard-edge-ext_proc)）。Envoy
Gateway 的路由名称以 `<namespace>/<HTTPRoute>` 为键，
AgentPolicy 规则也以这种方式命名 MCP 服务器。

防护通过 mTLS 识别调用方（`x-forwarded-client-cert`）。若要改为
用网关根据 JWT 声明设置的头部来识别它们，请设置
`guard.identityHeader`（默认关闭，B190）。请先阅读
[runtime-guard.md](runtime-guard.md#identity)：网关必须在每个请求
上覆盖该头部，Envoy Gateway 为此需要 Envoy 1.40.0 或更高版本。
无论哪种方式，都需要 `guard.extprocTLS.enabled`。

防护运行嵌入在其签名二进制中的策略 bundle。要添加您自己的
Rego 规则，请对目录签名，并向 chart 提供其 ConfigMap 和公钥
（[ADR-0045](adr/0045-signed-policy-bundles.md)）：

```sh
cigua keygen --out policy                  # policy.key stays in CI; policy.pub goes to the chart
cigua policy sign my-rules/ --key policy.key
kubectl -n cigua-system create configmap my-rules --from-file=my-rules/
helm upgrade --install cigua deploy/helm/cigua -n cigua-system --reuse-values \
  --set guard.policyBundle.configMap=my-rules \
  --set-file guard.policyBundle.publicKey=policy.pub
```

请保持规则目录为扁平结构：`kubectl create configmap --from-file=DIR`
只打包常规文件，且“Any directory entries except regular
files are ignored (e.g. subdirectories, symlinks ...)”（kubectl 参考
文档，kubernetes.io，2026-12-07 查阅），因此子目录中的已签名
文件会被报告为缺失。
operator 仅在 ConfigMap 的 `bundle.dsse` 验证通过且规则可编译时，
才把它复制到 `cigua-guard-policy`，否则记录一个
`PolicyBundleRefused` 事件。防护会再次验证该副本，在重新加载
失败时保留上一个完好的 bundle，并将其加载过的最新 signed_at
保存在 `emptyDir` 上，因此重启后的防护容器会拒绝更旧的
bundle（B232）。未签名的 bundle 需要
`guard.policyBundle.allowUnsigned=true`，防护会将其报告为覆盖缺口
CG-POS-027。

生产环境部署、高可用和离线（air-gapped）安装见
[运维](operations.md)。

### 插件 mTLS

每个与插件通信的 Cigua pod 以及每个插件，都会从
csi-driver-spiffe 为其服务账号获得一个 X.509-SVID：
`spiffe://<trust domain>/ns/<namespace>/sa/<service account>`。防护
固定每个插件的 id，每个插件只接受防护（和 Bench 作业）。以下
步骤遵循 cert-manager 的 csi-driver-spiffe 安装指南
（[2026-12-07 查阅](https://cert-manager.io/docs/usage/csi-driver-spiffe/installation/)）。

1. 安装 cert-manager v1.15.0 或更高版本，并关闭其默认审批器。
   该指南称这一点“vital”（至关重要）：否则 cert-manager 的审批器
   会与 csi-driver-spiffe 的审批器发生竞争。

   ```sh
   helm install cert-manager oci://quay.io/jetstack/charts/cert-manager \
     --namespace cert-manager --create-namespace --set crds.enabled=true --set disableAutoApproval=true
   ```

2. 创建一个能签发自定义 URI SAN 的 issuer；ACME 和 SelfSigned
   issuer 不行。该指南的演示 ClusterIssuer 是一个私钥存放在
   集群中的 CA，因此在生产环境中请使用您自己的 CA。由于自动
   审批已关闭，请手动批准它的 CertificateRequest：

   ```sh
   kubectl apply -f https://raw.githubusercontent.com/cert-manager/csi-driver-spiffe/ed646ccf28b1ecdf63f628bf16f1d350a9b850c1/deploy/example/clusterissuer.yaml
   cmctl approve -n cert-manager $(kubectl get cr -n cert-manager -ojsonpath='{.items[0].metadata.name}')
   ```

3. 使用您给 Cigua 的信任域（`operator.trustDomain`，默认
   `cluster.local`）安装 csi-driver-spiffe。同时配置其 CA
   bundle。“By default, the CSI driver will only mount the Pod's
   private key and signed certificate”
   （[csi-driver-spiffe，2026-12-07 查阅](https://cert-manager.io/docs/usage/csi-driver-spiffe/)），
   而 Cigua 需要 `ca.crt` 来验证对端：

   ```sh
   helm upgrade -i -n cert-manager cert-manager-csi-driver-spiffe \
     oci://quay.io/jetstack/charts/cert-manager-csi-driver-spiffe --wait \
     --set app.trustDomain=cluster.local \
     --set app.issuer.name=csi-driver-spiffe-ca --set app.issuer.kind=ClusterIssuer --set app.issuer.group=cert-manager.io \
     --set "app.driver.volumes[0].name=root-cas" \
     --set "app.driver.volumes[0].secret.secretName=csi-driver-spiffe-ca" \
     --set "app.driver.volumeMounts[0].name=root-cas" \
     --set "app.driver.volumeMounts[0].mountPath=/var/run/secrets/cert-manager-csi-driver-spiffe" \
     --set "app.driver.sourceCABundle=/var/run/secrets/cert-manager-csi-driver-spiffe/ca.crt"
   ```

4. 按上文安装 Cigua，不使用关闭选项。它的 pod 会挂载
   `spiffe.csi.cert-manager.io` 卷。chart 允许其服务账号创建
   CertificateRequest（Role `cigua-svid`），这是
   csi-driver-spiffe 对“all pods using csi-driver-spiffe”的要求。

csi-driver-spiffe 在每个 SVID 过期前续期，Cigua 在每个新连接时
重新读取文件，因此无需重启任何东西。若要改用带 DNS 名称的
cert-manager Certificate（每个组件一个 Secret），请设置
`plugins.overrides`；参见 chart 的 `values.yaml` 中关于 `plugins`
的注释。chart 未部署的检测器需要在
`guard.detectors[].identity` 中指定其身份，并在其
`CIGUA_TLS_CLIENTS` 中加入防护的 id
（`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`）。

## 保持更新

Cigua 的威胁数据无需重新安装即可更新：每天运行
`cigua intel sync`（[Cigua 如何保持最新](threat-intel.md)）。要获得
新的检测逻辑和修复，请升级二进制文件，并先阅读
[变更日志](https://github.com/Ayege/Cigua/blob/main/CHANGELOG.md)：
在 1.0 之前，次版本号变更也可能改变命令行参数和格式。

## 后续步骤

- [入门](guides/01-getting-started.zh.md)：扫描一个仓库并阅读您的
  首批发现项。
- [常见问题](faq.zh.md)：Cigua 需要什么、发送什么，以及与其他
  工具的比较。
