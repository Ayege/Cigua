# Install Cigua

Cigua is a set of Go binaries. Most people need only `cigua`, the command-line
tool. It scans repositories, gates CI, runs a local guard and opens the
console.

> **Note:** Cigua is pre-1.0, and v0.1.1 is its current release. Install it with
> the signed installer or the container image ([the release](#the-v011-release)),
> build [from source](#from-source), or use [`go install`](#with-go-install)
> or Homebrew (`brew install Ayege/tap/cigua`).

## From source

You need Go 1.21 or later, `git` and `make`. Go fetches the exact toolchain
Cigua pins, so an older Go 1.21+ is fine. Scanning model files also needs
Python 3.10 or later as `python3`, because the pickle scanner is a Python
script. Stock macOS has 3.9.

```sh
git clone https://github.com/Ayege/Cigua && cd Cigua
make build
./bin/cigua version
```

You should see the version, and the commit that the binary was built from
(a binary built outside a git checkout prints the version alone):

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` writes `cigua`, the broker, the built-in scanners and two
reference plugins to `bin/`. The guides need a few more binaries, listed in
[Before you start](guides/README.md#before-you-start).

To use `cigua` from anywhere, copy it onto your `PATH`:

```sh
sudo install -m 0755 bin/cigua /usr/local/bin/cigua
```

## With `go install`

If you only need the CLI and don't want a clone:

```sh
go install github.com/ayege/cigua/cmd/cigua@main
```

Go puts the binary in `$(go env GOPATH)/bin`. Use `@v0.1.1` for the
release and `@main` for the newest commit. A `cigua` built this way from
`v0.1.0` prints `0.0.0-dev` for `cigua version`; a later tag prints its own. The binary runs both reference scanners
itself ([ADR-0078](adr/0078-install-without-an-archive.md)); model files
still need `python3`.

> **Note:** the scan examples and the guides use files from the repository
> (`examples/`). With `go install`, point Cigua at your own project instead.

## The v0.1.1 release

Each gives the same `cigua`
with both reference scanners.

| Install | Command | Notes |
|---|---|---|
| Installer (Linux, macOS) | `curl -fsSLO https://raw.githubusercontent.com/Ayege/Cigua/v0.1.1/actions/install-cigua.sh` then `CIGUA_VERSION=0.1.1 sh install-cigua.sh` | Needs `curl` and `cosign`. Installs nothing unless the download matches the signed checksums. Puts `cigua` in `./.cigua/bin` |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.1 scan .` | Python is in the image. It runs as user 65532: on Linux, add `--user "$(id -u):$(id -g)"` for `cigua ci`, which writes `cigua.sarif` into the mounted folder |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.1` | As [above](#with-go-install) |
| Homebrew | `brew install Ayege/tap/cigua` | Homebrew on macOS or Linux; it installs `python@3.13` with it. The formula for v0.1.0 was written by hand from the release files; a later release updates the tap itself only once its upload is turned on ([guide 18](guides/18-cut-a-release.md)) |

## On Kubernetes

The Helm chart installs the guard, operator, worker and optional console:

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace
```

That is one guard (`guard.replicas: 1`), with its flow state in memory. For
more than one, or autoscaling, the guards must share that state: what one
marks or taints in its own memory, the other does not see. The chart deploys
no NATS, so it refuses to render them until you choose one of these:

- **Share the state** through your NATS 2.14 or later with JetStream:
  `--set guard.replicas=2 --set
  guard.flowStore.url=nats://nats.nats.svc:4222 --set
  guard.flowStore.hmacKeySecret=flow-keys`
  ([operations](operations.md#flow-state-across-replicas-nats-jetstream),
  with what it costs).
- **Accept per-replica state**: `--set guard.replicas=2 --set
  guard.flowRouting=accept-split`. A tool call that reaches another replica
  than the content its session read is then assessed as if the session were
  clean; not for agents with flow control.

The guard reaches its detector and extractor plugins over mTLS by default
(`plugins.tls`, [ADR-0046](adr/0046-plugin-output-is-untrusted.md)), with
certificates from cert-manager's csi-driver-spiffe. Install that first
([Plugin mTLS](#plugin-mtls)), or, on a development cluster such as a fresh
kind cluster, opt out:

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace --set plugins.tls=false
```

With the opt-out, the guard talks to its plugins in plaintext inside the
namespace; the NetworkPolicies still limit who can reach them, and the
install notes print a warning.

**A default install does not detect prompt injection or personal data.** It
runs the Coraza + CRS detector only. Add `--set mlDetectors.enabled=true` for
the ml-detectors plugin (2 CPUs and 4 to 6 GiB a pod,
[runtime guard](runtime-guard.md#ml-detectors-in-the-chart)). No release has
published its image yet: until one does, build
`plugins/ml-detectors/Dockerfile` from the repository root, push it to your
registry and set `mlDetectors.image.repository` and `mlDetectors.image.tag`.

**A public-facing chatbot must choose `untrusted`.** The chart's default profile
trusts the people who write the prompts: a prompt injection or jailbreak in the
user's own prompt is flagged and passes. That fits an assistant for your own
staff. If strangers use the application, install with

```sh
--set defaultProfile.spec.injection.userPrompts=untrusted
```

and such a prompt blocks. The install notes repeat this until you set it. With a
SecurityProfile of your own, set `spec.injection.userPrompts` there
([who wrote the text](runtime-guard.md#prompt-injection-who-wrote-the-text)). It
needs a detector for prompt injection, see above.

The guard's NetworkPolicy admits ext_proc only from the Envoy Gateway
namespace (`envoy-gateway-system`). If your gateway's proxies run elsewhere
(Envoy Gateway's Gateway namespace mode, another gateway), name them:
`--set-json 'guard.networkPolicy.extprocFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-gateway-ns"}}}]'`.

The metrics port (9090) of the guard and the broker is open only to the
Prometheus that scrapes it: by default the namespace named `monitoring`. If
your Prometheus runs elsewhere, name it, or its targets time out:
`--set-json 'guard.networkPolicy.metricsFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-prometheus-ns"}}}]'`.
`guard.networkPolicy.metricsFromAnySource=true` admits any pod again. See
[upgrades](operations.md#upgrades).

In an Istio ambient namespace (`istio.io/dataplane-mode=ambient`), ztunnel
carries pod-to-pod traffic as HBONE on TCP 15008 and sends the kubelet's
probes from `169.254.7.127`, which the policies would block: the pods would
not become ready. Set `networkPolicies.ambient=true` to admit both (an
ingress rule for 15008 and for the probe address on each policy that limits
ingress, and an egress rule for 15008 on the guard's). It is off by default
(B428). All of a peer's traffic then arrives on 15008, so the policies no
longer tell a pod's ports apart: the console, plugin, store and worker
policies admit 15008 only from the peers they already admit (the broker's:
the guard and `metricsFrom`), and the guard's from `extprocFrom`,
`scanAPIFrom`, the console and `metricsFrom`.

**The chart refuses ambient with `guard.networkPolicy.scanAPIFrom` empty or
`metricsFromAnySource: true`.** The guard's policy would then admit 15008
from any pod, so any meshed pod would reach ext_proc (9002), the Scan API
and the metrics (seen on a kind cluster with Istio 1.32.1 on 2026-12-29: a
meshed pod that is no gateway got an answer from 9002, and none from a
Coraza plugin's port). Set `scanAPIFrom` to the pods that call the Scan API:

```sh
--set networkPolicies.ambient=true \
--set-json 'guard.networkPolicy.scanAPIFrom=[{"podSelector":{"matchLabels":{"app":"my-app"}}}]'
```

If something else restricts who reaches the guard, set
`networkPolicies.ambientOpensGuardToAnyMeshPod=true` to install anyway. With
`scanAPIFrom` set, the peers it and `metricsFrom` name still reach every
guard port: ztunnel's mTLS authenticates the caller's mesh identity and
authorizes nothing, and a peer such as `namespaceSelector: {}` admits every
pod again. To separate the ports, add an Istio AuthorizationPolicy that
admits only the gateway on 9002 and only the scraper on 9090, or serve
ext_proc with `guard.extprocTLS`. The guard's HBONE egress reaches any meshed pod.

Every extractor is off by default (`extractors.*.enabled`), so this is what
the guard does with files until you enable one:

- **HTML** (a mail body, an MCP resource) is inspected as raw markup and
  reported with `CG-PI-006`: it passes, tool results included, unless a
  detector finds something in it. Nothing checks it for hidden elements.
  Enable `doc-extractor` for that check, or add the rule
  `{id: CG-PI-006, action: block}` to the profile's `detections` to refuse
  such HTML in tool calls and results; the strict example profile has it.
- **HTML the guard cannot read whole** (a charset it does not decode, a page
  over the size limit) and **every other file** (PDF, Office, images, audio)
  are refused in tool results and flagged in prompts and replies.

Details: [multimodal inspection](multimodal.md#html-without-an-extractor).

Policies (SecurityProfile, GatewayPolicy, AgentPolicy, AgentQuarantine, ResponsePlaybook)
count only in the release namespace, unless you list other namespaces in
`operator.policyNamespaces`, for example
`--set 'operator.policyNamespaces={cigua-system,platform-policies}'`
([ADR-0047](adr/0047-policy-namespaces.md)). The operator and the console
read them through a Role in each of those namespaces, so create every listed
namespace before the install (B217).

RedTeamCampaigns run only in `operator.campaignNamespaces` (default: the
release namespace), and `spec.image` must be a digest on
`operator.campaignImages` (default: the chart's image). Create each
campaign namespace before the install too
([ADR-0051](adr/0051-campaign-images-and-namespaces.md)).

Kyverno and Argo Workflows are optional. Without Kyverno, ScanPolicies are
not enforced and report `Ready=False` `KyvernoNotInstalled`
([ADR-0005](adr/0005-kyverno-imagevalidatingpolicy.md) amendment); without
Argo, RedTeamCampaigns report `ArgoNotInstalled`; without the PolicyReport
CRD, which Kyverno installs, posture findings are not published
([operations](operations.md#posture-policyreports-are-missing)). The rest of
the operator runs either way. Installed later, they are picked up within a
minute (PolicyReports at the next inventory run), without a restart
([operations](operations.md#a-scanpolicy-reports-kyvernonotinstalled)).

### Guard edge (mTLS)

By default the guard serves ext_proc in plaintext and trusts no peer, so
`helm install` works on a fresh cluster with no certificate source. Content
inspection works, but no request has an identity: once an AgentPolicy
exists, every tool call is blocked (`CG-AG-004`), and a route with a
credential audience refuses to inject one. The install notes say so.

To use agent identity, serve ext_proc with mTLS
([ADR-0042](adr/0042-authenticated-guard-edge.md)):

1. Give the guard a certificate with its SPIFFE id
   (`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`). By default the
   chart mounts the cert-manager csi-driver-spiffe volume of `broker.tls`;
   for a Secret with `tls.crt`, `tls.key` and `ca.crt`, set
   `--set-json 'guard.extprocTLS.volume={"secret":{"secretName":"cigua-guard-tls"}}'`.
2. Give the gateway a client certificate from a CA in that `ca.crt`, with
   the gateway's SPIFFE id as URI SAN. For Envoy Gateway,
   `deploy/gateway/envoy-gateway/gateway.yaml` shows the EnvoyProxy,
   cert-manager Certificate and BackendTLSPolicy.
3. Install with
   `--set guard.extprocTLS.enabled=true --set guard.extprocTLS.gatewayID=spiffe://cluster.local/ns/cigua-system/gateway/ai-gateway`.
   The chart refuses `enabled` without a `gatewayID`.

The guard then reads identity and `x-cigua-*` headers only from a peer with
that certificate. It reads the route from Envoy's `xds.route_name`
attribute, so the gateway config must request it
([runtime-guard.md](runtime-guard.md#guard-edge-ext_proc)). Envoy
Gateway's route names are keyed `<namespace>/<HTTPRoute>`, and AgentPolicy
rules name the MCP server that way.

The guard identifies callers by mTLS (`x-forwarded-client-cert`). To identify
them by a header that the gateway sets from a JWT claim instead, set
`guard.identityHeader` (off by default, B190). Read
[runtime-guard.md](runtime-guard.md#identity) first: the gateway must
overwrite the header on every request, and Envoy Gateway needs Envoy 1.40.0
or later for that. Either way, it needs `guard.extprocTLS.enabled`.

The guard runs the policy bundle embedded in its signed binary. To add your
own Rego rules, sign the directory and give the chart its ConfigMap and the
public key ([ADR-0045](adr/0045-signed-policy-bundles.md)):

```sh
cigua keygen --out policy                  # policy.key stays in CI; policy.pub goes to the chart
cigua policy sign my-rules/ --key policy.key
kubectl -n cigua-system create configmap my-rules --from-file=my-rules/
helm upgrade --install cigua deploy/helm/cigua -n cigua-system --reuse-values \
  --set guard.policyBundle.configMap=my-rules \
  --set-file guard.policyBundle.publicKey=policy.pub
```

Keep the rule directory flat: `kubectl create configmap --from-file=DIR`
packages regular files only, and "Any directory entries except regular
files are ignored (e.g. subdirectories, symlinks ...)" (kubectl reference,
kubernetes.io, read 2026-12-07), so a signed file in a subdirectory would be
reported missing.
The operator copies the ConfigMap into `cigua-guard-policy` only when its
`bundle.dsse` verifies and the rules compile, and records a
`PolicyBundleRefused` event otherwise. The guard verifies the copy again,
keeps its last good bundle when a reload fails, and keeps the newest
signed_at it loaded on an `emptyDir`, so a restarted guard container
refuses an older bundle (B232). An unsigned bundle needs
`guard.policyBundle.allowUnsigned=true`, which the guard reports as coverage
gap CG-POS-027.

Production setup, high availability and air-gapped installs are in
[operations](operations.md).

### Plugin mTLS

Each Cigua pod that talks to a plugin, and each plugin, gets an X.509-SVID
for its service account from csi-driver-spiffe:
`spiffe://<trust domain>/ns/<namespace>/sa/<service account>`. The guard
pins each plugin's id, and each plugin accepts only the guard (and the
Bench job). The steps below follow cert-manager's csi-driver-spiffe
installation guide
([read 2026-12-07](https://cert-manager.io/docs/usage/csi-driver-spiffe/installation/)).

1. Install cert-manager v1.15.0 or later with its default approver off. The
   guide calls this "vital": otherwise cert-manager's approver races with
   csi-driver-spiffe's.

   ```sh
   helm install cert-manager oci://quay.io/jetstack/charts/cert-manager \
     --namespace cert-manager --create-namespace --set crds.enabled=true --set disableAutoApproval=true
   ```

2. Create an issuer that can sign a custom URI SAN; ACME and SelfSigned
   issuers cannot. The guide's demo ClusterIssuer is a CA whose key lives in
   the cluster, so use your own CA in production. Because auto-approval is
   off, approve its CertificateRequest by hand:

   ```sh
   kubectl apply -f https://raw.githubusercontent.com/cert-manager/csi-driver-spiffe/ed646ccf28b1ecdf63f628bf16f1d350a9b850c1/deploy/example/clusterissuer.yaml
   cmctl approve -n cert-manager $(kubectl get cr -n cert-manager -ojsonpath='{.items[0].metadata.name}')
   ```

3. Install csi-driver-spiffe with the trust domain you give Cigua
   (`operator.trustDomain`, default `cluster.local`). Configure its CA
   bundle too. "By default, the CSI driver will only mount the Pod's
   private key and signed certificate"
   ([csi-driver-spiffe, read 2026-12-07](https://cert-manager.io/docs/usage/csi-driver-spiffe/)),
   and Cigua needs `ca.crt` to verify the other side:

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

4. Install Cigua as above, without the opt-out. Its pods mount
   `spiffe.csi.cert-manager.io` volumes. The chart lets their service
   accounts create CertificateRequests (Role `cigua-svid`), which
   csi-driver-spiffe requires of "all pods using csi-driver-spiffe".

csi-driver-spiffe renews each SVID before it expires, and Cigua reads the
files again for each new connection, so nothing restarts. To use cert-manager
Certificates with DNS names instead (one Secret per component), set
`plugins.overrides`; see the comment on `plugins` in the chart's
`values.yaml`. A detector the chart does not deploy needs its identity in
`guard.detectors[].identity`, and the guard's id
(`spiffe://<trust domain>/ns/<namespace>/sa/cigua-guard`) in its
`CIGUA_TLS_CLIENTS`.

## Keep it updated

Cigua's threat data updates without reinstalling: run `cigua intel sync`
daily ([how Cigua stays current](threat-intel.md)). Upgrade the binaries
for new detection logic and fixes, and read the
[changelog](https://github.com/Ayege/Cigua/blob/main/CHANGELOG.md) first:
before 1.0, a minor version can change flags and formats.

## Next steps

- [Get started](guides/01-getting-started.md): scan a repository and read
  your first findings.
- [FAQ](faq.md): what Cigua needs, what it sends, and how it compares to
  other tools.
