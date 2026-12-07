# Install Cigua

Cigua is a set of Go binaries. Most people need only `cigua`, the command-line
tool. It scans repositories, gates CI, runs a local guard and opens the
console.

> **Note:** Cigua is pre-1.0 and has no tagged release yet. Until v0.1, build
> from source or use `go install`. Release binaries and container images will
> appear on the [releases page](https://github.com/Ayege/Cigua/releases) with
> v0.1.

## From source

You need Go 1.21 or later, `git` and `make`. Go fetches the exact toolchain
Cigua pins, so an older Go 1.21+ is fine.

```sh
git clone https://github.com/Ayege/Cigua && cd Cigua
make build
./bin/cigua version
```

You should see:

```text
cigua 0.0.0-dev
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

Go puts the binary in `$(go env GOPATH)/bin`. Use `@latest` instead of
`@main` once a release is tagged.

> **Note:** the scan examples and the guides use files from the repository
> (`examples/`). With `go install`, point Cigua at your own project instead.

## On Kubernetes

The Helm chart installs the guard, operator, worker and optional console:

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace
```

The guard's NetworkPolicy admits ext_proc only from the Envoy Gateway
namespace (`envoy-gateway-system`). If your gateway's proxies run elsewhere
(Envoy Gateway's Gateway namespace mode, another gateway), name them:
`--set-json 'guard.networkPolicy.extprocFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-gateway-ns"}}}]'`.

Policies (SecurityProfile, GatewayPolicy, AgentPolicy, AgentQuarantine)
count only in the release namespace, unless you list other namespaces in
`operator.policyNamespaces`, for example
`--set 'operator.policyNamespaces={cigua-system,platform-policies}'`
([ADR-0047](adr/0047-policy-namespaces.md)). The operator and the console
read them through a Role in each of those namespaces, so create every listed
namespace before the install (B217).

The guard identifies callers by mTLS (`x-forwarded-client-cert`). To identify
them by a header that the gateway sets from a JWT claim instead, set
`guard.identityHeader` (off by default, B190). Read
[runtime-guard.md](runtime-guard.md#identity) first: the gateway must
overwrite the header on every request, and Envoy Gateway needs Envoy 1.40.0
or later for that.

The guard runs the policy bundle embedded in its signed binary. To add your
own Rego rules, sign the directory and give the chart its ConfigMap and the
public key ([ADR-0045](adr/0045-signed-policy-bundles.md)):

```sh
cigua keygen --out policy                  # policy.key stays in CI; policy.pub goes to the chart
cigua policy sign my-rules/ --key policy.key
kubectl -n cigua-system create configmap my-rules --from-file=my-rules/
helm upgrade --install cigua deploy/helm/cigua -n cigua-system \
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
`PolicyBundleRefused` event otherwise. The guard verifies the copy again and
keeps its last good bundle when a reload fails. An unsigned bundle needs
`guard.policyBundle.allowUnsigned=true`, which the guard reports as coverage
gap CG-POS-027.

Production setup, high availability and air-gapped installs are in
[operations](operations.md).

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
