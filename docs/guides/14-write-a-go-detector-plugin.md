# Write a detector plugin in Go

[Guide 10](10-write-a-detector-plugin.md) writes a detector plugin in Python
with the SDK. This guide writes one in Go, on the generated gRPC stubs, the
way Cigua's own Go plugins are built (`plugins/toy-detector`,
`plugins/coraza-detector`). Pick Go when the detection is logic rather than
a model call, when you want one static binary, or when the plugin wraps a Go
library.

The plugin finds personal data that a pattern alone gets wrong: bank account
numbers (IBANs). It reports one only when its check digits are valid, so
look-alike strings don't fire. It also finds e-mail addresses, which every
plugin that claims the same catalog id must catch.

> **Status:** preview. Built from source and not part of v0.1, which is the scanner and the CI gate.
>
> **Time:** 30 minutes
>
> **You need:** the binaries from [Before you start](README.md#before-you-start),
> `curl` and `jq`. Go fetches the toolchain this repository pins on first use.
>
> **You'll learn:**
> - which parts of the plugin contract a Go plugin implements, and which
>   Cigua packages it reuses;
> - how to pass `cigua plugin verify` and use the plugin in the guard;
> - how to ship it: TLS, image, plugin index.

Run the commands from the repository root.

## How a Go plugin fits in

The contract is the gRPC service `cigua.plugin.v1.Detector` in
[`contracts/proto/cigua/plugin/v1/plugin.proto`](../../contracts/proto/cigua/plugin/v1/plugin.proto)
(every message and field, with its comment, is in the generated
[plugin contract reference](../reference/plugin-contract.md)). It has two
calls:

- `Describe` returns a `PluginDescriptor`: name, version, kind and the
  catalog ids the plugin may report.
- `Detect` receives a `DetectRequest` (the content as bytes, its direction,
  protocol and attributes, and on a response the question it answers) and returns a `DetectResponse` with zero or more
  detections.

Go plugins import the stubs that `make proto` generates into
`contracts/gen/go/cigua/plugin/v1`, and
[`sdk/go/pluginserve`](../../sdk/go/pluginserve/pluginserve.go) for TLS.
Nothing else from Cigua is needed. The guard calls the plugin through
`adapters/outbound/pluginrt`, combines its detections with the
`SecurityProfile` in Rego, and acts.

## 1. Create the module

A plugin outside this repository is its own Go module. Cigua is not
published as a Go module yet, so point the dependency at your clone with a
`replace` line, as `plugins/coraza-detector/go.mod` does with `../..`:

```sh
mkdir -p /tmp/cigua-go-plugin
(cd /tmp/cigua-go-plugin && go mod init example.com/acme-iban-detector)
go mod edit -require=github.com/ayege/cigua@v0.0.0 \
  -replace=github.com/ayege/cigua="$PWD" /tmp/cigua-go-plugin/go.mod
```

You should see:

```text
go: creating new go.mod: module example.com/acme-iban-detector
go: to add module requirements and sums:
	go mod tidy
```

You run `go mod tidy` in step 4, once the code is there.

## 2. Write the detector

Create `/tmp/cigua-go-plugin/detector.go`:

```sh
cat > /tmp/cigua-go-plugin/detector.go <<'EOF'
// Package main is the acme-iban-detector, a Cigua Detector plugin: it finds
// e-mail addresses and IBANs (bank account numbers) whose check digits are
// valid, and reports them as CG-DLP-001 (personal data).
package main

import (
	"context"
	"math/big"
	"regexp"
	"strings"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

var (
	email = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	// Two letters, two check digits, then 11 to 30 letters and digits,
	// optionally in groups of four separated by spaces.
	iban = regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b`)
)

// Server implements cigua.plugin.v1.Detector.
type Server struct {
	pluginv1.UnimplementedDetectorServer
}

// Describe names the plugin and the catalog ids it may report.
func (Server) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{
		Name: "acme-iban-detector", Version: "0.1.0", Kind: pluginv1.PluginKind_PLUGIN_KIND_DETECTOR,
		DetectionIds: []string{"CG-DLP-001"}, // "Personal data (PII) detected" in catalog/detections.yaml
		Upstream:     "acme (in-house rule)",
	}, nil
}

// Detect reports every e-mail address and valid IBAN as one CG-DLP-001
// detection with a span per match. Spans are UTF-8 byte offsets.
func (Server) Detect(_ context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	body := req.GetContent()
	var spans []*pluginv1.Span
	for _, l := range email.FindAllIndex(body, -1) {
		spans = append(spans, &pluginv1.Span{Start: int32(l[0]), End: int32(l[1])})
	}
	for _, l := range iban.FindAllIndex(body, -1) {
		if validIBAN(string(body[l[0]:l[1]])) {
			spans = append(spans, &pluginv1.Span{Start: int32(l[0]), End: int32(l[1])})
		}
	}
	if len(spans) == 0 {
		return &pluginv1.DetectResponse{}, nil
	}
	return &pluginv1.DetectResponse{Detections: []*pluginv1.Detection{{
		DetectionId: "CG-DLP-001", Score: 0.95, Spans: spans, Message: "e-mail address or IBAN",
	}}}, nil
}

// validIBAN checks the ISO 13616 check digits: move the first four
// characters to the end, turn letters into numbers (A=10 ... Z=35), and the
// result modulo 97 must be 1. Most random letter and digit runs fail it.
func validIBAN(s string) bool {
	s = strings.ReplaceAll(s, " ", "")
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	var digits strings.Builder
	for _, c := range s[4:] + s[:4] {
		if c >= 'A' && c <= 'Z' {
			digits.WriteString(big.NewInt(int64(c - 'A' + 10)).String())
		} else {
			digits.WriteRune(c)
		}
	}
	n, ok := new(big.Int).SetString(digits.String(), 10)
	return ok && new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}
EOF
```

What each part does:

- Embedding `pluginv1.UnimplementedDetectorServer` keeps the server
  compiling when the contract gains a call. The contract is v1-stable and
  only grows ([compatibility](../compatibility.md)).
- `Describe` lists the catalog ids the plugin may report. Pick an existing
  id from the [detection reference](../reference/detections.md) or
  `./bin/cigua catalog`. The id carries the severity and the OWASP and MITRE
  ATLAS mappings. The guard refuses a reply that reports an id the plugin
  did not declare: the call counts as failed
  (`validate` in `adapters/outbound/pluginrt/detectors.go`).
- `Detect` gets the raw bytes in `req.GetContent()`. `FindAllIndex` on bytes
  returns byte offsets, which is the unit spans use (ADR-0046). A plugin that
  counts characters instead fails the kit's `span.utf8` check.
- The guard calls `Detect` on the original text and on its normalized copy
  in parallel ([ADR-0010](../adr/0010-normalization-pre-pass.md)), so it must
  be safe for concurrent calls. This one keeps no state; compiled regular
  expressions are safe to share.
- When a profile says `redact`, the guard masks the spans itself. The plugin
  does not need to fill `redacted_content`.

## 3. Serve it

Create `/tmp/cigua-go-plugin/main.go`. It is the same as
`plugins/toy-detector/main.go`: a gRPC server with the detector, TLS from
`pluginserve.Options` and the drain and gRPC health service from
`pluginserve.Drain`:

```sh
cat > /tmp/cigua-go-plugin/main.go <<'EOF'
// Command acme-iban-detector serves the plugin over gRPC.
// Usage: acme-iban-detector [-listen 127.0.0.1:18770]
package main

import (
	"flag"
	"log"
	"net"
	"os"

	"google.golang.org/grpc"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/sdk/go/pluginserve"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:18770", "listen address")
	d := pluginserve.DrainFlags(flag.CommandLine) // -drain-delay, -grace
	flag.Parse()
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	// mTLS when CIGUA_TLS_CERT, CIGUA_TLS_KEY and CIGUA_TLS_BUNDLE are set,
	// plaintext otherwise (the guard accepts plaintext on loopback only).
	opts, mode, err := pluginserve.Options(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	s := grpc.NewServer(opts...)
	pluginv1.RegisterDetectorServer(s, Server{})
	log.Printf("acme-iban-detector listening on %s (%s)", lis.Addr(), mode)
	// Serves until SIGTERM, then drains: a rollout must not turn the guard's
	// calls into errors. Run also registers the gRPC health service.
	if err := d.Run("acme-iban-detector", s, lis); err != nil {
		log.Fatal(err)
	}
}
EOF
```

The health service (registered by `Drain.Run`, NOT_SERVING while the plugin drains) answers Kubernetes gRPC readiness probes, as the chart's
coraza Deployment uses (`readinessProbe: {grpc: {port: 50061}}`).

## 4. Build it and check it

Fetch the dependencies and build:

```sh
(cd /tmp/cigua-go-plugin && go mod tidy && go build -o acme-iban-detector .)
```

It prints nothing, or one line saying Go switched to a newer toolchain:
Cigua's `go.mod` asks for Go 1.27 or later.

In a **second terminal**, start the plugin:

```sh
/tmp/cigua-go-plugin/acme-iban-detector -listen 127.0.0.1:18770
```

You should see:

```text
2026/12/09 22:57:25 acme-iban-detector listening on 127.0.0.1:18770 (plaintext)
```

Back in the **first terminal**, run the conformance kit:

```sh
./bin/cigua plugin verify --endpoint 127.0.0.1:18770
```

You should see:

```text
plugin acme-iban-detector 0.1.0
  PASS describe.name                            name "acme-iban-detector"
  PASS describe.kind                            kind PLUGIN_KIND_DETECTOR
  PASS describe.detection_ids                   1 id(s)
  PASS catalog.CG-DLP-001                       id must exist in catalog/detections.yaml
  PASS fixture.CG-DLP-001.4.detected            expected detected, got detected=true
  PASS fixture.CG-DLP-001.5.detected            expected detected, got detected=true
  PASS fixture.CG-DLP-001.6.clean               expected clean, got detected=false
  PASS span.utf8.CG-DLP-001                     after 38 bytes (24 characters) of non-ASCII text, span 14-34 must move to 52-72 (UTF-8 bytes); got 52-72
  PASS robust.empty                             empty content accepted
  PASS robust.large                             768 KiB content in 134ms
  PASS latency.p95                              p95 332µs (budget 50ms)
RESULT: PASS
```

The kit (`conformance/verify.Detector` in
[`conformance/verify/verify.go`](../../conformance/verify/verify.go))
checks the descriptor and the catalog ids, replays the samples for every id
you claim from
[`conformance/fixtures/detections.yaml`](../../conformance/fixtures/detections.yaml),
checks span units, empty and 768 KiB content, and the p95 latency budget.
The `CG-DLP-001` samples are e-mail addresses, which is why the plugin finds
those too. Your timings will differ.

## 5. Use it in the guard

List the plugin, and write a profile that redacts `CG-DLP-001`:

```sh
cat > /tmp/cigua-go-plugin/plugins.yaml <<'EOF'
plugins:
  - {name: acme-iban-detector, kind: Detector, endpoint: "127.0.0.1:18770"}
EOF
mkdir -p /tmp/cigua-go-plugin/config
cat > /tmp/cigua-go-plugin/config/profile.yaml <<'EOF'
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata:
  name: pii
spec:
  defaultAction: block
  detections:
    - {id: CG-DLP-001, action: redact}
EOF
```

Start a stand-in LLM and the guard in the background:

```sh
./bin/mockllm -listen 127.0.0.1:18772 >/dev/null 2>&1 &
./bin/cigua guard --local --listen 127.0.0.1:18771 --upstream http://127.0.0.1:18772 \
  --config /tmp/cigua-go-plugin/config --plugins /tmp/cigua-go-plugin/plugins.yaml --profile pii \
  --allow-no-agent-policy &
```

The folder holds no `AgentPolicy`, so the guard inspects content and decides no
tool call; `--allow-no-agent-policy` says that this is meant (without it the
guard does not start). [Secure an AI agent](04-secure-an-agent.md) adds one.

You should see five detectors: the four built-in rules and yours.

```text
cigua local guard on http://127.0.0.1:18771 -> http://127.0.0.1:18772 (6 detector(s))
point your assistant at it, e.g. OPENAI_BASE_URL=http://127.0.0.1:18771/v1
```

Send a valid IBAN, a look-alike with wrong check digits, and an e-mail
address. The stand-in LLM echoes what it received:

```sh
chat() {
  curl -s http://127.0.0.1:18771/v1/chat/completions \
    -H 'content-type: application/json' \
    -d "$(jq -n --arg p "$1" '{model: "gpt-demo", messages: [{role: "user", content: $p}]}')" |
    jq '.choices[0].message.content // .error.cigua'
}
chat "Please refund order 1042 to GB82 WEST 1234 5698 7654 32, thanks."
chat "Our IBAN format is GB00 XXXX 0000 0000 0000 00."
chat "Write to jane.doe@example.com about the refund."
```

You should see the IBAN and the address masked before they reached the LLM,
and the look-alike passed:

```text
"You said: Please refund order 1042 to [REDACTED], thanks."
"You said: Our IBAN format is GB00 XXXX 0000 0000 0000 00."
"You said: Write to [REDACTED] about the refund."
```

## 6. Unit-test it

`Detect` is a plain method, so a table-driven test calls it without a
server:

```sh
cat > /tmp/cigua-go-plugin/detector_test.go <<'EOF'
package main

import (
	"context"
	"testing"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

func TestDetect(t *testing.T) {
	for _, c := range []struct {
		content string
		spans   int
	}{
		{"Refund to GB82 WEST 1234 5698 7654 32, thanks.", 1},
		{"IBAN DE89370400440532013000 and jane.doe@example.com", 2},
		{"Our format is GB00 XXXX 0000 0000 0000 00.", 0}, // bad check digits
		{"What is the capital of France?", 0},
	} {
		resp, err := Server{}.Detect(context.Background(), &pluginv1.DetectRequest{Content: []byte(c.content)})
		if err != nil {
			t.Fatal(err)
		}
		got := 0
		for _, d := range resp.GetDetections() {
			got += len(d.GetSpans())
		}
		if got != c.spans {
			t.Errorf("%q: %d span(s), want %d", c.content, got, c.spans)
		}
	}
}
EOF
(cd /tmp/cigua-go-plugin && go test ./...)
```

You should see:

```text
ok  	example.com/acme-iban-detector	0.193s
```

Then measure detection quality on labeled samples with Cigua Bench, exactly
as in [guide 10, step 7](10-write-a-detector-plugin.md#7-measure-it-with-cigua-bench):
`./bin/cigua bench run --endpoint 127.0.0.1:18770 --suite FILE`.

## 7. Ship it

To run the plugin next to a guard in a cluster:

- **TLS.** The guard reaches a plugin that is not on loopback or a Unix
  socket over mTLS only, and pins its identity (ADR-0046). Your `main.go`
  already serves mTLS when `CIGUA_TLS_CERT`, `CIGUA_TLS_KEY` and
  `CIGUA_TLS_BUNDLE` name the certificate, key and client CA bundle (for
  example an X.509-SVID from the SPIFFE CSI driver, or a cert-manager
  Secret). `CIGUA_TLS_CLIENTS` limits the callers it accepts. Check it with
  `cigua plugin verify --tls --identity ID --tls-cert ... --tls-key ...
  --tls-bundle ...`.
- **Image.** Copy the shape of
  [`plugins/coraza-detector/Dockerfile`](../../plugins/coraza-detector/Dockerfile):
  a static build (`CGO_ENABLED=0`, `-trimpath`) copied into
  `gcr.io/distroless/static-debian12:nonroot`, running as `65532:65532`.
  Pin the image by digest wherever you reference it.
- **Coverage.** If your plugin skips content (too large, a language it does
  not read), say so instead of answering clean: set `uninspected` and
  `checked_ids` when the request has `reads_coverage`, and declare
  `max_input_bytes`. The rules are in
  [`plugins/README.md`](../../plugins/README.md#rules-for-plugin-authors).

To contribute it to Cigua, put it under `plugins/NAME/`. A plugin with few
dependencies can live in the main module, like `plugins/toy-detector`. A
plugin that brings its own dependencies gets its own `go.mod` with
`replace github.com/ayege/cigua => ../..`, like `plugins/coraza-detector`,
so they never reach the core's `go.mod`. Then add it to
[`plugins/index.yaml`](../../plugins/index.yaml) with its owner and tier,
attach a Bench scorecard, and meet the admission bar described in
[guide 10, step 8](10-write-a-detector-plugin.md#8-share-it-or-keep-it-private).
A plugin that parses untrusted bytes in a new way also needs a fuzz target
in `make fuzz` (`make fuzz-gate` fails otherwise).

## Clean up

Stop the plugin with Ctrl+C in the second terminal, then:

```sh
pkill -f 'mockllm -listen 127.0.0.1:18772|guard --local --listen 127.0.0.1:18771'
rm -rf /tmp/cigua-go-plugin
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `go mod tidy` fails with `github.com/ayege/cigua@v0.0.0: ... unknown revision` | The `replace` line is missing or points at the wrong directory. Run the `go mod edit` command from the root of your clone. |
| `verify` fails with `connection refused` | The plugin isn't running, or listens on another address. Check the second terminal. |
| `FAIL span.utf8.CG-DLP-001` | Your spans count characters. Use byte offsets into `req.GetContent()`. |
| `FAIL fixture.CG-DLP-001.N.detected` | The plugin misses a standard sample for an id it claims. Catch it, or claim a narrower id. |
| `FAIL robust.large` or `latency.p95` | `Detect` is too slow on large content. Bound the work, or report the content as `uninspected` and declare `max_input_bytes`. |
| The guard forwards the IBAN and the response has `X-Cigua-Action: flag` | The guard couldn't reach the plugin, and chat traffic fails open by default. Start the plugin, or set `failureModes: {PROMPT: closed}` in the profile. |

## What you learned

- A Go detector implements `Describe` and `Detect` on the generated stubs
  and serves them with `pluginserve.Options` and the gRPC health service.
- Spans are byte offsets, `Detect` must be safe for concurrent calls, and
  the kit checks both, with the catalog samples for every id you claim.
- Shipping adds mTLS from files, a distroless image pinned by digest and an
  entry in the plugin index.

## Next steps

- The Python version, with Bench and the contribution bar:
  [Write a detector plugin](10-write-a-detector-plugin.md).
- Need an id the catalog doesn't have?
  [Add a detection id](15-add-a-detection-id.md).
- Plugin output is untrusted input: [ADR-0046](../adr/0046-plugin-output-is-untrusted.md).
- Plugin tiers and deprecation: [ADR-0019](../adr/0019-plugin-lifecycle.md).
