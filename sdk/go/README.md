# sdk/go

- `scanapi/`: the Go client of the Scan API (`github.com/ayege/cigua/sdk/go/scanapi`),
  standard library only. `zz_generated.go` (types, one method per operation)
  is generated from [`api/openapi.yaml`](../../api/openapi.yaml) by `make sdk`;
  `client.go` is the transport.
- `scanapi/session.go`: session claims (ADR-0044, B234).
  `SessionSignerFromEnv(os.Getenv, 0)` reads `CIGUA_SESSION_KEY` and
  `CIGUA_SESSION_KEY_ID` (a name matching `SessionKeyNamePattern`, which a
  test pins to the guard's); `WithSession(scanapi.Session{Agent, ID,
  ParentSession, ParentAgent, Ancestors, Signer})` sends a fresh claim with every
  request, and `Session.Headers()` gives the headers for the agent's
  requests through the gateway. The claims are the Python SDK's, byte for
  byte (`../testdata/session-claims.json`), and the tests check them with
  the guard's verifier.
- Go plugins use the generated gRPC stubs in `contracts/gen/go` (see
  `plugins/toy-detector`) and `pluginserve/` for TLS from files (ADR-0046
  decision 1): `pluginserve.Options(os.Getenv)` returns the server options
  for mTLS when `CIGUA_TLS_CERT`, `CIGUA_TLS_KEY` and `CIGUA_TLS_BUNDLE` are
  set (a client certificate is always required; `CIGUA_TLS_CLIENTS`
  optionally names the callers accepted, SPIFFE ids or DNS names), and
  plaintext otherwise, which the guard accepts on loopback and Unix sockets
  only. The files are read again on every handshake. It imports only
  `adapters/outbound/credentials/mtls` (standard library and `core/domain`),
  so a plugin with its own module stays small. `pluginserve.DrainFlags` and
  `Drain.Run(name, s, lis)` serve the gRPC server and its health service until
  SIGTERM or SIGINT, then stop as a rollout needs (B99, B352, B555): NOT_SERVING
  and still answering for `-drain-delay` (5s), then refusing new calls and
  letting calls in flight finish for up to `-grace` (10s); `Drain.Serve` takes a
  context and HTTP servers to stop with it (the guard's). Walkthrough:
  [guide 14](../../docs/guides/14-write-a-go-detector-plugin.md).

```go
opts, mode, err := pluginserve.Options(os.Getenv)
if err != nil { log.Fatal(err) }
s := grpc.NewServer(opts...)
log.Printf("listening on %s (%s)", lis.Addr(), mode) // mTLS or plaintext
```

```go
c, err := scanapi.New("https://cigua-guard.example", scanapi.WithAPIKey(os.Getenv("CIGUA_API_KEY")))
if err != nil { ... }
v, err := c.Scan(ctx, scanapi.ScanRequest{Content: text, Direction: scanapi.DirectionPrompt})
switch {
case err != nil:                         // no verdict: block
case v.Passes():                         // allow or flag: go on
case v.Action == scanapi.ActionRedact && v.Redacted != "":
	text = v.Redacted
default:                                 // block, require_approval
}
```

| Error | When | `WithFailOpen()` |
|---|---|---|
| `*UnavailableError` | an outage: network error, timeout, HTTP 408, 429 or 5xx, or a reply that is not a verdict (empty, not a JSON object, missing or unknown `action`) | `Scan`, `ScanMessage` and `ToolCall` return an allow verdict with the cause in `Reasons`; every other method still fails |
| `*RefusedError` (`Status`, `Detail`) | the guard refused: 401, 403, another 4xx (404, 409 and 410 for approvals), a redirect, 501 | returned all the same |
| `context.Canceled` | the caller cancelled | returned all the same |

- The base URL must be https, or http to loopback. `WithInsecureHTTP()` lifts
  that for a network that encrypts for you (a mesh with mTLS).
- Redirects are never followed, also with `WithHTTPClient`.
- The API key is removed from error text. A URL with credentials is refused.
- `WithApprover(name)` names the approver on a local API without keys.
- A redact verdict is not a pass: `Verdict.Passes()` is true for allow and flag only.

Tests (`go test ./sdk/go/...`) run the client against the real
`adapters/inbound/httpapi` handler over fakes.
