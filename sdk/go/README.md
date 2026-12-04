# sdk/go

- `scanapi/`: the Go client of the Scan API (`github.com/ayege/cigua/sdk/go/scanapi`),
  standard library only. `zz_generated.go` (types, one method per operation)
  is generated from [`api/openapi.yaml`](../../api/openapi.yaml) by `make sdk`;
  `client.go` is the transport.
- Go plugins do not need an SDK: they use the generated gRPC stubs in
  `contracts/gen/go` (see `plugins/toy-detector`).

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
