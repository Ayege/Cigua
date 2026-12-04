# sdkgen

Writes the Scan API clients from `api/openapi.yaml`: one description, three
languages. Standard library and `sigs.k8s.io/yaml` (already in `go.mod`) only.

```sh
make sdk         # go run ./hack/sdkgen: write the generated files
make sdk-check   # go run ./hack/sdkgen -check: exit 1 when one is stale (part of make ci)
```

| Generated (do not edit) | Written by hand beside it (the transport) |
|---|---|
| `sdk/go/scanapi/zz_generated.go` | `sdk/go/scanapi/client.go` |
| `sdk/typescript/src/generated.ts` | `sdk/typescript/src/runtime.ts` |
| `sdk/python/src/cigua_sdk/_generated.py` | `sdk/python/src/cigua_sdk/_transport.py` |

The generator writes the types and one method per operation. The transport
(authentication, timeout, what is an outage, fail-open, no redirects, https)
is the same for every operation and is where the security behaviour lives,
so it is ordinary code with its own tests.

- `spec.go`: reads the spec into a small model. It accepts the subset of
  OpenAPI the spec uses (named object, map and string-enum schemas; path and
  query parameters; one JSON request body; one 2xx reply) and fails on
  anything else, so a client never has a silent gap.
- `golang.go`, `typescript.go`, `python.go`: one emitter per language.
- `x-cigua-verdict: true` on a schema marks a security decision: the clients
  refuse a reply whose `action` is not a known value, and only operations
  that return one may fail open.

Output is deterministic: schemas by name, operations by path then method,
properties in the order of `required` then by name.

Two checks keep the three parts in step, both in `go test` without network:
`TestOpenAPIMatchesRoutes` (`adapters/inbound/httpapi`) compares the spec with
the routes the API registers and the key kinds each admits, and
`TestGeneratedFilesAreCurrent` (here) compares the clients with the spec.
