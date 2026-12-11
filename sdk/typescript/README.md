# sdk/typescript

`@cigua/scan-api`: the TypeScript client of the Scan API. It uses `fetch` and
has no runtime dependency (Node 18+, Deno, Bun, browsers).

- `src/generated.ts`: types and one method per operation, generated from
  [`api/openapi.yaml`](../../api/openapi.yaml) by `make sdk`. Do not edit.
- `src/runtime.ts`: the transport. `src/index.ts`: the exports.
- `src/session.ts`: session claims (ADR-0044, B234). `SessionSigner`
  signs the claims the Python and Go SDKs sign, byte for byte, with Web
  Crypto (`globalThis.crypto`, or `node:crypto`'s on Node 18), so `claim`
  returns a promise. The client option `session: {agent, id,
  parentSession, parentAgent, ancestors, signer}` sends a fresh claim with every
  request; `sessionHeaders` gives the headers for the agent's requests
  through the gateway.
- `test/client.test.mjs`: the client against a fake guard (`node:test`);
  `test/session.test.mjs`: the signer against
  `../testdata/session-claims.json`.

```ts
import { CiguaClient, CiguaRefusedError, CiguaUnavailableError } from "@cigua/scan-api";

const cigua = new CiguaClient("https://cigua-guard.example", { apiKey: process.env.CIGUA_API_KEY });
const v = await cigua.scan({ content: text, direction: "PROMPT" });
if (v.action === "redact" && v.redacted !== undefined) text = v.redacted;
else if (v.action !== "allow" && v.action !== "flag") throw new Error("blocked by policy");
```

| Thrown | When | `failOpen: true` |
|---|---|---|
| `CiguaUnavailableError` | an outage: network error, timeout, HTTP 408, 429 or 5xx, or a reply that is not a verdict (empty, not a JSON object, missing or unknown `action`) | `scan`, `scanMessage` and `toolCall` return an allow verdict with the cause in `reasons`; every other method still throws |
| `CiguaRefusedError` (`status`, `detail`) | the guard refused: 401, 403, another 4xx, a redirect, 501 | thrown all the same |

- The base URL must be https, or http to loopback (`allowInsecureHttp` lifts
  that for a network that encrypts for you).
- Redirects are never followed (`redirect: "manual"`).
- The API key is removed from error text. A URL with credentials is refused.
- A redact verdict is not allow: use `redacted`, or block.

```sh
npm ci           # typescript only (devDependency), pinned in package-lock.json
npm run check    # type-check
npm test         # build to dist/, then node --test
```

CI runs `npm test` on the Node versions in
[compatibility.md](../../docs/compatibility.md). `dist/` and `node_modules/`
are not committed.
