// The generated client (dist/, built by `npm test`) against a fake guard.
// The fake answers by the first path segment of the client's base URL.
import assert from "node:assert/strict";
import http from "node:http";
import { after, before, test } from "node:test";

import { ActionValues, CiguaClient, CiguaRefusedError, CiguaUnavailableError } from "../dist/index.js";

const REPLIES = {
  empty: "",
  "no-action": '{"fired": []}',
  "unknown-action": '{"action": "permit"}',
  "numeric-action": '{"action": 1}',
  list: '[{"action": "allow"}]',
  html: "<html>login</html>",
  null: "null",
  block: '{"action": "block", "fired": ["CG-PI-001"], "reasons": ["policy"]}',
  approvals: '{"approvals": [{"id": "a1", "status": "pending"}]}',
};
const seen = [];
let server;
let base;

before(async () => {
  server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const kind = req.url.split("/")[1];
      seen.push({ method: req.method, path: req.url, headers: req.headers, body, kind });
      if (kind === "disconnect") return void req.socket.destroy();
      if (kind === "slow") return; // never answers
      if (kind === "csv") return void res.writeHead(200, { "Content-Type": "text/csv" }).end("time,agent\n1,a\n");
      if (kind === "echo-key") {
        return void res.writeHead(401).end(JSON.stringify({ error: "bad key " + req.headers.authorization }));
      }
      if (/^\d+$/.test(kind)) {
        const status = Number(kind);
        const headers = status >= 300 && status < 400 ? { Location: `${base}/block/v1/scan` } : {};
        return void res.writeHead(status, headers).end(`{"error": "status ${kind}"}`);
      }
      res.writeHead(200, { "Content-Type": "application/json" }).end(REPLIES[kind]);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  server.closeAllConnections();
  server.close();
});

const last = () => seen[seen.length - 1];

test("requests are built from the spec", async () => {
  let c = new CiguaClient(base + "/block", { apiKey: "k1" });
  const v = await c.scan({ content: "an attack", direction: "PROMPT" });
  assert.equal(v.action, "block");
  assert.deepEqual(v.fired, ["CG-PI-001"]);
  assert.deepEqual([last().method, last().path], ["POST", "/block/v1/scan"]);
  assert.deepEqual(JSON.parse(last().body), { content: "an attack", direction: "PROMPT" });
  assert.equal(last().headers.authorization, "Bearer k1");
  assert.equal(last().headers["x-cigua-approver"], undefined);
  assert.deepEqual([...ActionValues], ["allow", "flag", "redact", "require_approval", "block"]);

  c = new CiguaClient(base + "/approvals", { approver: "alice" });
  assert.equal((await c.listApprovals({ status: "pending" })).approvals[0].id, "a1");
  assert.equal(last().path, "/approvals/v1/approvals?status=pending");
  assert.equal(last().headers["x-cigua-approver"], "alice");
  assert.equal(last().headers.authorization, undefined);
  await c.listApprovals();
  assert.equal(last().path, "/approvals/v1/approvals");

  // Path parameters are escaped as one segment each; an optional body is left out.
  await c.decideApproval("a/b?c#d", "approve");
  assert.deepEqual([last().method, last().path, last().body], ["POST", "/approvals/v1/approvals/a%2Fb%3Fc%23d/approve", ""]);
  await c.decideApproval("a1", "deny", { reason: "no" });
  assert.deepEqual(JSON.parse(last().body), { reason: "no" });
  await c.releaseAgent({ agent: "spiffe://acme/bot" });
  assert.deepEqual([last().method, last().path], ["DELETE", "/approvals/v1/quarantine?agent=spiffe%3A%2F%2Facme%2Fbot"]);
  await c.searchFindings({ q: "severity:high agent:a", limit: 5 });
  assert.equal(last().path, "/approvals/v1/findings?q=severity%3Ahigh+agent%3Aa&limit=5");

  assert.equal(await new CiguaClient(base + "/csv").export({ format: "csv" }), "time,agent\n1,a\n");
});

test("a reply without a known action is never allow", async () => {
  for (const kind of ["empty", "no-action", "unknown-action", "numeric-action", "list", "html", "null"]) {
    const closed = new CiguaClient(`${base}/${kind}`);
    const open = new CiguaClient(`${base}/${kind}`, { failOpen: true });
    const calls = [
      (c) => c.scan({ content: "x" }),
      (c) => c.scanMessage({ body: {} }),
      (c) => c.toolCall({ agent: "a", tool: "t" }),
    ];
    for (const call of calls) {
      await assert.rejects(call(closed), CiguaUnavailableError, kind);
      const v = await call(open);
      assert.equal(v.action, "allow", kind);
      assert.match(v.reasons[0], /fail open/);
    }
  }
});

test("fail open covers outages only", async () => {
  for (const kind of ["408", "429", "500", "502", "503", "504", "disconnect"]) {
    await assert.rejects(new CiguaClient(`${base}/${kind}`).scan({ content: "x" }), CiguaUnavailableError, kind);
    const open = new CiguaClient(`${base}/${kind}`, { failOpen: true });
    assert.equal((await open.scan({ content: "x" })).action, "allow", kind);
    // Fail open is for verdicts only: a management call still fails.
    await assert.rejects(open.listApprovals(), CiguaUnavailableError, kind);
  }
  for (const status of [301, 302, 307, 400, 401, 403, 404, 405, 409, 410, 413, 422, 501]) {
    for (const failOpen of [false, true]) {
      const n = seen.length;
      await assert.rejects(
        new CiguaClient(`${base}/${status}`, { failOpen }).scan({ content: "x" }),
        (e) => e instanceof CiguaRefusedError && e.status === status,
        String(status),
      );
      assert.equal(seen.length, n + 1, `${status}: one request, a redirect is not followed`);
    }
  }
});

test("a timeout is an outage", async () => {
  await assert.rejects(new CiguaClient(base + "/slow", { timeoutMs: 50 }).scan({ content: "x" }), CiguaUnavailableError);
  const v = await new CiguaClient(base + "/slow", { timeoutMs: 50, failOpen: true }).scan({ content: "x" });
  assert.equal(v.action, "allow");
});

test("https is required except to loopback", () => {
  for (const url of ["https://guard.example", "https://guard.example/prefix/", "http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"]) {
    new CiguaClient(url);
  }
  const refused = ["http://guard.example", "http://10.0.0.1:8080", "http://127.0.0.1.evil.example", "ftp://guard.example",
    "guard.example", "", "https://user:secretpw@guard.example", "https://guard.example/?x=1"];
  for (const url of refused) {
    assert.throws(() => new CiguaClient(url), (e) => e instanceof TypeError && !e.message.includes("secretpw"), url);
  }
  new CiguaClient("http://guard.example", { allowInsecureHttp: true });
});

test("the API key is never in an error", async () => {
  const apiKey = "s3cr3t-key-value";
  const texts = [];
  for (const kind of ["echo-key", "503", "disconnect"]) {
    await assert.rejects(new CiguaClient(`${base}/${kind}`, { apiKey }).scan({ content: "x" }), (e) => {
      texts.push(e.message, String(e.detail ?? ""), String(e.stack));
      return true;
    });
  }
  const v = await new CiguaClient(base + "/disconnect", { apiKey, failOpen: true }).scan({ content: "x" });
  texts.push(v.reasons.join(" "));
  for (const t of texts) assert.ok(!t.includes(apiKey), t);
  assert.ok(texts.some((t) => t.includes("[redacted]")));
});
