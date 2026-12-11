// Session claims (ADR-0044, B234): the signer against the openssl vectors in
// sdk/testdata/session-claims.json, which the Python and Go SDKs sign too
// and the guard verifies (sdk/go/scanapi), and the client's session headers.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import http from "node:http";
import { test } from "node:test";

import {
  CiguaClient,
  PARENT_SESSION_HEADER,
  SESSION_CLAIM_HEADER,
  SESSION_HEADER,
  SessionSigner,
  sessionHeaders,
} from "../dist/index.js";

const V = JSON.parse(readFileSync(new URL("../../testdata/session-claims.json", import.meta.url), "utf8"));

test("the signer writes the openssl vectors", async () => {
  const bytes = new TextEncoder().encode("  " + V.key + "\n");
  for (const key of [V.key, " " + V.key + "\n", bytes]) {
    const s = new SessionSigner(key, V.key_id, V.ttl);
    for (const v of V.vectors) {
      assert.equal(await s.claim(V.agent, v.session, { session: v.parent_session }, V.iat + 0.9), v.claim, v.name);
    }
  }
  // The parent's agent and the root default to the agent and the parent.
  const s = new SessionSigner(V.key, V.key_id);
  const sub = V.vectors[1];
  assert.equal(await s.claim(V.agent, sub.session, { session: sub.parent_session, agent: V.agent, root: sub.parent_session }, V.iat), sub.claim);
  // A fresh claim per call, from the clock.
  const now = await s.claim(V.agent, "task-42");
  const payload = JSON.parse(Buffer.from(now.split(".")[1], "base64url").toString());
  assert.ok(Math.abs(payload.iat - Date.now() / 1000) < 5 && payload.exp === payload.iat + 300);
});

test("the signer refuses what the guard would", async () => {
  for (const [key, keyId, ttl] of [
    ["x".repeat(31), "k1", 300], // shorter than the hash output (RFC 2104 §3)
    [V.key, "", 300],
    [V.key, "../k1", 300], // not a file in the guard's key directory
    [V.key, ".k1", 300],
    [V.key, "k1", 0],
    [V.key, "k1", 86401], // beyond the guard's 24h bound
    [V.key, "k1", 1.5],
  ]) {
    assert.throws(() => new SessionSigner(key, keyId, ttl), TypeError, `${keyId} ${ttl}`);
  }
  const s = new SessionSigner(V.key, V.key_id);
  for (const [agent, session, parent] of [
    ["", "s", {}],
    [V.agent, "", {}],
    [V.agent, "a\tb", {}],
    [V.agent, "a\u0085b", {}], // a C1 control character
    [V.agent, "x".repeat(1025), {}],
    [V.agent, "\u00e9".repeat(513), {}], // 1026 bytes of UTF-8
    [V.agent, "a\ud800b", {}], // a lone surrogate is not UTF-8
    [V.agent, "s", { agent: V.agent }], // a parent agent without a parent session
    [V.agent, "s", { root: "r" }],
    [V.agent, "s", { session: "a\nb" }],
    [V.agent, "s", { session: "p", root: "x".repeat(1025) }],
  ]) {
    await assert.rejects(s.claim(agent, session, parent), TypeError, JSON.stringify([agent, session, parent]));
  }
});

test("fromEnv", () => {
  assert.equal(SessionSigner.fromEnv({}), undefined);
  assert.throws(() => SessionSigner.fromEnv({ CIGUA_SESSION_KEY: V.key }), TypeError);
  assert.equal(SessionSigner.fromEnv({ CIGUA_SESSION_KEY: V.key, CIGUA_SESSION_KEY_ID: "k1" }).keyId, "k1");
});

test("a client bound to a session sends a claim with every request", async () => {
  const seen = [];
  const server = http.createServer((req, res) => {
    seen.push(req.headers);
    res.writeHead(200, { "Content-Type": "application/json" }).end('{"action":"allow"}');
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const signer = new SessionSigner(V.key, V.key_id);
    const c = new CiguaClient(base, { session: { agent: V.agent, id: "task-42", parentSession: "task-41", signer } });
    await c.scan({ content: "hi", direction: "PROMPT" });
    await c.scan({ content: "hi", direction: "PROMPT" });
    assert.equal(seen.length, 2);
    for (const h of seen) {
      assert.equal(h[SESSION_HEADER.toLowerCase()], "task-42");
      assert.equal(h[PARENT_SESSION_HEADER.toLowerCase()], undefined);
      const payload = JSON.parse(Buffer.from(h[SESSION_CLAIM_HEADER.toLowerCase()].split(".")[1], "base64url").toString());
      assert.deepEqual([payload.sub, payload.sid, payload.act, payload.txn], [V.agent, "task-42", { sid: "task-41", sub: V.agent }, "task-41"]);
    }
  } finally {
    server.closeAllConnections();
    server.close();
  }
  // The constructor refuses a session the guard would refuse.
  const signer = new SessionSigner(V.key, V.key_id);
  for (const session of [{ agent: V.agent, id: "", signer }, { agent: "", id: "t", signer }, { agent: V.agent, id: "a\tb" }]) {
    assert.throws(() => new CiguaClient("https://cigua.example", { session }), TypeError, JSON.stringify(session.id));
  }
});

test("session headers for a request through the gateway", async () => {
  const signer = new SessionSigner(V.key, V.key_id);
  let h = await sessionHeaders({ agent: V.agent, id: "task-42", parentSession: "task-41", signer });
  assert.deepEqual(Object.keys(h).sort(), [SESSION_HEADER, SESSION_CLAIM_HEADER].sort());
  h = await sessionHeaders({ agent: V.agent, id: "task-42", parentSession: "task-41" });
  assert.deepEqual(h, { [SESSION_HEADER]: "task-42", [PARENT_SESSION_HEADER]: "task-41" });
  assert.deepEqual(await sessionHeaders({ agent: V.agent, id: "" }), {});
});
