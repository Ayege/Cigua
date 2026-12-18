// Session claims (ADR-0044): a session id the agent cannot choose.
//
// The guard keeps information-flow state, plans, approvals and session-bound
// grants per (agent, session), so it counts a session id the client names
// only under the AgentPolicy's sessionSource: client. A framework hook (code
// outside the model's control) signs the session it runs instead, with a key
// the AgentPolicy names in spec.sessionKeys:
//
//   const signer = SessionSigner.fromEnv(process.env); // CIGUA_SESSION_KEY, CIGUA_SESSION_KEY_ID
//   const cigua = new CiguaClient(api, { apiKey, session: { agent: spiffeId, id: taskId, signer } });
//
// A claim is a compact JWS (RFC 7515) signed with HMAC-SHA256: header
// {"alg":"HS256","kid":KEY_ID,"typ":"cigua-session+jwt"}, payload
// {"exp","iat","sid","sub"}, where sub is the agent's SPIFFE id and sid the
// session. A sub-agent's claim also carries act ({"sub": PARENT_AGENT,
// "sid": PARENT_SESSION}, the RFC 8693 actor claim) and txn (the root
// session); a grandchild's nests the earlier actors inside act (B303), at
// most MAX_SESSION_CLAIM_ACTORS in all. The JSON is compact with sorted keys and non-ASCII escaped, the
// bytes the Python and Go SDKs sign, so the three SDKs produce the same claim
// (sdk/testdata/session-claims.json). Keep the key where the model cannot
// read it. Signing uses Web Crypto: globalThis.crypto, or node:crypto's
// webcrypto on Node 18.

export const SESSION_CLAIM_HEADER = "X-Cigua-Session-Claim";
/** The session the client names. */
export const SESSION_HEADER = "X-Cigua-Session";
/** The client's own parent session; a claim's act takes its place. */
export const PARENT_SESSION_HEADER = "X-Cigua-Parent-Session";
export const SESSION_CLAIM_TYPE = "cigua-session+jwt";
/** The hash output length (RFC 2104 §3); the guard refuses shorter keys. */
export const MIN_SESSION_KEY_LEN = 32;
/** Seconds; the guard refuses a claim that expires further ahead. */
export const MAX_SESSION_CLAIM_TTL = 24 * 3600;
/** Bytes of UTF-8. */
export const MAX_SESSION_ID_LEN = 1024;
/** A claim's act chain: the parent and three earlier actors; the guard refuses a longer one. */
export const MAX_SESSION_CLAIM_ACTORS = 4;

const KEY_ID = /^[A-Za-z0-9][-._A-Za-z0-9]*$/;
/** The form of a key id, as the guard takes it (sdk/testdata/session-claims.json, key_name, B511). */
export const SESSION_KEY_NAME_PATTERN = KEY_ID.source;
const encoder = new TextEncoder();

/** The task that started a sub-agent's session (B235) and the tasks before it (B303). */
export interface ClaimParent {
  /** The parent's session: its flow state counts for this session's tool calls. */
  session?: string;
  /** The parent's agent (default the agent itself; another agent's AgentPolicy must name this key too). */
  agent?: string;
  /**
   * The earlier tasks, the parent's parent first: their flow state counts
   * too, so a grandchild is held by what the root read (at most
   * MAX_SESSION_CLAIM_ACTORS - 1; they need session).
   */
  ancestors?: readonly ClaimActor[];
  /** The session at the top of the chain (default the last ancestor's, else session); decisions record it for search. */
  root?: string;
}

/** An earlier task in a claim's act chain: an agent and the session it ran. */
export interface ClaimActor {
  agent: string;
  session: string;
}

/** Throws unless the guard accepts id as a session id. */
export function checkSessionId(id: string, what = "session id"): void {
  if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(id)) {
    throw new TypeError(`cigua: ${what} is not valid UTF-8`);
  }
  const n = encoder.encode(id).length;
  if (n === 0 || n > MAX_SESSION_ID_LEN) {
    throw new TypeError(`cigua: ${what} must be 1 to ${MAX_SESSION_ID_LEN} bytes, got ${n}`);
  }
  if (/[\u0000-\u001f\u007f-\u009f]/.test(id)) throw new TypeError(`cigua: ${what} contains a control character`);
}

/** Signs session claims with one key the guard shares. */
export class SessionSigner {
  readonly keyId: string;
  /** Seconds a claim is valid. */
  readonly ttl: number;
  readonly #key: Uint8Array;
  #hmac: Promise<CryptoKey> | undefined;

  /**
   * key: at least 32 bytes (surrounding ASCII white space is dropped, as the
   * guard drops it from a key file); keyId: the key's name in the guard's key
   * directory and in the AgentPolicy's sessionKeys; ttl: seconds a claim is
   * valid (a fresh claim is signed for every request).
   */
  constructor(key: string | Uint8Array, keyId: string, ttl = 300) {
    const k = trimAscii(typeof key === "string" ? encoder.encode(key) : key);
    if (k.length < MIN_SESSION_KEY_LEN) {
      throw new TypeError(`cigua: session key must be at least ${MIN_SESSION_KEY_LEN} bytes, got ${k.length}`);
    }
    if (keyId.length > 253 || !KEY_ID.test(keyId)) {
      throw new TypeError(`cigua: session key id ${JSON.stringify(keyId)} is not a key name (${KEY_ID.source})`);
    }
    if (!Number.isInteger(ttl) || ttl <= 0 || ttl > MAX_SESSION_CLAIM_TTL) {
      throw new TypeError(`cigua: ttl must be 1 to ${MAX_SESSION_CLAIM_TTL} seconds`);
    }
    this.#key = k;
    this.keyId = keyId;
    this.ttl = ttl;
  }

  /** A signer from CIGUA_SESSION_KEY and CIGUA_SESSION_KEY_ID in env; undefined when neither is set. */
  static fromEnv(env: Record<string, string | undefined>, ttl = 300): SessionSigner | undefined {
    const key = env["CIGUA_SESSION_KEY"] ?? "";
    const keyId = env["CIGUA_SESSION_KEY_ID"] ?? "";
    if (key === "" && keyId === "") return undefined;
    if (key === "" || keyId === "") throw new TypeError("cigua: set both CIGUA_SESSION_KEY and CIGUA_SESSION_KEY_ID, or neither");
    return new SessionSigner(key, keyId, ttl);
  }

  /** The claim that agent runs session, valid for ttl seconds from now (Unix seconds; default the clock). */
  async claim(agent: string, session: string, parent: ClaimParent = {}, now?: number): Promise<string> {
    const input = this.signingInput(agent, session, parent, now ?? Date.now() / 1000);
    const sig = await (await subtle()).sign("HMAC", await this.#cryptoKey(), encoder.encode(input));
    return input + "." + base64url(new Uint8Array(sig));
  }

  /** header.payload of a claim; throws what the guard would refuse. */
  signingInput(agent: string, session: string, parent: ClaimParent, now: number): string {
    if (agent === "") throw new TypeError("cigua: a session claim names the agent");
    checkSessionId(session);
    const ps = parent.session ?? "";
    const ancestors = parent.ancestors ?? [];
    let act: string | undefined;
    let txn: string | undefined;
    if (ps !== "") {
      if (ancestors.length >= MAX_SESSION_CLAIM_ACTORS) {
        throw new TypeError(`cigua: at most ${MAX_SESSION_CLAIM_ACTORS - 1} ancestors: the guard refuses a longer act chain`);
      }
      const actors = [{ agent: parent.agent || agent, session: ps }, ...ancestors];
      // The innermost act is the earliest actor; each one wraps the next.
      for (let i = actors.length - 1; i >= 0; i--) {
        const a = actors[i]!;
        const what = i === 0 ? "parent" : "ancestor";
        if (a.agent === "") throw new TypeError(`cigua: the ${what}'s agent is empty`);
        checkSessionId(a.session, `${what} session id`);
        const members: [string, string][] = act === undefined ? [] : [["act", act]];
        members.push(["sid", jsonString(a.session)], ["sub", jsonString(a.agent)]);
        act = jsonObject(members);
      }
      txn = parent.root || actors[actors.length - 1]!.session;
      checkSessionId(txn, "root session id");
    } else if (parent.agent || parent.root || ancestors.length > 0) {
      throw new TypeError("cigua: a parent agent, ancestors or root need a parent session");
    }
    const iat = Math.floor(now);
    const members: [string, string][] = [];
    if (act !== undefined) members.push(["act", act]);
    members.push(["exp", String(iat + this.ttl)], ["iat", String(iat)], ["sid", jsonString(session)], ["sub", jsonString(agent)]);
    if (txn !== undefined) members.push(["txn", jsonString(txn)]);
    const header = jsonObject([["alg", jsonString("HS256")], ["kid", jsonString(this.keyId)], ["typ", jsonString(SESSION_CLAIM_TYPE)]]);
    return base64url(encoder.encode(header)) + "." + base64url(encoder.encode(jsonObject(members)));
  }

  #cryptoKey(): Promise<CryptoKey> {
    // new Uint8Array: Web Crypto's types (TypeScript 5.7 and later) take an
    // ArrayBuffer-backed view only, which a copy is.
    this.#hmac ??= subtle().then((s) =>
      s.importKey("raw", new Uint8Array(this.#key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
    );
    return this.#hmac;
  }
}

/** Binds requests to an agent's session. */
export interface SessionBinding {
  /** The agent's SPIFFE id; a claim names it. */
  agent: string;
  /** The task or session id. */
  id: string;
  /**
   * The task that started this one (a sub-agent). With signer the claim
   * carries it; without one it counts only under sessionSource: client.
   */
  parentSession?: string;
  parentAgent?: string;
  /** The earlier tasks, the parent's parent first (B303). Only a claim carries them: they need signer and parentSession. */
  ancestors?: readonly ClaimActor[];
  /** Signs a fresh claim for every request. Without one the session counts only under sessionSource: client. */
  signer?: SessionSigner;
}

/** Throws what sessionHeaders would refuse, without signing. */
export function checkSessionBinding(s: SessionBinding): void {
  if (s.signer !== undefined) {
    s.signer.signingInput(s.agent, s.id, { session: s.parentSession, agent: s.parentAgent, ancestors: s.ancestors }, 0);
  } else if (s.id !== "") {
    checkSessionId(s.id);
  }
}

/**
 * The headers that bind a request to the session, for the Scan API or a
 * request through the gateway: the session id, and a claim signed now (with
 * signer) or the parent session (without one). An empty id gives none.
 */
export async function sessionHeaders(s: SessionBinding): Promise<Record<string, string>> {
  if (s.id === "") return {};
  const h: Record<string, string> = { [SESSION_HEADER]: s.id };
  if (s.signer !== undefined) {
    h[SESSION_CLAIM_HEADER] = await s.signer.claim(s.agent, s.id, { session: s.parentSession, agent: s.parentAgent, ancestors: s.ancestors });
  } else if (s.parentSession) {
    h[PARENT_SESSION_HEADER] = s.parentSession;
  }
  return h;
}

/** Web Crypto: the global one, or node:crypto's on Node 18. */
async function subtle(): Promise<SubtleCrypto> {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (c?.subtle !== undefined) return c.subtle;
  const spec = "node:crypto"; // a variable, so no Node types are needed
  const m = (await import(spec)) as { webcrypto: Crypto };
  return m.webcrypto.subtle;
}

/** A compact JSON object of members already encoded, in the order given. */
function jsonObject(members: [string, string][]): string {
  return "{" + members.map(([k, v]) => jsonString(k) + ":" + v).join(",") + "}";
}

/**
 * A JSON string escaped as Python's json.dumps escapes it by default: every
 * UTF-16 code unit outside printable ASCII as \uXXXX, so every SDK signs the
 * same bytes.
 */
function jsonString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const short = SHORT[c];
    if (short !== undefined) out += short;
    else if (c >= 0x20 && c <= 0x7e) out += s[i];
    else out += "\\u" + c.toString(16).padStart(4, "0");
  }
  return out + '"';
}

const SHORT: Record<number, string> = { 0x22: '\\"', 0x5c: "\\\\", 0x08: "\\b", 0x0c: "\\f", 0x0a: "\\n", 0x0d: "\\r", 0x09: "\\t" };

function base64url(b: Uint8Array): string {
  let bin = "";
  for (const x of b) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Drops ASCII white space around b, as Python's bytes.strip does. */
function trimAscii(b: Uint8Array): Uint8Array {
  const ws = (x: number | undefined) => x === 0x20 || (x !== undefined && x >= 0x09 && x <= 0x0d);
  let i = 0;
  let j = b.length;
  while (i < j && ws(b[i])) i++;
  while (j > i && ws(b[j - 1])) j--;
  return b.slice(i, j);
}
