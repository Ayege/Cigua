// The transport the generated client (generated.ts) is built on. It uses
// fetch and nothing else, so it runs in Node 18+, Deno, Bun and browsers.
//
// The client fails closed. A call that gets no verdict throws
// CiguaUnavailableError (an outage: network error, timeout, HTTP 408, 429 or
// 5xx, or a reply that is not a verdict) or CiguaRefusedError (the guard
// refused the request: 401, 403, another 4xx, a redirect, or 501). failOpen
// turns an outage of a verdict operation into an allow verdict; it never
// turns a refusal into one, so a misconfigured client does not run unguarded.

import { type SessionBinding, checkSessionBinding, sessionHeaders } from "./session.js";

export interface ClientOptions {
  /** Sent as the bearer token. */
  apiKey?: string;
  /** Names the approver on an API that has no keys configured (loopback). */
  approver?: string;
  /** Return an allow verdict when the guard is unavailable (verdict operations only). Default false. */
  failOpen?: boolean;
  /** Bounds one call. Default 5000. */
  timeoutMs?: number;
  /**
   * Allow http to a host that is not loopback. The API key and the content
   * then cross the network in clear text: only where the network encrypts
   * for you (a service mesh with mTLS).
   */
  allowInsecureHttp?: boolean;
  /** The fetch to use. Default: the global one. */
  fetch?: typeof fetch;
  /**
   * Binds every request to an agent's session (ADR-0044): with a signer,
   * each request carries a claim signed for it, which the guard verifies
   * with the key the agent's AgentPolicy names in sessionKeys. The
   * constructor refuses a session the guard would refuse.
   */
  session?: SessionBinding;
}

/** An outage: the guard gave no usable reply. */
export class CiguaUnavailableError extends Error {
  constructor(reason: string) {
    super("cigua unavailable: " + reason);
    this.name = "CiguaUnavailableError";
  }
}

/** A request the guard refused. Retrying the same request cannot help. */
export class CiguaRefusedError extends Error {
  readonly status: number;
  /** The guard's error text. */
  readonly detail: string;
  constructor(status: number, detail: string) {
    super(`the guard refused the request (HTTP ${status}): ${detail}`);
    this.name = "CiguaRefusedError";
    this.status = status;
    this.detail = detail;
  }
}

/** One request of a generated method. */
export interface Call {
  method: string;
  path: string;
  query?: Record<string, string | number | boolean | undefined>;
  body?: unknown;
  /** The reply is returned as text (CSV, JSON lines). */
  raw?: boolean;
  /**
   * Set for a security decision: the properties that must hold one of the
   * listed values, or the reply is not a verdict.
   */
  verdict?: Record<string, readonly string[]>;
}

/** An availability failure: 408, 429 and 5xx, except 501 (a feature the guard does not have). */
function transient(status: number): boolean {
  return status === 408 || status === 429 || (status >= 500 && status !== 501);
}

function isLoopback(hostname: string): boolean {
  return hostname === "localhost" || hostname === "[::1]" || /^127(\.\d{1,3}){3}$/.test(hostname);
}

/** Escapes one path segment. */
export function segment(value: string): string {
  return encodeURIComponent(value);
}

export class Transport {
  readonly #base: string;
  readonly #apiKey: string;
  readonly #approver: string;
  readonly #failOpen: boolean;
  readonly #timeoutMs: number;
  readonly #fetch: typeof fetch;
  readonly #session: SessionBinding | undefined;

  /** The header that names the approver; the generated client sets it from the spec. */
  protected approverHeader = "";

  /** baseUrl must be https, or http to a loopback host. */
  constructor(baseUrl: string, options: ClientOptions = {}) {
    let u: URL;
    try {
      u = new URL(baseUrl);
    } catch {
      // The URL is not echoed: it may hold a credential.
      throw new TypeError("cigua: the base URL is not a valid absolute URL");
    }
    if (u.username !== "" || u.password !== "" || u.search !== "" || u.hash !== "") {
      throw new TypeError("cigua: the base URL must not carry credentials, a query or a fragment");
    }
    if (u.protocol === "http:") {
      if (!options.allowInsecureHttp && !isLoopback(u.hostname)) {
        throw new TypeError(`cigua: http is only allowed to loopback, use https for ${u.host}`);
      }
    } else if (u.protocol !== "https:") {
      throw new TypeError("cigua: the base URL must be https (or http to loopback)");
    }
    this.#base = u.origin + u.pathname.replace(/\/+$/, "");
    this.#apiKey = options.apiKey ?? "";
    this.#approver = options.approver ?? "";
    this.#failOpen = options.failOpen ?? false;
    this.#timeoutMs = options.timeoutMs ?? 5000;
    this.#fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
    if (options.session !== undefined) {
      if (options.session.signer !== undefined && options.session.id === "") {
        throw new TypeError("cigua: a session signer needs the session id");
      }
      checkSessionBinding(options.session);
    }
    this.#session = options.session;
  }

  protected async request<T>(call: Call): Promise<T> {
    let target = this.#base + call.path;
    const query = new URLSearchParams();
    for (const [k, v] of Object.entries(call.query ?? {})) {
      if (v !== undefined && v !== "") query.set(k, String(v));
    }
    const qs = query.toString();
    if (qs !== "") target += "?" + qs;
    const headers: Record<string, string> = { Accept: "application/json" };
    if (call.body !== undefined) headers["Content-Type"] = "application/json";
    if (this.#apiKey !== "") headers["Authorization"] = "Bearer " + this.#apiKey;
    if (this.#approver !== "" && this.approverHeader !== "") headers[this.approverHeader] = this.#approver;
    if (this.#session !== undefined) Object.assign(headers, await sessionHeaders(this.#session));

    let status: number;
    let text: string;
    try {
      const res = await this.#fetch(target, {
        method: call.method,
        headers,
        body: call.body === undefined ? undefined : JSON.stringify(call.body),
        // A redirect is never followed: the key and the content go to the
        // configured host only.
        redirect: "manual",
        signal: AbortSignal.timeout(this.#timeoutMs),
      });
      if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
        throw new CiguaRefusedError(res.status, "the guard answered with a redirect, which is not followed");
      }
      status = res.status;
      text = await res.text();
    } catch (e) {
      if (e instanceof CiguaRefusedError) throw e;
      return this.#unavailable<T>(call, e instanceof Error ? `${e.name}: ${e.message}` : String(e));
    }
    if (status < 200 || status >= 300) {
      if (transient(status)) return this.#unavailable<T>(call, `HTTP ${status}`);
      throw new CiguaRefusedError(status, this.#scrub(detail(text)));
    }
    if (call.raw) return text as T;
    let reply: unknown;
    try {
      reply = JSON.parse(text);
    } catch {
      return this.#unavailable<T>(call, "the reply is not JSON");
    }
    if (typeof reply !== "object" || reply === null || Array.isArray(reply)) {
      return this.#unavailable<T>(call, "the reply is not a JSON object");
    }
    // A reply without a known action is not a verdict: never allow.
    for (const [name, values] of Object.entries(call.verdict ?? {})) {
      const got = (reply as Record<string, unknown>)[name];
      if (typeof got !== "string" || !values.includes(got)) {
        return this.#unavailable<T>(call, `the reply has no known ${name}`);
      }
    }
    return reply as T;
  }

  /** The outage path: an allow verdict when failing open on a verdict operation, an error otherwise. */
  #unavailable<T>(call: Call, reason: string): T {
    reason = this.#scrub(reason);
    if (this.#failOpen && call.verdict !== undefined) {
      return { action: "allow", reasons: ["cigua unavailable (fail open): " + reason] } as T;
    }
    throw new CiguaUnavailableError(reason);
  }

  /** Keeps the API key out of error text, wherever it came from. */
  #scrub(s: string): string {
    return this.#apiKey === "" ? s : s.split(this.#apiKey).join("[redacted]");
  }
}

/** The guard's error text, bounded. */
function detail(text: string): string {
  try {
    const e = (JSON.parse(text) as { error?: unknown }).error;
    if (typeof e === "string" && e !== "") return e.slice(0, 200);
  } catch {
    // not JSON
  }
  return "no detail";
}
