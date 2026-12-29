// Headless Chrome over the DevTools protocol, with Node's own WebSocket and no
// package: what hack/console-check.mjs and hack/console-shot.mjs share. It
// reaches loopback only.
import { spawn } from "node:child_process";

const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

// launch starts Chrome on a fresh profile directory and opens one tab, dark or
// light. errors collects what the browser reports: a resource the page's policy
// refused, or one that broke.
export async function launch(profile, scheme = "dark") {
  if (typeof WebSocket === "undefined") throw new Error("Node 22 or later is needed (global WebSocket)");
  const chrome = spawn(CHROME, [
    "--headless=new", "--disable-gpu", "--hide-scrollbars", "--remote-debugging-port=0",
    `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check",
    "--use-mock-keychain", "--password-store=basic", "--disable-background-networking",
    "--disable-component-update", "--disable-sync",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
    "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  process.on("exit", () => chrome.kill());

  const endpoint = await new Promise((resolve, reject) => {
    let seen = "";
    const timer = setTimeout(() => reject(new Error(`Chrome gave no DevTools address:\n${seen}`)), 60000);
    chrome.on("error", reject);
    chrome.stderr.on("data", (d) => {
      seen += d;
      const m = seen.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
  });
  const ws = new WebSocket(endpoint);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = () => reject(new Error("DevTools connection failed")); });

  let lastID = 0;
  let session;
  const pending = new Map();
  const waiters = [];
  const errors = [];
  const inflight = new Map(); // request id to address
  let quietSince = Date.now();
  ws.onmessage = (e) => {
    const m = JSON.parse(e.data);
    if (m.id) {
      const p = pending.get(m.id);
      pending.delete(m.id);
      if (m.error) p.reject(new Error(`${p.method}: ${m.error.message}`));
      else p.resolve(m.result);
      return;
    }
    if (m.method === "Log.entryAdded" && m.params.entry.level === "error") {
      errors.push(`${m.params.entry.text} ${m.params.entry.url || ""}`);
    }
    if (m.method === "Network.requestWillBeSent") {
      // A request the page before left behind may never be reported as ended.
      if (m.params.type === "Document") inflight.clear();
      // The browser fetches the tab's icon for itself and may not report its
      // end either; it is not in the picture.
      const url = m.params.request.url.replace(/token=\w+/, "token=...");
      if (!url.endsWith("/static/mark.svg")) inflight.set(m.params.requestId, url);
    }
    if (m.method === "Network.loadingFinished" || m.method === "Network.loadingFailed") inflight.delete(m.params.requestId);
    if (m.method?.startsWith("Network.")) quietSince = Date.now();
    for (let i = waiters.length - 1; i >= 0; i--) {
      if (waiters[i].method === m.method) waiters.splice(i, 1)[0].resolve(m.params);
    }
  };
  function send(method, params = {}, sessionId = session) {
    const id = ++lastID;
    ws.send(JSON.stringify({ id, method, params, sessionId }));
    return new Promise((resolve, reject) => pending.set(id, { method, resolve, reject }));
  }
  function next(method, ms = 30000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no ${method} within ${ms} ms`)), ms);
      waiters.push({ method, resolve: (p) => { clearTimeout(timer); resolve(p); } });
    });
  }
  const { targetId } = await send("Target.createTarget", { url: "about:blank" }, undefined);
  session = (await send("Target.attachToTarget", { targetId, flatten: true }, undefined)).sessionId;
  for (const domain of ["Page", "Runtime", "Log", "Network"]) await send(`${domain}.enable`);
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });

  return {
    send,
    next,
    errors,
    // js runs fn in the page with args and returns what it returns.
    async js(fn, ...args) {
      const r = await send("Runtime.evaluate", {
        expression: `(${fn})(...${JSON.stringify(args)})`, returnByValue: true, awaitPromise: true,
      });
      if (r.exceptionDetails) throw new Error(`in the page: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
      return r.result.value;
    },
    size: (width, height = 900) => send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false }),
    // loads runs act and waits for the page it loads.
    async loads(act) {
      const loaded = next("Page.loadEventFired");
      await act();
      await loaded;
    },
    // picture is a PNG of the window. A style sheet's images are asked for when
    // the page is painted, after it loaded: the first capture paints, and the
    // one returned is taken once nothing has moved on the network.
    async picture() {
      await send("Page.captureScreenshot", { format: "png" });
      const deadline = Date.now() + 20000;
      while (inflight.size > 0 || Date.now() - quietSince < 500) {
        if (Date.now() > deadline) throw new Error(`the page never stopped loading: ${[...inflight.values()].join(" ") || "the network stayed busy"}`);
        await new Promise((r) => setTimeout(r, 50));
      }
      const { data } = await send("Page.captureScreenshot", { format: "png" });
      return Buffer.from(data, "base64");
    },
    close() {
      ws.close();
      chrome.kill();
    },
  };
}
