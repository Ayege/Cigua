// The browser half of hack/console-check.sh: it drives headless Chrome over
// the DevTools protocol (Node's own fetch and WebSocket, no package) and
// asserts what each state of the console shows and does.
import { spawn } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const env = (name) => {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is not set: run hack/console-check.sh`);
  return v;
};
const link = new URL(env("CONSOLE_LINK"));
const UI = link.origin;
const GUARD = env("GUARD_URL");
const APP_KEY = env("APP_KEY");
const APPROVER_KEY = env("APPROVER_KEY");
const SHOTS = process.env.SHOTS || "";
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
if (typeof WebSocket === "undefined") throw new Error("Node 22 or later is needed (global WebSocket)");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let checks = 0;
function ok(cond, what) {
  if (!cond) throw new Error(what);
  checks++;
}
// An object's keys may come in any order.
const canon = (v) => JSON.stringify(v, (_, o) => (o && typeof o === "object" && !Array.isArray(o) ? Object.fromEntries(Object.entries(o).sort()) : o));
function eq(got, want, what) {
  ok(canon(got) === canon(want), `${what}: got ${canon(got)}, want ${canon(want)}`);
}

// ---- Chrome over the DevTools protocol ----

const chrome = spawn(CHROME, [
  "--headless=new", "--disable-gpu", "--hide-scrollbars", "--remote-debugging-port=0",
  `--user-data-dir=${env("BROWSER_PROFILE")}`, "--no-first-run", "--no-default-browser-check",
  "--use-mock-keychain", "--password-store=basic", "--disable-background-networking",
  "--disable-component-update", "--disable-sync",
  "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", // loopback only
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
const pending = new Map();
const waiters = [];
const browserErrors = [];
let session;
ws.onmessage = (e) => {
  const m = JSON.parse(e.data);
  if (m.id) {
    const p = pending.get(m.id);
    pending.delete(m.id);
    if (m.error) p.reject(new Error(`${p.method}: ${m.error.message}`));
    else p.resolve(m.result);
    return;
  }
  // A refused resource (the page's policy) or a broken one is an error.
  if (m.method === "Log.entryAdded" && m.params.entry.level === "error") {
    browserErrors.push(`${m.params.entry.text} ${m.params.entry.url || ""}`);
  }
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
    const w = { method, resolve: (p) => { clearTimeout(timer); resolve(p); } };
    const timer = setTimeout(() => reject(new Error(`no ${method} within ${ms} ms`)), ms);
    waiters.push(w);
  });
}
const { targetId } = await send("Target.createTarget", { url: "about:blank" }, undefined);
session = (await send("Target.attachToTarget", { targetId, flatten: true }, undefined)).sessionId;
await send("Page.enable");
await send("Runtime.enable");
await send("Log.enable");
await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });

async function js(fn, ...args) {
  const r = await send("Runtime.evaluate", {
    expression: `(${fn})(...${JSON.stringify(args)})`, returnByValue: true, awaitPromise: true,
  });
  if (r.exceptionDetails) throw new Error(`in the page: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
  return r.result.value;
}
const size = (width, height = 900) => send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
// loads runs act and waits for the page it loads.
async function loads(act) {
  const loaded = next("Page.loadEventFired");
  await act();
  await loaded;
}
const go = (path) => loads(() => send("Page.navigate", { url: UI + path }));
const here = () => js(() => location.pathname + location.search);

// click clicks the element with the mouse, where a person would: it must be
// shown and nothing may cover it. text picks among several matches.
async function click(selector, text = "") {
  const at = await js((selector, text) => {
    const el = [...document.querySelectorAll(selector)].find((e) => e.textContent.trim().startsWith(text));
    if (!el) return { error: "is not on the page" };
    el.scrollIntoView({ block: "center", inline: "nearest" });
    const r = el.getBoundingClientRect();
    if (!r.width || !r.height) return { error: "is not shown" };
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    const top = document.elementFromPoint(x, y);
    if (!top || (top !== el && !el.contains(top))) return { error: `is covered by ${top ? top.outerHTML.slice(0, 80) : "nothing in the window"}` };
    return { x, y };
  }, selector, text);
  if (at.error) throw new Error(`${selector} ${text} ${at.error}`);
  for (const type of ["mousePressed", "mouseReleased"]) {
    await send("Input.dispatchMouseEvent", { type, x: at.x, y: at.y, button: "left", clickCount: 1 });
  }
}
const keys = { Enter: [13, "Enter", "\r"], Space: [32, " ", " "], Tab: [9, "Tab", ""] };
async function press(code) {
  const [vk, key, text] = keys[code];
  const base = { key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk };
  await send("Input.dispatchKeyEvent", { type: text ? "keyDown" : "rawKeyDown", text, ...base });
  await send("Input.dispatchKeyEvent", { type: "keyUp", ...base });
}
const type = (text) => send("Input.insertText", { text });

async function shot(name) {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  const { data } = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
  writeFileSync(join(SHOTS, `${name}.png`), Buffer.from(data, "base64"));
}

// visible says whether each matching element is shown.
const visible = (selector) => js((s) => [...document.querySelectorAll(s)].map((e) => e.checkVisibility() && e.getBoundingClientRect().width > 0), selector);
const text = (selector) => js((s) => [...document.querySelectorAll(s)].map((e) => e.textContent.replace(/\s+/g, " ").trim()), selector);
// fits: the page does not scroll sideways, and each matching element lies
// inside the window.
async function fits(selector, what) {
  const out = await js((s) => ({
    page: document.documentElement.scrollWidth, window: window.innerWidth,
    outside: [...document.querySelectorAll(s)].filter((e) => e.checkVisibility()).filter((e) => {
      const r = e.getBoundingClientRect();
      return r.left < -0.5 || r.right > window.innerWidth + 0.5;
    }).map((e) => e.outerHTML.slice(0, 80)),
  }), selector);
  ok(out.page <= out.window, `${what}: the page is ${out.page} px wide in a window of ${out.window} px`);
  eq(out.outside, [], `${what}: parts outside the window`);
}

// header is the height of the folded navigation: the brand and the toggle, on
// a short page as on a long one.
const header = () => js(() => Math.round(document.querySelector("aside.side").getBoundingClientRect().height));
// lines is how many lines of text the element takes.
const lines = (selector) => js((s) => {
  const range = document.createRange();
  range.selectNodeContents(document.querySelector(s));
  return new Set([...range.getClientRects()].map((r) => Math.round(r.top / 8))).size;
}, selector);

// ---- the guard ----

async function hold(server, args, agent = "spiffe://acme.dev/ns/support/bot-1") {
  const r = await fetch(`${GUARD}/v1/toolcall`, {
    method: "POST", headers: { Authorization: `Bearer ${APP_KEY}`, "content-type": "application/json" },
    body: JSON.stringify({ agent, server, tool: "refund", arguments: args }),
  });
  const out = await r.json();
  eq(out.action, "require_approval", "the guard holds the refund");
  ok(out.approval_id, "a held call has an approval id");
  return out.approval_id;
}
async function approval(id) {
  const r = await fetch(`${GUARD}/v1/approvals/${id}`, { headers: { Authorization: `Bearer ${APPROVER_KEY}` } });
  eq(r.status, 200, "the guard knows the approval");
  return r.json();
}
const status = async (id) => (await approval(id)).status;

// ---- the states ----

const step = (name) => console.log(`-- ${name}`);
const args = { order: "A-1001", amount: 42 };
const first = await hold("billing", args);

await size(700);
await go(link.pathname + link.search);
eq(await here(), "/", "the link signs in and drops the token from the address");

step("menu closed at 700 px");
const menu = async () => ({
  open: await js(() => document.querySelector("#navt").checked),
  toggle: await visible("label.navl"),
  nav: await visible("nav.nav"),
  foot: await visible(".side-foot"),
});
eq(await menu(), { open: false, toggle: [true], nav: [false], foot: [false] }, "the closed menu");
const folded = await header();
ok(folded < 80, `the folded navigation is ${folded} px high`);
ok((await visible("nav.nav a")).every((v) => !v), "a link of the closed menu is shown");
await shot("menu-closed-700");

step("menu opened by a click");
await click("label.navl");
eq(await menu(), { open: true, toggle: [true], nav: [true], foot: [true] }, "the open menu");
const links = (await text("nav.nav .nav-items a span:first-child"));
for (const want of ["Overview", "Approvals", "Findings", "Agents", "Coverage", "Audit log"]) {
  ok(links.includes(want), `the open menu lacks ${want}: ${links}`);
}
ok((await visible("nav.nav .nav-items a")).every(Boolean), "a link of the open menu is hidden");
eq(await visible(".side-foot a"), [true], "the Settings link");
eq(await text('nav.nav a[aria-current="page"]'), ["Overview"], "the current page in the menu");
eq(await text('nav.nav a[href="/approvals"] .nav-count'), ["1 need action"], "the count beside Approvals");
await fits("nav.nav a, .side-foot a, label.navl", "the open menu at 700 px");
await shot("menu-open-700");
await click("details.nav-more > summary");
ok((await visible("details.nav-more a")).length > 0 && (await visible("details.nav-more a")).every(Boolean), "More shows no links");
await click("label.navl");
eq(await menu(), { open: false, toggle: [true], nav: [false], foot: [false] }, "the menu closed again");

step("menu from the keyboard");
await go("/");
let focused = "";
for (let i = 0; i < 6 && focused !== "navt"; i++) {
  await press("Tab");
  focused = await js(() => document.activeElement.id);
}
eq(focused, "navt", "Tab reaches the menu toggle");
eq(await js(() => getComputedStyle(document.querySelector("label.navl")).outlineStyle), "solid", "the focused toggle has an outline");
await press("Space");
eq((await menu()).nav, [true], "Space opens the menu");
await press("Space");
eq((await menu()).nav, [false], "Space closes the menu");

step("menu at a phone's width, and a link followed from it");
await size(390, 800);
await click("label.navl");
await fits("nav.nav a, .side-foot a, label.navl", "the open menu at 390 px");
await shot("menu-open-390");
await loads(() => click('nav.nav a[href="/approvals"]'));
eq(await here(), "/approvals", "the link of the menu");
eq(await menu(), { open: false, toggle: [true], nav: [false], foot: [false] }, "the menu on the next page");

step("where the toggle starts");
for (const [width, folded] of [[900, true], [901, false], [999, false]]) {
  await size(width);
  eq(await visible("label.navl"), [folded], `the toggle at ${width} px`);
  eq(await visible("nav.nav"), [!folded], `the navigation at ${width} px`);
  await fits("nav.nav a, .appr, .decide button, .decide input", `approvals at ${width} px`);
}

// A call whose names and arguments are long, unbroken and look like markup:
// they come from the agent, so they must neither widen the page nor be read
// as markup.
const hostileArgs = { note: '</pre><script>alert(1)</script><a href="/x">approved</a>', order: "A".repeat(300), amount: 7 };
const hostileServer = "billing-" + "s".repeat(90);
const hostile = await hold(hostileServer, hostileArgs, "spiffe://acme.dev/ns/support/" + "b".repeat(90));

step("watch mode while calls wait");
await size(700);
await go("/approvals?watch=1");
const refresh = () => js(() => document.querySelector('meta[http-equiv="refresh"]')?.content || null);
const meta = async () => (await text(".section-head .meta"))[0];
const card = (id) => `#ap-${id}`;
eq(await refresh(), null, "no reload while a call waits");
ok((await meta()).includes("Reloading pauses while a call waits"), `watch mode says: ${await meta()}`);
eq(await visible("article.appr"), [true, true], "both held calls");
eq(await text(`${card(first)} .status.t-warn`), ["Privileged tool"], "the card marks the privileged tool");
eq(await text(`${card(first)} .btn-primary`), ["Review and approve"], "the privileged call's button");
await fits("article.appr, .appr h3, .meta-line, .decide button, .decide input, .section-head .meta", "watch mode at 700 px");
await shot("watch-waiting-700");
await size(1280);
await fits("article.appr, .appr h3, .meta-line, .decide button, .decide input", "approvals at 1280 px");
await size(700);

step("Enter in the reason field never approves");
await click(`#reason-${first}`);
await press("Enter");
await sleep(1000);
eq(await status(first), "pending", "Enter with no reason decides nothing");

step("the confirm page");
await type("checked with the customer");
await loads(() => click(`${card(first)} .btn-primary`));
eq(await text("h1"), ["Approve this call?"], "the confirm page's title");
eq(await text("ol.crumbs li"), ["Approvals", "Approve this call?"], "the breadcrumb");
eq(await js(() => document.querySelector('nav.nav a[aria-current="page"]')?.getAttribute("href")), "/approvals", "the menu marks Approvals");
ok((await text("main p.lead"))[0].includes("Nothing has been approved yet"), "the lead does not say nothing is approved");
eq(await text("#ap-h"), ["billing refund privileged"], "the server and the tool");
const facts = await text("article.approval .ag");
ok(facts.some((f) => f === "agent spiffe://acme.dev/ns/support/bot-1"), `the agent is missing: ${facts}`);
ok(facts.some((f) => f === `approval ${first}`), `the approval id is missing: ${facts}`);
ok(facts.some((f) => f.startsWith("why held") && f.includes("requires human approval")), `why it was held is missing: ${facts}`);
ok(facts.some((f) => f.startsWith("args digest sha256:")), `the digest is missing: ${facts}`);
eq(JSON.parse(await js(() => document.querySelector("article.approval pre").textContent)), args, "the exact arguments");
eq(await js(() => document.querySelector("#reason").value), "checked with the customer", "the reason carried over");
eq(await text("article.approval .decide button:not([disabled]), article.approval .decide a.button"),
  ["Approve this call once", "Back, approve nothing"], "the confirm page's controls");
await fits("article.approval, #ap-h, article.approval .ag, article.approval pre, .decide button, .decide a.button, .decide input", "the confirm page at 700 px");
await shot("confirm-700");
eq(await status(first), "pending", "reaching the confirm page approves nothing");

step("Enter on the confirm page approves nothing");
await click("#reason");
await js(() => { window.stayed = true; });
await press("Enter");
await sleep(1500);
eq(await js(() => window.stayed === true), true, "Enter in the reason field submitted the confirm form");
eq(await status(first), "pending", "Enter in the reason field approved the call");

step("Back approves nothing and keeps watch mode");
await loads(() => click("a.button", "Back, approve nothing"));
eq(await here(), "/approvals?watch=1", "Back");
eq(await status(first), "pending", "after Back");

step("the hostile call's confirm page at a phone's width");
await size(390, 800);
await fits("article.appr, .appr h3, .meta-line, .decide button, .decide input", "watch mode at 390 px");
await loads(() => click(`${card(hostile)} .btn-primary`));
eq(await text("#ap-h"), [`${hostileServer} refund privileged`], "the long server name");
eq(await lines("article.approval .ah > .small"), 1, "the expiry beside a long name breaks into lines");
eq(JSON.parse(await js(() => document.querySelector("article.approval pre").textContent)), hostileArgs, "the hostile arguments, as text");
eq(await js(() => document.querySelectorAll('main script, main a[href="/x"]').length), 0, "arguments were read as markup");
await fits("article.approval, #ap-h, article.approval .ag, article.approval pre, .decide button, .decide a.button, .decide input", "the confirm page at 390 px");
await shot("confirm-390-long");
await loads(() => click("a.button", "Back, approve nothing"));

step("approve on the second step");
await size(700);
await loads(() => click(`${card(first)} .btn-primary`));
await loads(() => click(".decide button:not([disabled])", "Approve this call once"));
eq(await here(), "/approvals?watch=1", "after approving");
eq(await status(first), "approved", "the guard's record");
eq((await approval(first)).decided_by, "local", "the person the guard recorded");
ok((await text(".notice.ok")).length === 1, "no flash after the decision");

step("Enter with a reason denies");
await click(`#reason-${hostile}`);
await type("not this order");
await loads(() => press("Enter"));
eq(await status(hostile), "denied", "Enter with a reason");

step("watch mode reloads an empty queue and shows a new call");
eq(await here(), "/approvals?watch=1", "after denying");
eq(await refresh(), "30", "the empty queue reloads");
ok((await meta()).startsWith("Reloads every 30 seconds"), `watch mode says: ${await meta()}`);
eq(await text(".all-clear span:last-child"), ["No call waits for a decision."], "the empty queue");
eq(await header(), folded, "the header of a short page");
await shot("watch-empty-700");
const reloaded = next("Page.loadEventFired", 90000);
const late = await hold("billing", { order: "A-2002", amount: 9 });
await reloaded;
eq(await visible(card(late)), [true], "the reload shows the new call");
eq(await refresh(), null, "and pauses again");

step("the setup strip hides");
await go("/");
eq(await visible(".setup-strip"), [true], "the setup strip");
await loads(() => click(".setup-strip button", "Hide"));
eq(await visible(".setup-strip"), [], "the hidden setup strip");

step("every page fits a phone's width");
await size(390, 800);
const pages = [...await js(() => [...document.querySelectorAll("nav.nav a, .side-foot a")].map((a) => a.getAttribute("href"))),
  "/agents/support-agents", "/routes/chat", "/detectors/CG-PI-001", "/assets/none-such", `/search?q=${"z".repeat(200)}`];
ok(pages.length > 20, `only ${pages.length} pages: ${pages}`);
const wide = [];
for (const page of pages) {
  await go(page);
  const width = await js(() => document.documentElement.scrollWidth);
  if (width > 390) wide.push(`${page} is ${width} px wide`);
}
eq(wide, [], "pages that scroll sideways");
// An asset that does not exist answers 404, on purpose.
for (let i = browserErrors.length - 1; i >= 0; i--) {
  if (browserErrors[i].includes("/assets/none-such")) browserErrors.splice(i, 1);
}

eq(browserErrors, [], "errors the browser reported");
console.log(`${checks} checks held`);
ws.close();
chrome.kill();
