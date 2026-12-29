// One picture of a console page: node hack/console-shot.mjs PROFILE OUT
// WIDTH HEIGHT dark|light LINK PAGE [CLICK]. It signs in with LINK, the one the
// console prints, then opens the path PAGE and, with CLICK, pictures the page
// that clicking that CSS selector loads. hack/docs/guides/07-console.sh
// renders the docs' images with it. A resource that fails to load fails the
// picture.
import { writeFileSync } from "node:fs";
import { launch } from "./console-browser.mjs";

const [profile, out, width, height, scheme, link, page, click] = process.argv.slice(2);
if (!page) throw new Error("usage: console-shot.mjs PROFILE OUT WIDTH HEIGHT dark|light LINK PAGE");

const browser = await launch(profile, scheme);
await browser.size(Number(width), Number(height));
const go = (url) => browser.loads(() => browser.send("Page.navigate", { url }));
await go(link);
await go(new URL(page, link).href);
if (click) await browser.loads(() => browser.js((sel) => document.querySelector(sel).click(), click));
const failed = await browser.js(() => document.querySelector("main h1") ? "" : document.body.innerText.slice(0, 200));
if (failed) throw new Error(`${page} is not a console page: ${failed}`);
const png = await browser.picture();
if (browser.errors.length) throw new Error(`errors the browser reported: ${browser.errors.join("; ")}`);
writeFileSync(out, png);
browser.close();
