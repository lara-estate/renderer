// Lara Estate renderer: a polite browser crawler for websites that build their pages with JavaScript.
// It never logs in, only reads public pages on the customer's own site, honours robots.txt, and sends each rendered page to the server.
// Security: the run's only input is a job id; the site comes from our server (so public run logs show nothing about the customer);
// the callback address is fixed here; every address the browser or the sitemap reader wants to reach must be a public one
// (the workflow also firewalls private networks for this process); the logs carry counts only, never addresses.
import { chromium } from "playwright";
import crypto from "node:crypto";
import zlib from "node:zlib";
import dns from "node:dns/promises";
import net from "node:net";

const CALLBACK = "https://hnxekipminodtplxhhvr.supabase.co/functions/v1/public/v1/render";
const { JOB, RENDER_KEY } = process.env;
if (!/^[0-9a-f-]{36}$/.test(JOB || "") || !RENDER_KEY) { console.error("missing settings"); process.exit(2); }
const sig = crypto.createHmac("sha256", RENDER_KEY).update(JOB).digest("hex");
let SITE_URL = "", MAX = 40;

// --- public-destination guard
function privateIp(ip) {
  if (net.isIPv4(ip)) { const [a, b] = ip.split(".").map(Number); return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 168 || b === 0)) || (a === 198 && (b === 18 || b === 19)) || (a === 168 && b === 63) || a >= 224; }
  const x = ip.toLowerCase(); if (/^::ffff:\d+\.\d+\.\d+\.\d+$/.test(x)) return privateIp(x.slice(7));
  return x.startsWith("::") || x.startsWith("64:ff9b:") || x.startsWith("fc") || x.startsWith("fd") || x.startsWith("fe8") || x.startsWith("fe9") || x.startsWith("fea") || x.startsWith("feb") || x.startsWith("ff");
}
const hostCache = new Map();
function publicUrl(u) {
  let x; try { x = new URL(u); } catch { return Promise.resolve(false); }
  if (!/^https?:$/.test(x.protocol)) return Promise.resolve(false);
  const h = x.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (h === "localhost" || /\.(localhost|local|internal|lan|home|corp)$/.test(h) || !h.includes(".") && !net.isIP(h)) return Promise.resolve(false);
  if (net.isIP(h)) return Promise.resolve(!privateIp(h));
  if (!hostCache.has(h)) hostCache.set(h, dns.lookup(h, { all: true }).then((a) => a.length > 0 && a.every((r) => !privateIp(r.address))).catch(() => false));
  return hostCache.get(h);
}
// fetch that checks every hop of a redirect chain
async function safeFetch(u, opts = {}) {
  for (let hop = 0; hop < 5; hop++) {
    if (!(await publicUrl(u))) throw new Error("address refused");
    const r = await fetch(u, { ...opts, redirect: "manual" });
    if (r.status >= 300 && r.status < 400 && r.headers.get("location")) { u = new URL(r.headers.get("location"), u).href; continue; }
    return r;
  }
  throw new Error("too many redirects");
}
const UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 LaraEstateBot/1.0";
const SLD = new Set(["com", "co", "org", "net", "gov", "edu", "ac"]);
const baseDomain = (h) => { const p = h.toLowerCase().split("."); const n = p.length; return n <= 2 ? p.join(".") : (p[n - 1].length === 2 && SLD.has(p[n - 2]) ? p.slice(-3) : p.slice(-2)).join("."); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);

async function post(route, body, headers = {}) {
  for (let i = 0; i < 3; i++) {
    try {
      const r = await fetch(CALLBACK + route, { method: "POST", headers: { "x-job": JOB, "x-sig": sig, ...headers }, body });
      if (r.ok) return true; log("callback", route, "->", r.status);
      if (r.status === 401 || r.status === 403 || r.status === 410) return false;
    } catch (e) { log("callback error"); }
    await sleep(1500 * (i + 1));
  }
  return false;
}

let origin = "", startHost = "";
const seen = new Set(), queue = [], skipped = []; let sent = 0;
const keyOf = (u) => { const x = new URL(u); x.hash = ""; return x.origin + (x.pathname.replace(/\/+$/, "") || "/") + x.search; };
const SKIP_EXT = /\.(?:jpe?g|png|gif|webp|svg|avif|pdf|zip|mp4|mp3|css|js|ico|woff2?|xml|txt|json|docx?|xlsx?|pptx?)$/i;
function add(u, front = false) {
  try {
    const x = new URL(u, origin); x.hash = ""; if (!/^https?:$/.test(x.protocol)) return;
    if (baseDomain(x.hostname) !== baseDomain(startHost) || SKIP_EXT.test(x.pathname)) return;
    x.protocol = new URL(origin).protocol; x.host = new URL(origin).host;
    const k = keyOf(x.href); if (seen.has(k)) return; seen.add(k); front ? queue.unshift(x.href) : queue.push(x.href);
  } catch { /* bad url */ }
}

// robots.txt (Disallow for *) and sitemaps
let disallow = []; const maps = [];
async function readRobots() {
  try {
    const r = await safeFetch(origin + "/robots.txt", { headers: { "User-Agent": UA } }); if (!r.ok) return; const t = await r.text(); let on = false;
    for (const line of t.split(/\r?\n/)) { const l = line.replace(/#.*/, "").trim(); const m = /^([a-z-]+)\s*:\s*(.*)$/i.exec(l); if (!m) continue; const k = m[1].toLowerCase(), v = m[2].trim();
      if (k === "user-agent") on = v === "*"; else if (k === "disallow" && on && v) disallow.push(v); else if (k === "sitemap") maps.push(v); }
  } catch { /* none */ }
}
const blocked = (u) => { const p = new URL(u).pathname; return disallow.some((d) => d !== "/" ? p.startsWith(d) : true); };
async function sitemapUrls() {
  const out = [], done = new Set(); const todo = [...maps, origin + "/sitemap.xml", origin + "/wp-sitemap.xml", origin + "/sitemap_index.xml"]; let n = 0;
  while (todo.length && n < 20) {
    const u = todo.shift(); if (done.has(u)) continue; done.add(u); n++;
    try { const r = await safeFetch(u, { headers: { "User-Agent": UA } }); if (!r.ok) continue; const t = await r.text();
      for (const m of t.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/g)) { const loc = m[1].replace(/&amp;/g, "&"); if (/\.xml(\.gz)?(\?|$)/i.test(loc)) todo.push(loc); else out.push(loc); } } catch { /* skip */ }
  }
  return out;
}

// Many sites only build a section when it scrolls into view: scroll like a visitor (real wheel events), until the page stops growing.
async function autoScroll(page) {
  const size = () => page.evaluate(() => ({ h: document.documentElement.scrollHeight, w: document.body.innerText.length })).catch(() => ({ h: 0, w: 0 }));
  let prev = await size(), still = 0;
  for (let i = 0; i < 24; i++) {
    await page.mouse.wheel(0, 700).catch(() => {}); await sleep(320);
    if (i % 3 === 2) { const cur = await size(); still = (cur.h === prev.h && cur.w === prev.w) ? still + 1 : 0; prev = cur; if (still >= 2 && i > 8) break; }
  }
  await page.evaluate(() => window.scrollTo(0, 0)).catch(() => {});
}
// serialise the rendered page without scripts and styles (the server only needs the text, links and images)
const SNAPSHOT = () => {
  // tell the server which elements the browser really displays as blocks (custom elements have no block meaning of their own)
  document.querySelectorAll("body *").forEach((e) => { const d = getComputedStyle(e).display; if (/^(block|flex|grid|list-item|table|flow-root)/.test(d)) e.setAttribute("data-lara-b", "1"); });
  const root = document.documentElement.cloneNode(true);
  root.querySelectorAll("script,style,link[rel=stylesheet],noscript,iframe,svg,canvas,template,video,audio,object,embed").forEach((e) => e.remove());
  root.querySelectorAll("*").forEach((e) => { for (const a of [...e.attributes]) { if (a.name === "style" || a.name.startsWith("on") || (a.value && a.value.length > 1500 && !/^(?:href|src|data-src|data-lazy-src|srcset|content)$/.test(a.name))) e.removeAttribute(a.name); } });
  return "<!doctype html>" + root.outerHTML;
};

async function visit(ctx, url) {
  const page = await ctx.newPage();
  try {
    await page.goto(url, { waitUntil: "domcontentloaded", timeout: 30000 });
    await page.waitForLoadState("networkidle", { timeout: 9000 }).catch(() => {});
    await autoScroll(page); await page.waitForLoadState("networkidle", { timeout: 4000 }).catch(() => {}); await sleep(500);
    const final = page.url();
    if (baseDomain(new URL(final).hostname) !== baseDomain(startHost)) throw new Error("left the site");
    if (!(await publicUrl(final))) throw new Error("address refused");
    const links = await page.$$eval("a[href]", (as) => as.map((a) => a.href));
    let html = await page.evaluate(SNAPSHOT);
    if (html.length > 2_500_000) html = html.slice(0, 2_500_000);
    return { final, html, links };
  } finally { await page.close().catch(() => {}); }
}

async function main() {
  const jr = await fetch(CALLBACK + "/job", { method: "POST", headers: { "x-job": JOB, "x-sig": sig } }).catch(() => null);
  const jj = jr && jr.ok ? await jr.json().catch(() => ({})) : {};
  if (!jj.site || !/^https?:\/\//.test(jj.site)) { log("job not available"); return; }
  SITE_URL = jj.site; MAX = Math.min(60, Math.max(1, parseInt(jj.maxPages, 10) || 40));
  origin = new URL(SITE_URL).origin; startHost = new URL(SITE_URL).hostname;
  if (!(await publicUrl(SITE_URL))) { await post("/done", JSON.stringify({ error: "private or internal address refused" }), { "content-type": "application/json" }); log("start address refused"); return; }
  log("render start, max", MAX);
  const browser = await chromium.launch({ args: ["--disable-dev-shm-usage"] });   // Chromium sandbox stays ON
  const ctx = await browser.newContext({ userAgent: UA, viewport: { width: 1440, height: 900 }, locale: "en-US", ignoreHTTPSErrors: false });
  let refused = 0;
  await ctx.route("**/*", async (route) => {
    const rq = route.request(), t = rq.resourceType(), u = rq.url();
    if (t === "media" || t === "font" || t === "image") return route.abort();
    if (/^(data|blob):/.test(u)) return route.continue();
    if (!(await publicUrl(u))) { refused++; return route.abort("blockedbyclient"); }
    return route.continue();
  });
  await ctx.routeWebSocket(/.*/, (ws) => ws.close());                                  // pages are read, not used: no live connections
  // 1) the start page tells us the real address (www / no-www, language redirect)
  const first = await visit(ctx, SITE_URL).catch(() => { log("start page failed"); return null; });
  if (!first) { await post("/done", JSON.stringify({ error: "the website could not be opened in a browser" }), { "content-type": "application/json" }); await browser.close(); return; }
  origin = new URL(first.final).origin; seen.add(keyOf(first.final)); seen.add(keyOf(SITE_URL));
  await readRobots();
  const sendPage = async (res) => { const ok = await post("/page", zlib.gzipSync(Buffer.from(res.html, "utf-8")), { "x-url": encodeURIComponent(res.final), "content-type": "application/gzip" }); if (ok) sent++; return ok; };
  await sendPage(first); for (const l of first.links) add(l);            // the start page's own links are the most important pages
  const sm = await sitemapUrls(); log("sitemap urls", sm.length);
  let smDone = false;
  const t0 = Date.now();
  while (sent < MAX && (queue.length || !smDone) && Date.now() - t0 < 8.5 * 60_000) {
    if (!queue.length && !smDone) { smDone = true; for (const u of sm) add(u); continue; }
    const batch = queue.splice(0, 2);
    await Promise.all(batch.map(async (u) => {
      if (sent >= MAX) return; if (blocked(u)) { skipped.push({ url: u, reason: "robots.txt" }); return; }
      try { const res = await visit(ctx, u); if (await sendPage(res)) { log("page", sent); for (const l of res.links) add(l); } }
      catch (e) { skipped.push({ url: u, reason: String(e.message).split("\n")[0].slice(0, 80) }); log("skip"); }
    }));
    await sleep(250);
  }
  await browser.close();
  await post("/done", JSON.stringify({ pages: sent, skipped: skipped.slice(0, 40) }), { "content-type": "application/json" });
  log("done", sent, "pages,", skipped.length, "skipped,", refused, "requests refused");
}
main().catch(async (e) => { console.error("render failed:", e && e.name); await post("/done", JSON.stringify({ error: String(e && e.message || e).split("\n")[0].slice(0, 200) }), { "content-type": "application/json" }); process.exit(1); });
