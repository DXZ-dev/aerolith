"use strict";
// ---------- language (English / Español) ----------
// The English text in the code is the key: Spanish comes from i18n.js (exact text or a pattern for
// text with numbers). Anything without a translation stays in English.
const I18N = window.AEROLITH_I18N || { es: {}, patterns: [] };
let LANG = (() => {
  try { const v = localStorage.getItem("aerolith.lang"); if (v === "es" || v === "en") return v; } catch { /* no storage */ }
  return (navigator.language || "en").toLowerCase().startsWith("es") ? "es" : "en";
})();
const PATTERNS = (I18N.patterns || []).map(([re, to]) => [new RegExp(re), to]);
function tr(s) {
  if (LANG !== "es" || typeof s !== "string" || s === "") return s;
  const hit = I18N.es[s];
  if (hit !== undefined) return hit;
  for (const [re, to] of PATTERNS) if (re.test(s)) return s.replace(re, to);
  return s;
}
function setLang(l) {
  LANG = l;
  try { localStorage.setItem("aerolith.lang", l); } catch { /* not kept */ }
  document.documentElement.lang = l;
  translateStatic();
  render(true);
}
// The fixed parts of index.html (the English text is remembered the first time).
function translateStatic() {
  for (const [sel, attr] of [[".skip", null], [".brand small", null], ["#find", "aria-label"]]) {
    const el = document.querySelector(sel);
    if (!el) continue;
    if (attr) { el.dataset.en = el.dataset.en || el.getAttribute(attr); el.setAttribute(attr, tr(el.dataset.en)); continue; }
    el.dataset.en = el.dataset.en || el.textContent;
    el.textContent = tr(el.dataset.en);
  }
  const f = document.getElementById("find");
  if (f) { const kbd = f.querySelector(".kbd"); f.dataset.enLabel = f.dataset.enLabel || f.firstChild.textContent.trim(); f.firstChild.textContent = tr(f.dataset.enLabel) + " "; if (kbd) f.append(kbd); }
}

// AEROLITH Server web interface. Visual language from the AEROLITH Figma design; every number
// comes from the engine's API. Screens whose engine is not built yet say so and show no data.

const ICONS = {
  overview: "M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z",
  dns: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c2.5 3 2.5 15 0 18M12 3c-2.5 3-2.5 15 0 18",
  protection: "M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6z",
  localdns: "M3 11l9-8 9 8M5 10v10h14V10M10 20v-6h4v6",
  doctor: "M12 21s-7-4.4-7-10a4 4 0 0 1 7-2.6A4 4 0 0 1 19 11c0 5.6-7 10-7 10zM8 12h2l1.5-2.5L13 14l1-2h2",
  querylog: "M4 5h16M4 10h16M4 15h10M4 20h7",
  blocklists: "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",
  cache: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
  devices: "M4 5h16v10H4zM8 19h8M12 15v4",
  adaptive: "M3 12h4l3-8 4 16 3-8h4",
  bandwidth: "M4 20V10M10 20V4M16 20v-7M22 20H2",
  gaming: "M6 9h4M8 7v4M15 9h.01M18 11h.01M7 4h10a5 5 0 0 1 5 5v4a4 4 0 0 1-7 2.6L14 14h-4l-1 1.6A4 4 0 0 1 2 13V9a5 5 0 0 1 5-5z",
  streaming: "M4 5h16v11H4zM10 9l4 2-4 2zM8 20h8",
  downloads: "M12 3v12M7 10l5 5 5-5M4 21h16",
  diagnostics: "M22 12h-4l-3 9L9 3l-3 9H2",
  routing: "M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a9 9 0 0 1-9 9",
  activity: "M12 8v4l3 3M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z",
  servers: "M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01",
  settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM4 12h2M18 12h2M12 4v2M12 18v2M6.3 6.3l1.4 1.4M16.3 16.3l1.4 1.4M6.3 17.7l1.4-1.4M16.3 7.7l1.4-1.4",
  updates: "M21 12a9 9 0 1 1-3-6.7L21 8M21 3v5h-5",
};

const NAV = [
  ["Workspace", [["overview", "Overview"], ["dns", "DNS Intelligence"], ["protection", "DNS Protection"], ["querylog", "Query log"], ["localdns", "Local DNS"], ["blocklists", "Blocklist Sources"], ["cache", "Cache Intelligence"]]],
  ["Network", [["devices", "Devices & profiles"], ["adaptive", "Adaptive network"], ["bandwidth", "Bandwidth"], ["gaming", "Gaming"], ["streaming", "Streaming"], ["downloads", "Downloads"], ["routers", "Routers & switches"], ["doctor", "Network doctor"], ["diagnostics", "Diagnostics"], ["routing", "Smart routing"]]],
  ["System", [["activity", "Activity log"], ["servers", "Server manager"], ["settings", "Settings"], ["updates", "Update center"]]],
];

const PLANNED = {};

const RTYPES = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS" };
const LIVE = new Set(["overview", "diagnostics", "doctor", "dns", "cache", "devices", "gaming", "streaming", "downloads", "adaptive", "bandwidth", "servers"]);
const LIVE_MS = 5000;
let timer = null;

const TR_ATTRS = new Set(["placeholder", "title", "aria-label", "alt"]);
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "grow") el.style.flexGrow = String(v); // CSSOM: allowed by the CSP
    else if (k === "pct2") el.style.width = `${Math.max(0, Math.min(100, v))}%`;
    else if (k === "pct") el.style.height = `${Math.max(0, Math.min(100, v))}%`;
    else el.setAttribute(k, v === true ? "" : TR_ATTRS.has(k) ? tr(String(v)) : v);
  }
  for (const k of kids.flat(Infinity)) if (k != null && k !== false) el.append(k instanceof Node ? k : typeof k === "string" ? tr(k) : String(k));
  return el;
}
function svg(name) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("d", ICONS[name] || ""); s.append(p);
  return s;
}
const fmt = (n) => (n == null ? "—" : Number(n).toLocaleString());
const pct = (x) => (x == null ? null : (x * 100).toFixed(1) + "%");
const na = (text) => h("span", { class: "na" }, text || "No measurements yet");

async function api(path, opts) {
  const r = await fetch("/api/v1" + path, Object.assign({ headers: { Accept: "application/json" } }, opts));
  const body = await r.json().catch(() => ({}));
  if (!r.ok) {
    const e = new Error(body.error || `request failed (${r.status})`);
    e.setup = !!body.setup_required; e.login = !!body.login_required;
    throw e;
  }
  return body;
}
const post = (path, data) => api(path, { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json" }, body: JSON.stringify(data || {}) });

function duration(s) {
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d} d ${hh} h` : hh ? `${hh} h ${m} min` : `${m} min ${s % 60} s`;
}
function greeting() {
  const hr = new Date().getHours();
  return hr < 12 ? "Good morning" : hr < 19 ? "Good afternoon" : "Good evening";
}
function head(title, sub, right) {
  return h("header", { class: "head" }, h("div", {}, h("h1", {}, title), sub ? h("p", { class: "sub" }, sub) : null), right || null);
}
function card(eyebrow, title, ...body) {
  return h("section", { class: "card" }, eyebrow ? h("p", { class: "eyebrow" }, eyebrow) : null, title ? h("h2", {}, title) : null, ...body);
}
function statCard(eyebrow, value, foot, cls) {
  return h("section", { class: "card" }, h("p", { class: "eyebrow" }, eyebrow), h("div", { class: "stat " + (cls || "") }, value), foot ? h("div", { class: "stat-foot" }, foot) : null);
}
function kv(pairs) {
  return h("dl", { class: "kv" }, pairs.map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
}
function protectionPill(sys, ups) {
  const on = sys.filter_enabled && ups.some((u) => u.healthy);
  return h("span", { class: "pill " + (on ? "on" : "off") }, h("span", { class: "dot " + (on ? "ok" : "bad") }), on ? "Protection on" : "Protection off");
}
function preferred(ups) { return ups.find((u) => u.healthy) || null; }
function lanAddr(sys) {
  return ((sys.dns_listen || []).find((a) => !a.startsWith("127.")) || "127.0.0.1:53").replace(/:\d+$/, "");
}

// ---------- customizable overview ----------
// [id, name, default width in columns (of 3)]
const OV_META = [
  ["quality", "Network quality", 1], ["latency", "Latency", 1], ["blocked", "Blocked by AEROLITH", 1],
  ["speed", "Internet speed", 1], ["services", "Services and sites", 2], ["scan", "Network scan", 2],
  ["devices", "Connected devices", 2], ["protection", "Protection center", 1],
  ["traffic", "Real-time traffic", 2], ["activity", "DNS activity", 1],
  ["latencychart", "Latency chart", 1], ["pipeline", "Query pipeline", 1], ["connection", "Connection details", 1],
  ["optimization", "Optimization", 3],
];
const OV_KEY = "aerolith.overview.v1";
let ovEdit = false;
function ovLoad() {
  const known = new Map(OV_META.map((m) => [m[0], m]));
  try {
    const raw = JSON.parse(localStorage.getItem(OV_KEY));
    if (raw && Array.isArray(raw.items)) {
      const items = raw.items.filter((i) => known.has(i.id)).map((i) => ({ id: i.id, span: [1, 2, 3].includes(i.span) ? i.span : known.get(i.id)[2], hidden: !!i.hidden }));
      for (const m of OV_META) if (!items.some((i) => i.id === m[0])) items.push({ id: m[0], span: m[2], hidden: false });
      return items;
    }
  } catch { /* fall through to the default layout */ }
  return OV_META.map(([id, , span]) => ({ id, span, hidden: false }));
}
function ovSave(items) { try { localStorage.setItem(OV_KEY, JSON.stringify({ items })); } catch { /* private mode: layout is not kept */ } }

function overviewShell(W, headEl) {
  const items = ovLoad();
  const redraw = () => render(true);
  const commit = () => { ovSave(items); redraw(); };
  const title = (id) => OV_META.find((m) => m[0] === id)[1];
  const move = (id, d) => {
    const vis = items.filter((x) => !x.hidden);
    const t = vis[vis.findIndex((x) => x.id === id) + d];
    if (!t) return;
    const a = items.findIndex((x) => x.id === id), b = items.findIndex((x) => x.id === t.id);
    [items[a], items[b]] = [items[b], items[a]];
    commit();
  };
  let dragId = null;
  const build = (it) => { try { return W[it.id](); } catch (e) { return card(title(it.id), null, h("p", { class: "err" }, e.message)); } };
  const wrapItem = (it) => {
    const el = h("div", { class: "ov-item span-" + it.span + (ovEdit ? " editing" : ""), "data-id": it.id, draggable: ovEdit ? "true" : null }, build(it));
    if (ovEdit) {
      el.append(h("div", { class: "ov-tools", role: "group", "aria-label": "Card controls" },
        h("button", { type: "button", class: "quiet small-btn", "aria-label": "Move earlier", title: "Move earlier", onclick: () => move(it.id, -1) }, "←"),
        h("button", { type: "button", class: "quiet small-btn", "aria-label": "Move later", title: "Move later", onclick: () => move(it.id, 1) }, "→"),
        h("button", { type: "button", class: "quiet small-btn", title: "Change the width", onclick: () => { it.span = (it.span % 3) + 1; commit(); } }, ["Narrow", "Medium", "Wide"][it.span - 1]),
        h("button", { type: "button", class: "quiet small-btn", "aria-label": "Hide this card", title: "Hide this card", onclick: () => { it.hidden = true; commit(); } }, "✕")));
      el.addEventListener("dragstart", (ev) => { dragId = it.id; ev.dataTransfer.effectAllowed = "move"; try { ev.dataTransfer.setData("text/plain", it.id); } catch { /* some browsers refuse */ } el.classList.add("dragging"); });
      el.addEventListener("dragend", () => el.classList.remove("dragging"));
      el.addEventListener("dragover", (ev) => { if (dragId && dragId !== it.id) { ev.preventDefault(); el.classList.add("dragover"); } });
      el.addEventListener("dragleave", () => el.classList.remove("dragover"));
      el.addEventListener("drop", (ev) => {
        ev.preventDefault(); el.classList.remove("dragover");
        if (!dragId || dragId === it.id) return;
        const [m] = items.splice(items.findIndex((x) => x.id === dragId), 1);
        items.splice(items.findIndex((x) => x.id === it.id), 0, m);
        dragId = null; commit();
      });
    }
    return el;
  };
  const hidden = items.filter((x) => x.hidden);
  const customize = h("button", { type: "button", class: "quiet", onclick: () => { ovEdit = !ovEdit; redraw(); } }, ovEdit ? "Done" : "Customize");
  headEl.append(customize);
  const bar = ovEdit ? h("div", { class: "section" }, card("Customize your overview", "Drag cards to reorder them, or use the arrows. Change a card's width, hide it, or add it back.",
    hidden.length ? h("div", { class: "btn-row" }, h("span", { class: "small" }, "Add a card:"), hidden.map((it) => h("button", { type: "button", class: "quiet small-btn", onclick: () => { it.hidden = false; commit(); } }, "+ " + tr(title(it.id))))) : h("p", { class: "small" }, "All cards are shown."),
    h("div", { class: "btn-row" }, h("button", { type: "button", onclick: () => { ovEdit = false; redraw(); } }, "Done"), h("button", { type: "button", class: "quiet", onclick: () => { try { localStorage.removeItem(OV_KEY); } catch { /* nothing to reset */ } redraw(); } }, "Reset to default")),
    h("p", { class: "note" }, "The layout is saved in this browser."))) : null;
  return [headEl, bar, h("div", { class: "ov-grid" }, items.filter((i) => !i.hidden).map(wrapItem))];
}

function devicesWidget(dev) {
  const list = (dev.devices || []).filter((x) => !x.is_router && x.category !== "this server");
  const using = list.filter((x) => x.uses_aerolith).length;
  const recent = list.slice().sort((a, b) => (b.last_seen_unix || 0) - (a.last_seen_unix || 0)).slice(0, 7);
  return card("Connected devices", `${list.length} on the network`,
    h("p", { class: "small" }, `${using} use AEROLITH as their DNS`),
    recent.length ? h("ul", { class: "devlist" }, recent.map((x) => h("li", {},
      h("span", { class: "dot " + (x.last_seen_unix && dev.now_unix - x.last_seen_unix < 300 ? "ok" : "") }),
      h("b", {}, x.name || x.suggested_name || "Unnamed device"), h("span", { class: "small" }, String(x.ip)),
      x.activity && x.activity.profile && x.activity.profile !== "idle" ? h("span", { class: "tag gap" }, x.activity.label) : null,
      x.paused_until ? h("span", { class: "tag warn gap" }, "Paused") : null)))
      : h("p", { class: "empty" }, "No devices seen yet."),
    h("a", { class: "link", href: "#devices" }, "All devices"));
}

function speedWidget(inet) {
  const sp = inet && inet.speed;
  const last = sp && sp.last_good;
  const msg = h("p", { class: "note", role: "status" });
  const run = async (ev) => {
    ev.target.disabled = true; msg.className = "note"; msg.textContent = "Measuring… this takes about 15 seconds.";
    try { await post("/internet/test", { what: "speed" }); render(true); }
    catch (e) { msg.className = "err"; msg.textContent = e.message; ev.target.disabled = false; }
  };
  const mbps = (v) => (v == null ? "—" : [v.toFixed(1), h("small", {}, " Mbps")]);
  const every = h("select", { "aria-label": "How often to measure", onchange: async (ev) => { try { await api("/internet/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ speed_every_min: Number(ev.target.value) }) }); render(true); } catch (e) { msg.className = "err"; msg.textContent = e.message; } } },
    ...[[0, "Never automatically"], [30, "Every 30 minutes"], [60, "Every hour"], [180, "Every 3 hours"], [360, "Every 6 hours"]].map(([v, t]) => h("option", { value: String(v), selected: sp && sp.every_min === v ? true : null }, t)));
  const hist = sp ? sp.history.filter((x) => x.down_mbps != null) : [];
  return card("Internet speed", last ? "Measured " + ago(last.ts) : "No measurement yet",
    sp ? [
      h("div", { class: "rates" },
        h("div", {}, h("span", { class: "stat cy" }, mbps(last && last.down_mbps)), h("div", { class: "small" }, "↓ download")),
        h("div", {}, h("span", { class: "stat gr" }, mbps(last && last.up_mbps)), h("div", { class: "small" }, "↑ upload"))),
      sp.last && sp.last.error ? h("p", { class: "err" }, sp.last.error) : null,
      hist.length > 1 ? lineChart([{ label: "Download", color: "#22d3ee", values: hist.map((x) => x.down_mbps) }], { unit: "Mbps", height: 110, label: "Download speed over time" }) : null,
      h("div", { class: "btn-row" }, h("button", { type: "button", class: "quiet", onclick: run }, "Measure now"), every),
      msg,
      h("p", { class: "note" }, sp.note),
      sp.data_per_day_mb ? h("p", { class: "note" }, `Uses about ${sp.data_per_day_mb} MB a day on the schedule above.`) : null]
      : h("p", { class: "err" }, "Could not load the speed data."));
}

function scanWidget(sc) {
  if (!sc) return card("Network scan", null, h("p", { class: "err" }, "Could not load the network scan."));
  const last = sc.last;
  const msg = h("p", { class: "note", role: "status" });
  const run = async (ev) => {
    ev.target.disabled = true; msg.className = "note"; msg.textContent = "Scanning… a few seconds.";
    try { await post("/scan/run", {}); render(true); }
    catch (e) { msg.className = "err"; msg.textContent = e.message; ev.target.disabled = false; }
  };
  const SEV = { bad: "bad", warn: "warn", info: "" };
  const hw = sc.hardware;
  const gib = (b) => (b == null ? "?" : (b / 1073741824).toFixed(1) + " GiB");
  return card("Network scan", last ? "Scanned " + ago(last.ts) : "The first scan runs a couple of minutes after start",
    last ? [
      h("p", { class: "small" }, `${last.devices.total} devices on the network, ${last.devices.using_aerolith} use AEROLITH` + (last.router.latency_ms != null ? ` · router answers in ${last.router.latency_ms} ms` : "")),
      last.suggestions.length
        ? h("ul", { class: "findings" }, last.suggestions.slice(0, 6).map((x) => h("li", { class: "finding " + x.severity },
            h("i", { class: "fmark" }, x.severity === "bad" ? "✕" : x.severity === "warn" ? "!" : "i"),
            h("div", {}, h("b", {}, x.title), h("p", { class: "small" }, x.why), h("p", { class: "advice" }, x.action)))))
        : h("p", { class: "ok-text" }, "Nothing to improve was found in this scan.")]
      : h("p", { class: "empty" }, "No scan yet."),
    h("div", { class: "btn-row" }, h("button", { type: "button", class: "quiet", onclick: run }, "Scan now")),
    msg,
    h("p", { class: "note" }, `This machine: ${hw.kind}, ${hw.cpus} CPU${hw.cpus === 1 ? "" : "s"}, ${gib(hw.memory_effective)} usable memory. AEROLITH sized itself as a ${sc.tuning.tier} machine (cache ${String(sc.tuning.cache_profile).replace("_", " ")}, ${fmt(sc.tuning.query_log_entries)} recent queries kept).`), h("p", { class: "note" }, sc.note));
}

function servicesWidget(inet) {
  const sv = inet && inet.services;
  if (!sv) return card("Services and sites", null, h("p", { class: "err" }, "Could not load the service checks."));
  const bad = sv.items.filter((i) => ["down", "slow", "unstable"].includes(i.state));
  const earlier = sv.items.filter((i) => i.problems_today > 0 && !bad.includes(i));
  const LABEL = { down: "Unreachable", slow: "Slow", unstable: "Unstable" };
  const msg = h("p", { class: "note", role: "status" });
  const check = async (ev) => {
    ev.target.disabled = true; msg.textContent = "Checking every service…";
    try { await post("/internet/test", { what: "services" }); render(true); }
    catch (e) { msg.className = "err"; msg.textContent = e.message; ev.target.disabled = false; }
  };
  return card("Services and sites", sv.measured ? `${sv.measured} checked from this server` : "First check in a moment",
    sv.hint ? h("p", { class: "note" }, sv.hint) : null,
    bad.length ? h("ul", { class: "plain" }, bad.map((i) => h("li", {}, h("span", { class: "tag gap " + (i.state === "down" ? "bad" : "warn") }, LABEL[i.state]), h("b", {}, i.name),
      i.avg_ms != null ? ` ${Math.round(i.avg_ms)} ms` + (i.usual_ms ? ` (usually ${i.usual_ms} ms)` : "") : "")))
      : sv.measured ? h("p", { class: "ok-text" }, "Everything checked is answering normally right now.") : h("p", { class: "empty" }, "Waiting for the first check…"),
    earlier.length ? h("p", { class: "small" }, "Had problems earlier today: " + earlier.map((i) => `${i.name} (${i.problems_today})`).join(", ")) : null,
    h("div", { class: "btn-row" }, h("button", { type: "button", class: "quiet", onclick: check }, "Check now")), msg,
    h("p", { class: "note" }, sv.note));
}

// ---------- screens ----------
const SCREENS = {
  async overview() {
    const [health, s, cache, ups, sys, hs, tr, rv] = await Promise.all([api("/health"), api("/dns/stats"), api("/cache/stats"), api("/dns/upstreams"), api("/system"), api("/health-score"), api("/traffic"), api("/dns/resolvers")]);
    const [dev, inet, scan] = await Promise.all([api("/devices").catch(() => ({ devices: [] })), api("/internet").catch(() => null), api("/scan").catch(() => null)]);
    const pref = preferred(ups);
    const parts = [["blocked", "Blocked", s.blocked], ["cached", "From cache", s.cache_hits], ["forwarded", "Forwarded", s.forwarded], ["failed", "Failed", s.upstream_failures]];
    const blockedShare = s.queries ? s.blocked / s.queries : null;
    const healthy = ups.filter((u) => u.healthy).length;
    const encrypted = ups.some((u) => u.healthy && (u.protocol === "dot" || u.protocol === "doh"));
    const iface = tr.interfaces.slice().sort((a, b) => (b.samples.length ? Math.max(...b.samples.map((x) => x.rx_bps)) : 0) - (a.samples.length ? Math.max(...a.samples.map((x) => x.rx_bps)) : 0))[0];
    const last = iface && iface.samples[iface.samples.length - 1];
    const trafficMax = iface ? Math.max(1, ...iface.samples.map((x) => Math.max(x.rx_bps, x.tx_bps))) : 1;
    const hist = hs.history || [];
    const netNow = [...hist].reverse().find((x) => x.net_ms != null);
    const dnsNow = [...hist].reverse().find((x) => x.dns_ms != null);
    const timeline = (hs.timeline || []).map((p) => ({ a: Math.max(0, p.queries - p.blocked), b: p.blocked }));
    const route = (hash, text) => h("a", { class: "link", href: "#" + hash }, text);
    const tool = (title, value, detail, hash) => h("a", { class: "tool", href: "#" + hash }, h("b", {}, title), h("span", { class: "cy" }, value), h("small", {}, detail));
    const W = {
      quality: () => h("section", { class: "card hero" }, h("p", { class: "eyebrow" }, "Network quality"),
          h("div", { class: "ring-row" }, ringGauge(hs.score, "Network quality", hs.score == null ? "#6b7f93" : hs.score >= 75 ? "#34d399" : hs.score >= 50 ? "#22d3ee" : "#f87171"),
            h("div", {}, h("div", { class: "stat-label" }, hs.score == null ? "Measuring…" : hs.label), h("p", { class: "small" }, hs.score == null ? `${hs.samples} of ${hs.needed} measurements` : hs.explanation)))),
      latency: () => h("section", { class: "card hero" }, h("p", { class: "eyebrow" }, "Latency"),
          h("div", { class: "stat cy" }, netNow ? [netNow.net_ms.toFixed(0), h("small", {}, "ms")] : na("measuring…")),
          h("div", { class: "stat-foot" }, h("span", {}, "internet"), h("b", {}, dnsNow ? `DNS ${dnsNow.dns_ms.toFixed(0)} ms` : "DNS —"))),
      blocked: () => h("section", { class: "card hero" }, h("p", { class: "eyebrow" }, "Blocked by AEROLITH"),
          h("div", { class: "stat cy" }, fmt(s.blocked)),
          h("div", { class: "stat-foot" }, h("span", {}, "ads, trackers and threats"), h("b", {}, blockedShare == null ? "—" : pct(blockedShare) + " of queries"))),
      traffic: () => card("Real-time traffic", iface ? `This server's ${iface.name} interface` : "No interface data",
          iface ? [h("div", { class: "rates" },
            h("div", {}, h("span", { class: "stat cy" }, last ? rate(last.rx_bps) : "—"), h("div", { class: "small" }, "↓ download")),
            h("div", {}, h("span", { class: "stat gr" }, last ? rate(last.tx_bps) : "—"), h("div", { class: "small" }, "↑ upload"))), bars(iface.samples, trafficMax)] : h("p", { class: "empty" }, "Interface statistics are not available."),
          route("bandwidth", "Bandwidth details")),
      protection: () => card("Protection center", "Your network shield",
          h("ul", { class: "checks" },
            check(sys.filter_enabled && sys.blocked_domains > 0, "Ads, trackers & malware filtering", sys.filter_enabled ? `${fmt(sys.blocked_domains)} domains on ${sys.lists} list${sys.lists === 1 ? "" : "s"}` : "Filtering is turned off"),
            check(healthy > 0, "Resolvers", `${healthy} of ${ups.length} answering, automatic failover`),
            check(encrypted ? true : null, "Encrypted DNS", encrypted ? "Queries to the resolver cannot be read by your provider" : "Not in use: plain DNS"),
            check(sys.tls !== "off" || String(sys.web_listen).startsWith("127."), "Admin access", sys.tls !== "off" ? "HTTPS and login required" : "Local only, login required")),
          route("protection", "Protection details")),
      activity: () => card("DNS activity", "Queries every 30 seconds", stackBars(timeline, { label: "Queries over time" }), route("activity", "Activity log")),
      latencychart: () => card("Latency", "Internet and DNS over the last hour", lineChart([
          { label: "Internet", color: "#22d3ee", values: hist.map((x) => x.net_ms) },
          { label: "DNS", color: "#34d399", values: hist.map((x) => x.dns_ms) }], { label: "Latency over time" }), route("diagnostics", "Diagnostics")),
      optimization: () => card("Optimization", "Tools for a smoother connection", h("div", { class: "tools" },
        tool("Fastest DNS", pref ? pref.name : "—", rv.auto_select ? `automatic scan every ${secLabel(rv.auto_select_secs)}` : "automatic scan is off", "dns"),
        tool("Smart cache", cache.enabled && cache.stats.hit_ratio != null ? pct(cache.stats.hit_ratio) : "—", cache.enabled ? `${fmt(cache.stats.prefetches || 0)} names refreshed ahead` : "cache is off", "cache"),
        tool("Activity detection", "Devices", "games, streaming and downloads per device", "adaptive"),
        tool("Health score", hs.score == null ? "—" : String(hs.score), "factors and interface errors", "diagnostics"))),
      pipeline: () => card("Query pipeline", "Where every query went",
          h("div", { class: "flow-bar", role: "img", "aria-label": parts.map((p) => `${p[1]} ${p[2]}`).join(", ") }, s.queries ? parts.filter((p) => p[2] > 0).map((p) => h("span", { class: "seg-" + p[0], grow: p[2] })) : null),
          h("ul", { class: "legend" }, parts.map((p) => h("li", { class: p[0] }, h("b", {}, fmt(p[2])), h("span", {}, p[1])))),
          s.queries ? null : h("p", { class: "note" }, "No queries yet. Point a device's DNS at this server, or test with: nslookup example.com " + lanAddr(sys))),
      connection: () => card("Connection details", "This server", kv([
          ["Hostname", sys.hostname || "—"], ["DNS listening on", (sys.dns_listen || []).join(", ")],
          ["Web interface", `${sys.tls !== "off" ? "https" : "http"}://${sys.web_listen}`], ["Running for", duration(health.uptime_secs)],
          ["Cache profile", String(sys.cache_profile).replace("_", " ")], ["Query logging", sys.query_log ? "On" : "Off (privacy)"], ["Version", sys.version]])),
      devices: () => devicesWidget(dev),
      speed: () => speedWidget(inet),
      services: () => servicesWidget(inet),
      scan: () => scanWidget(scan),
    };
    return overviewShell(W, head(greeting(), "Your network, measured live. Everything on this page is real data from this server.", protectionPill(sys, ups)));
  },

  async dns() {
    const [rv, sys] = await Promise.all([api("/dns/resolvers"), api("/system")]);
    const ups = rv.upstreams;
    const pref = preferred(ups);
    const msg = h("p", { role: "status", class: "note" });
    const out = h("div", { "aria-live": "polite" });
    const role = (i) => (i === 0 ? "Primary" : `Backup ${i}`);
    const putAuto = async (body, note) => {
      try { await api("/settings/auto-select", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); msg.className = "ok-text"; msg.textContent = note; setTimeout(() => render(true), 700); }
      catch (e) { msg.className = "err"; msg.textContent = e.message; }
    };
    const auto = h("input", { type: "checkbox", checked: rv.auto_select || null, onchange: (ev) => putAuto({ enabled: ev.target.checked }, ev.target.checked ? "Automatic selection is on." : "Automatic selection is off: the current order stays until you turn it on.") });
    const mins = [...new Set([30, 60, 300, 600, rv.auto_select_secs])].sort((a, b) => a - b);
    const every = h("select", { "aria-label": "Scan every", onchange: (ev) => putAuto({ enabled: auto.checked, secs: Number(ev.target.value) }, `AEROLITH will scan every ${secLabel(Number(ev.target.value))}.`) },
      mins.map((m) => h("option", { value: String(m), selected: m === rv.auto_select_secs || null }, secLabel(m) + (m === 60 ? " (recommended)" : ""))));
    const enc = h("select", { "aria-label": "Encrypted DNS", onchange: (ev) => putAuto({ enabled: auto.checked, encrypted: ev.target.value === "yes" }, ev.target.value === "yes" ? "AEROLITH will use encrypted DNS." : "AEROLITH will use plain DNS and choose by speed only.") },
      h("option", { value: "yes", selected: rv.encrypted_dns || null }, "Encrypted (DoT / DoH): private, recommended"),
      h("option", { value: "no", selected: !rv.encrypted_dns || null }, "Plain DNS: choose by speed only"));
    const showScan = (b) => {
      if (!b) { rc(out, h("p", { class: "empty" }, "No scan yet: the first one runs a minute and a half after the service starts.")); return; }
      const used = new Map(b.current.map((a, i) => [a, role(i)]));
      rc(out, 
        b.plain_dns_intercepted ? h("p", { class: "err" }, "Something on your network (most likely the router or the internet provider) answers plain DNS in place of the resolvers: their 2 ms times are not real and they fail the DNSSEC test, while encrypted connections to the same providers pass it. AEROLITH prefers encrypted DNS here, which cannot be intercepted.") : null,
        b.decision ? h("p", { class: "ok-text" }, b.decision) : null,
        h("p", { class: "note" }, `Scan ${ago(b.ran_unix)}: ${b.names_tested.length * 2} real lookups per resolver (${b.names_tested.slice(0, 4).join(", ")}…).`),
        h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, h("th", {}, "Resolver"), h("th", {}, "Address"), h("th", { class: "r" }, "Median"), h("th", { class: "r" }, "Jitter"), h("th", { class: "r" }, "Success"), h("th", {}, "Used as"))),
          h("tbody", {}, b.results.map((r) => h("tr", { class: used.get(r.address) === "Primary" ? "active" : null },
            h("td", {}, r.name, protoTag(r.protocol), r.dnssec === true ? h("span", { class: "tag cy gap" }, "DNSSEC") : null),
            h("td", { class: "num" }, r.address),
            h("td", { class: "r" }, r.median_ms == null ? "—" : r.median_ms.toFixed(1) + " ms", b.plain_dns_intercepted && !(r.protocol === "dot" || r.protocol === "doh") ? h("div", { class: "small bad-text" }, "intercepted, not real") : null),
            h("td", { class: "r" }, r.jitter_ms == null ? "—" : r.jitter_ms.toFixed(1) + " ms"),
            h("td", { class: "r" + (r.success_rate < 0.9 ? " bad-text" : "") }, (r.success_rate * 100).toFixed(0) + "%"),
            h("td", {}, used.has(r.address) ? h("span", { class: "tag " + (used.get(r.address) === "Primary" ? "cy" : "ok") }, used.get(r.address)) : h("span", { class: "small" }, r.score == null ? "not answering well" : b.plain_dns_intercepted && !(r.protocol === "dot" || r.protocol === "doh") ? "ignored: answer is not real" : "not needed now"))))))));
    };
    showScan(rv.last_benchmark);
    const run = h("button", { class: "quiet", type: "button", onclick: async () => {
      run.disabled = true; rc(out, h("p", {}, "Scanning resolvers… (about 15 seconds)"));
      try { await post("/dns/benchmark"); render(true); } catch (e) { rc(out, h("p", { class: "err" }, e.message)); run.disabled = false; }
    } }, "Scan now");
    const next = rv.auto_select && rv.auto_last ? rv.auto_last.ran_unix + rv.auto_select_secs : null;
    return [
      head("DNS Intelligence", "AEROLITH measures the resolvers on its own and always keeps the best one first, with the next best as backups. You do not choose positions.", protectionPill(sys, ups)),
      h("div", { class: "grid g11" },
        card("In use now", pref ? pref.name : "No healthy resolver",
          h("div", { class: "stat cy" }, pref && pref.avg_latency_ms != null ? [pref.avg_latency_ms.toFixed(1), h("small", {}, "ms average on real queries")] : na()),
          h("ul", { class: "checks section-gap" }, ups.map((u, i) => h("li", {}, h("i", { class: u.healthy ? "ok" : "bad", "aria-hidden": "true" }, u.healthy ? "✓" : "!"), h("div", {}, h("b", {}, role(i) + ": " + u.name, protoTag(u.protocol)), h("span", {}, u.healthy ? `${fmt(u.queries)} queries answered, ${fmt(u.failures)} failures` : `not answering (${u.consecutive_failures} failures in a row); the next resolver is used`)))))),
        card("Automatic scan", rv.auto_select ? "On" : "Off",
          h("label", { class: "opt" }, auto, h("span", {}, h("b", {}, "Scan and choose automatically"), h("small", {}, "Every scan measures the resolvers, puts the best first and the next best as backups. Changing the order never interrupts connections: queries in progress finish on the old order."))),
          h("div", { class: "btn-row" }, h("span", { class: "small" }, "Scan every"), every, run),
          h("div", { class: "section-gap" }, h("b", {}, "DNS to the internet"), enc, h("p", { class: "small" }, rv.encrypted_dns ? "Encrypted DNS cannot be read or altered by your internet provider, and resolvers that validate DNSSEC are preferred. It is slower by a few tens of milliseconds. A plain resolver stays as the last backup in case the network blocks it." : "Fastest answers, but your provider can see and alter the queries. If your network intercepts plain DNS, the times shown for plain resolvers are not real.")),
          rv.auto_last ? h("p", { class: "note" }, `Last scan ${ago(rv.auto_last.ran_unix)}: ${rv.auto_last.decision}`) : null,
          next ? h("p", { class: "note" }, next > rv.now_unix ? `Next scan in about ${duration(next - rv.now_unix)}.` : "Next scan is about to start.") : null, msg)),
      h("div", { class: "section" }, card("Last scan", "Real measurements from this connection", out)),
      h("div", { class: "section" }, card("How it works", null, kv([
        ["Failover", `if a resolver fails ${sys.failure_threshold} times in a row the next one answers at once`],
        ["Slow primary", "if it is slower than usual, the next resolver is asked in parallel and the first answer wins"],
        ["If every resolver fails", "recent answers kept in the cache are used instead of leaving you offline"],
        ["Encrypted DNS and DNSSEC", ups.some((u) => u.protocol === "dot" || u.protocol === "doh") ? h("span", { class: "tag ok" }, "In use") : h("span", { class: "tag" }, "Not in use"), " AEROLITH relies on resolvers that validate DNSSEC; it does not validate by itself."]]))),
    ];
  },

  async protection() {
    const [sum, st, hs, sys] = await Promise.all([api("/filter/summary"), api("/dns/stats"), api("/health-score"), api("/system")]);
    const tl = (hs.timeline || []).map((p) => ({ a: Math.max(0, p.queries - p.blocked), b: p.blocked }));
    const out = h("div", { class: "verdict", "aria-live": "polite" });
    const input = h("input", { type: "text", name: "domain", placeholder: "ads.example.com", "aria-label": "Domain to check", autocomplete: "off", spellcheck: "false" });
    async function onCheck(ev) {
      ev.preventDefault(); rc(out, );
      try { out.append(explain(await api("/filter/explain?domain=" + encodeURIComponent(input.value.trim())))); }
      catch (e) { out.append(h("p", { class: "err" }, e.message)); }
    }
    return [
      head("DNS Protection", `${fmt(sum.blocked_domains)} domains are blocked, together with all of their subdomains.`),
      h("div", { class: "grid g3" },
        statCard("Blocked since start", fmt(st.blocked), [h("span", {}, "queries answered with a block")], "cy"),
        statCard("Share blocked", st.queries ? pct(st.blocked / st.queries) : na("no queries yet"), [h("span", {}, `of ${fmt(st.queries)} queries`)]),
        statCard("Blocking mode", sys.block_mode === "nxdomain" ? "NXDOMAIN" : "0.0.0.0", [h("span", {}, sys.filter_enabled ? "filtering is on" : "filtering is off")])),
      h("div", { class: "grid g11 section" },
        card("Activity", "Allowed and blocked every 30 seconds", stackBars(tl, { aLabel: "Allowed", bLabel: "Blocked", label: "Allowed and blocked queries" })),
        card("Sources", "Domains per list", hbars(sum.lists.filter((l) => l.report).sort((a, b) => b.report.rules - a.report.rules).map((l) => ({ label: l.name, value: l.report.rules })), { empty: "No list is loaded. Add one in Blocklist Sources." }))),
      h("div", { class: "section" }, await threatPanel().catch((e) => card("Threat protection", null, h("p", { class: "err" }, e.message)))),
      h("div", { class: "section" },
      card("Explain a decision", "Is this domain blocked?",
        h("form", { class: "inline", onsubmit: onCheck }, input, h("button", { type: "submit" }, "Check domain")), out,
        h("p", { class: "note" }, "Precedence: your allowlist, your denylist, exceptions in lists, then list rules. DNS filtering cannot remove ads served from the same domain as the content."))),
    ];
  },

  async routers() {
    const d = await api("/routers");
    const msg = h("p", { class: "note", role: "status" });
    const J = { "Content-Type": "application/json" };
    const run = async (fn, ok) => { msg.className = "note"; msg.textContent = "Working…"; try { await fn(); msg.className = "ok-text"; msg.textContent = ok; setTimeout(() => render(true), 800); } catch (e) { msg.className = "err"; msg.textContent = e.message; } };
    const rate = (v) => (v == null ? "no data" : v >= 1e6 ? (v / 1e6).toFixed(1) + " Mbps" : (v / 1e3).toFixed(0) + " kbps");
    const f = {
      name: h("input", { type: "text", maxlength: 60, placeholder: "Name, e.g. Core router", "aria-label": "Name" }),
      url: h("input", { type: "text", placeholder: "https://192.168.88.1  (SNMP: snmp://192.168.88.2)", "aria-label": "Router address", autocomplete: "off" }),
      kind: h("select", { "aria-label": "Type of device" }, h("option", { value: "mikrotik" }, "MikroTik (RouterOS 7)"), h("option", { value: "openwrt" }, "OpenWrt"), h("option", { value: "snmp" }, "Switch or router with SNMP")),
      user: h("input", { type: "text", placeholder: "aerolith", "aria-label": "Read-only user", autocomplete: "off" }),
      pass: h("input", { type: "password", "aria-label": "Password", autocomplete: "new-password" }),
    };
    const add = (ev) => { ev.preventDefault(); run(() => api("/routers", { method: "PUT", headers: J, body: JSON.stringify({ name: f.name.value, kind: f.kind.value, url: f.url.value, user: f.user.value, password: f.pass.value }) }), "Saved. The first reading takes a few seconds."); };
    const cards = d.routers.map((r) => {
      const st = r.status;
      return card(({ mikrotik: "MikroTik", openwrt: "OpenWrt", snmp: "SNMP" })[r.kind] || r.kind, r.name,
        h("p", { class: "small" }, r.url + (r.kind === "snmp" ? "" : " · " + tr("user") + " " + r.user) + (r.last_try_unix ? " · " + tr("last try") + " " + ago(r.last_try_unix) : "")),
        r.error ? h("p", { class: "err" }, r.error) : null,
        st ? [
          h("p", {}, [st.identity, st.board, st.version ? "RouterOS " + st.version : null, st.uptime ? tr("up") + " " + st.uptime : null].filter(Boolean).join(" · ")),
          h("p", { class: "small" }, [st.cpu_load != null ? "CPU " + st.cpu_load + "%" : null, st.mem_total ? tr("memory") + " " + bytes(st.mem_total - (st.mem_free || 0)) + " / " + bytes(st.mem_total) : null, st.leases.length + " " + tr(st.leases.length === 1 ? "DHCP lease" : "DHCP leases"), st.arp_entries + " " + tr("in the ARP table")].filter(Boolean).join(" · ")),
          h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Interface", "State", "Download", "Upload"].map((t) => h("th", {}, t)))),
            h("tbody", {}, st.interfaces.map((i) => h("tr", {}, h("td", {}, h("b", {}, i.name), h("div", { class: "small" }, i.kind)), h("td", {}, i.disabled ? "Disabled" : i.running ? "Up" : "Down"), h("td", {}, rate(i.rx_bps)), h("td", {}, rate(i.tx_bps)))))))] : h("p", { class: "empty" }, "No reading yet."),
        h("div", { class: "btn-row" },
          h("button", { type: "button", class: "quiet", onclick: () => run(() => post("/routers/" + r.id + "/poll", {}), "Read.") }, "Read now"),
          h("button", { type: "button", class: "quiet", onclick: () => { if (confirm("Remove this router from AEROLITH? The router itself is not changed.")) run(() => api("/routers/" + r.id, { method: "DELETE" }), "Removed."); } }, "Remove")));
    });
    return [
      head("Routers & switches", "Read the status of your network equipment. It is read-only: AEROLITH never changes the router."),
      ...cards,
      card("Add", "Connect a router or switch",
        h("p", { class: "note" }, "Create a read-only account on the device (paste the lines for its type in its terminal), then enter its address here. Only private addresses are accepted. The names devices give a router's DHCP server are used in Devices. For SNMP, put the read-only community in the password field."),
        h("details", {}, h("summary", {}, "MikroTik (RouterOS 7)"), h("pre", { class: "code" }, d.setup_mikrotik.join("\n"))),
        h("details", {}, h("summary", {}, "OpenWrt"), h("pre", { class: "code" }, d.setup_openwrt.join("\n"))),
        h("details", {}, h("summary", {}, "Switch or router with SNMP"), h("pre", { class: "code" }, d.setup_snmp.join("\n"))),
        h("form", { class: "stack", onsubmit: add }, h("label", {}, "Type", f.kind), h("label", {}, "Name", f.name), h("label", {}, "Address", f.url), h("label", {}, "User", f.user), h("label", {}, "Password", f.pass),
          h("div", { class: "btn-row" }, h("button", { type: "submit" }, "Connect"))),
        h("p", { class: "note" }, d.note), msg)];
  },
  async doctor() {
    const [d, r] = await Promise.all([api("/doctor"), api("/report?days=7")]);
    const tone = { ok: "ok", info: "cy", warn: "warn", bad: "bad" };
    const mark = { ok: "✓", info: "i", warn: "!", bad: "✕" };
    const order = { bad: 0, warn: 1, info: 2, ok: 3 };
    const list = [...d.findings].sort((a, b) => order[a.severity] - order[b.severity]);
    const when = (t) => new Date(t * 1000).toLocaleString();
    const pct = (v) => (v == null ? "—" : v + " %");
    return [
      head("Network doctor", "What AEROLITH has measured, in plain words: what works, what does not, and what to do about it.", h("span", { class: "pill " + (d.bad ? "off" : d.warn ? "" : "on") }, d.summary)),
      card("Findings", `${list.length} checks`, h("ul", { class: "findings" }, list.map((x) => h("li", { class: "finding " + x.severity },
        h("i", { class: "fmark" }, mark[x.severity]),
        h("div", {}, h("b", {}, x.title), h("span", { class: "tag gap " + (tone[x.severity] || "") }, x.area), h("p", { class: "small" }, x.evidence), x.advice ? h("p", { class: "advice" }, x.advice) : null))))),
      h("div", { class: "section grid g11" },
        card("Last 7 days", "Report", kv([["Lookups", fmt(r.queries)], ["Blocked", `${fmt(r.blocked)} (${pct(r.blocked_share)})`], ["Answered from cache", pct(r.cache_share)], ["Resolver failures", fmt(r.failures)], ["Busiest hour", r.busiest_hour ? `${when(r.busiest_hour.hour_unix)} (${fmt(r.busiest_hour.queries)})` : "—"]]), h("p", { class: "note" }, r.data_note)),
        card("Devices", "Most active since the service started", r.devices_since_start.length ? h("table", {}, h("tbody", {}, r.devices_since_start.map((x) => h("tr", {}, h("td", {}, x.name), h("td", { class: "r" }, fmt(x.queries)), h("td", { class: "r" }, fmt(x.blocked) + " blocked"))))) : h("p", { class: "empty" }, "No device has asked yet."))),
      h("div", { class: "section" }, card("Unusual behaviour", "Devices acting differently from their own normal", d.anomalies.length ? h("table", {}, h("tbody", {}, d.anomalies.map((a) => h("tr", {}, h("td", {}, when(a.ts)), h("td", {}, h("b", {}, a.device)), h("td", {}, a.what), h("td", { class: "small" }, a.detail))))) : h("p", { class: "empty" }, "Nothing unusual seen."), h("p", { class: "note" }, "This compares each device with its own recent habits. Unusual is not the same as harmful: updates and backups also cause bursts."))),
      h("div", { class: "section" }, card("Monthly report", "A page you can keep, print or save as PDF",
        h("p", { class: "note" }, "The last 30 days: lookups, blocked, devices, things to look at and alerts. It is made on this server and nothing is sent anywhere."),
        h("div", { class: "btn-row" }, h("a", { class: "btn", href: "/api/v1/report/export?days=30", download: "aerolith-report.html" }, "Download report")))),
      h("div", { class: "section" }, await alertsPanel().catch((e) => card("Alerts", null, h("p", { class: "err" }, e.message)))),
    ];
  },
  async querylog() {
    const dev = await api("/devices").catch(() => ({ devices: [] }));
    const names = {};
    for (const x of dev.devices) if (x.ip) names[String(x.ip)] = x.name || String(x.ip);
    const st = { client: "", q: "", outcome: "", live: true };
    const rows = h("tbody", {});
    const info = h("p", { class: "note", role: "status" });
    const more = h("button", { class: "quiet", type: "button" }, "Load older");
    const who = h("select", { "aria-label": "Device" }, h("option", { value: "" }, "All devices"), ...Object.entries(names).map(([ip, n]) => h("option", { value: ip }, n === ip ? ip : `${n} (${ip})`)));
    const text = h("input", { type: "search", placeholder: "Search a domain", "aria-label": "Search a domain", spellcheck: "false" });
    const what = h("select", { "aria-label": "Result" }, [["", "Every result"], ["blocked", "Blocked"], ["cached", "From cache"], ["forwarded", "Forwarded"], ["failed", "Failed"]].map(([v, t]) => h("option", { value: v }, t)));
    const tone = { blocked: "bad", cached: "cy", forwarded: "ok", failed: "bad" };
    const label = { blocked: "Blocked", cached: "Cache", forwarded: "Forwarded", failed: "Failed" };
    let oldest = null, newestId = 0, timerQ = null, mode = "memory";
    const rowFor = (r) => h("tr", {},
      h("td", { class: "num" }, new Date(r.ts * 1000).toLocaleTimeString()),
      h("td", {}, names[r.client] || r.client),
      h("td", {}, h("b", {}, r.name), r.answer ? h("div", { class: "small" }, r.answer) : null),
      h("td", {}, r.qtype),
      h("td", {}, h("span", { class: "tag " + (tone[r.outcome] || "") }, label[r.outcome] || r.outcome), r.rule ? h("div", { class: "small" }, r.rule) : null),
      h("td", { class: "r num" }, r.ms + " ms"),
      h("td", { class: "r actions" },
        h("button", { class: "quiet small-btn", type: "button", onclick: async (ev) => { ev.target.disabled = true; try { await post("/rules", { domain: r.name, action: r.outcome === "blocked" ? "allow" : "deny", minutes: null }); ev.target.textContent = r.outcome === "blocked" ? "Allowed" : "Blocked"; } catch (e) { info.textContent = e.message; ev.target.disabled = false; } } }, r.outcome === "blocked" ? "Allow" : "Block")));
    const q = (extra) => "/querylog?limit=100" + (who.value ? "&client=" + encodeURIComponent(who.value) : "") + (text.value.trim() ? "&q=" + encodeURIComponent(text.value.trim()) : "") + (what.value ? "&outcome=" + what.value : "") + (extra || "");
    const load = async (older) => {
      try {
        const r = await api(q(older && oldest ? "&before=" + oldest : ""));
        mode = r.mode;
        if (!older) rows.replaceChildren();
        r.entries.forEach((e) => rows.append(rowFor(e)));
        oldest = r.next_before; more.hidden = oldest == null;
        info.textContent = r.mode === "off" ? "The query log is off: nothing is recorded." : r.mode === "memory" ? `Showing recent queries kept in memory (${fmt(r.in_memory)} stored, forgotten when the service restarts).` : `History is saved for ${r.days} days (${fmt(r.stored)} stored).`;
        if (!r.entries.length && !older) rows.append(h("tr", {}, h("td", { colspan: "7", class: "empty" }, r.mode === "off" ? "Turn the log on below to see queries." : "No queries match yet.")));
      } catch (e) { info.textContent = e.message; }
    };
    const reload = () => load(false);
    [who, what].forEach((el) => el.addEventListener("change", reload));
    let deb = null; text.addEventListener("input", () => { clearTimeout(deb); deb = setTimeout(reload, 300); });
    more.addEventListener("click", () => load(true));
    const live = h("input", { type: "checkbox", checked: true, "aria-label": "Refresh automatically" });
    const tick = () => { if (!document.body.contains(rows)) return; if (live.checked && !oldest && document.visibilityState === "visible") load(false).catch(() => {}); timerQ = setTimeout(tick, 3000); };
    timerQ = setTimeout(tick, 3000);
    await reload();
    const settings = await api("/querylog?limit=1");
    const sel = h("select", { "aria-label": "Where to keep the log" }, [["memory", "Keep recent queries in memory only (default)"], ["disk", "Save history to disk"], ["off", "Do not record queries"]].map(([v, t]) => h("option", { value: v }, t)));
    sel.value = settings.mode;
    const days = h("select", { "aria-label": "Days of history" }, [1, 3, 7, 14, 30, 90].map((d) => h("option", { value: String(d) }, d === 1 ? "1 day" : d + " days")));
    days.value = String(settings.days);
    const msg = h("p", { class: "note", role: "status" });
    const save = h("button", { type: "button", onclick: async () => { try { await api("/querylog", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mode: sel.value, days: Number(days.value) }) }); msg.textContent = "Saved."; reload(); } catch (e) { msg.textContent = e.message; } } }, "Save");
    const clear = h("button", { type: "button", class: "quiet danger", onclick: async () => { if (!confirm("Delete every recorded query, in memory and on disk?")) return; try { await api("/querylog", { method: "DELETE" }); msg.textContent = "Cleared."; reload(); } catch (e) { msg.textContent = e.message; } } }, "Clear the log");
    return [
      head("Query log", "Every lookup: which device asked for what, and what AEROLITH did. Use Block or Allow to add a rule from a row.", h("a", { class: "btn quiet", href: "/api/v1/querylog/export?format=csv&limit=5000", download: "aerolith-query-log.csv", title: "The last 5000 lookups, opens in a spreadsheet" }, "Export CSV")),
      card(null, null,
        h("div", { class: "filters" }, who, what, text, h("label", { class: "opt-inline" }, live, h("span", {}, "Live"))),
        h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Time", "Device", "Domain", "Type", "Result", "Time taken", ""].map((t) => h("th", {}, t)))), rows)),
        h("div", { class: "btn-row" }, more), info),
      h("div", { class: "section" }, card("Privacy", "What is recorded and for how long",
        h("div", { class: "btn-row" }, sel, days, save, clear), msg,
        h("p", { class: "note" }, "The log stays on this server. Memory keeps the last 20,000 queries and forgets them at restart; “Save history to disk” keeps them for the days you choose in the database; “off” records nothing and erases what was kept."))),
    ];
  },

  async localdns() {
    const st = await api("/local-dns");
    const sys = await api("/system").catch(() => ({}));
    let rewrites = st.rewrites.map((x) => ({ ...x })), forwards = st.forwards.map((x) => ({ ...x })), safe = st.safe_search;
    const msg = h("p", { class: "note", role: "status" });
    const body = h("div", {});
    const save = async (okText) => {
      try { await api("/local-dns", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rewrites, forwards, safe_search: safe }) }); msg.className = "ok-text"; msg.textContent = okText || "Saved and applied."; }
      catch (e) { msg.className = "err"; msg.textContent = e.message; throw e; }
    };
    const draw = () => {
      const name = h("input", { type: "text", placeholder: "nas.home or *.home", "aria-label": "Name", spellcheck: "false" });
      const target = h("input", { type: "text", placeholder: "192.168.1.50 or other.name", "aria-label": "Answer", spellcheck: "false" });
      const dom = h("input", { type: "text", placeholder: "lan", "aria-label": "Domain", spellcheck: "false" });
      const srv = h("input", { type: "text", placeholder: "192.168.1.1", "aria-label": "Server", spellcheck: "false" });
      const guard = async (fn, undo) => { try { await fn(); } catch { undo(); } draw(); };
      rc(body,
        card("Your own names", "Make a name point to an address, or to another name. A name starting with *. covers everything below it.",
          rewrites.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "Answer"), h("th", {}))),
            h("tbody", {}, rewrites.map((r, i) => h("tr", {}, h("td", {}, h("b", {}, r.name)), h("td", {}, r.target),
              h("td", { class: "r" }, h("button", { class: "quiet small-btn danger", type: "button", onclick: () => { const gone = rewrites.splice(i, 1)[0]; guard(() => save("Removed."), () => rewrites.splice(i, 0, gone)); } }, "Remove"))))))) : h("p", { class: "empty" }, "No names yet."),
          h("form", { class: "inline", onsubmit: (ev) => { ev.preventDefault(); const r = { name: name.value.trim(), target: target.value.trim() }; if (!r.name || !r.target) return; rewrites.push(r); guard(() => save(`${r.name} now answers ${r.target}.`), () => rewrites.pop()); } }, name, target, h("button", { type: "submit" }, "Add"))),
        h("div", { class: "section" }, card("Forward a domain", "Ask another server (usually your router) for a domain, for example the names of your own network.",
          forwards.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Domain"), h("th", {}, "Server"), h("th", {}))),
            h("tbody", {}, forwards.map((f, i) => h("tr", {}, h("td", {}, h("b", {}, f.domain)), h("td", {}, f.server),
              h("td", { class: "r" }, h("button", { class: "quiet small-btn danger", type: "button", onclick: () => { const gone = forwards.splice(i, 1)[0]; guard(() => save("Removed."), () => forwards.splice(i, 0, gone)); } }, "Remove"))))))) : h("p", { class: "empty" }, "Nothing forwarded."),
          h("form", { class: "inline", onsubmit: (ev) => { ev.preventDefault(); const f = { domain: dom.value.trim(), server: srv.value.trim() }; if (!f.domain || !f.server) return; forwards.push(f); guard(() => save(`${f.domain} is now asked to ${f.server}.`), () => forwards.pop()); } }, dom, srv, h("button", { type: "submit" }, "Add")),
          h("p", { class: "note" }, "Answers from a forwarded server are not filtered or cached by AEROLITH. " + ((sys.gateway && sys.gateway.address) ? "Your router is " + sys.gateway.address + "." : "")))),
        h("div", { class: "section" }, card("Safe search", "Make Google, Bing, YouTube and DuckDuckGo return only their safe results for every device using AEROLITH",
          h("label", { class: "opt" }, h("input", { type: "checkbox", checked: safe || null, onchange: (ev) => { const was = safe; safe = ev.target.checked; guard(() => save(safe ? "Safe search is on." : "Safe search is off."), () => { safe = was; }); } }), h("span", {}, h("b", {}, "Force safe search"), h("small", {}, "It works through DNS, so devices that use their own secure DNS or an app with its own search can get around it."))))),
        msg);
    };
    draw();
    return [head("Local DNS", "Your own names, domains answered by your router, and safe search."), body];
  },

  async blocklists() {
    const [st, sum, sys, ru] = await Promise.all([api("/settings"), api("/filter/summary"), api("/system"), api("/rules")]);
    const msg = h("p", { class: "note", role: "status" });
    const reload = () => render(true);
    const refresh = h("button", { class: "quiet", type: "button", onclick: async () => {
      refresh.disabled = true; msg.textContent = "Downloading every enabled list…";
      try {
        const r = await post("/lists/refresh");
        const bad = r.results.filter((x) => !x.ok);
        msg.textContent = bad.length ? `Updated with errors: ${bad.map((b) => `${b.name}: ${b.error}`).join("; ")}` : `Updated ${r.results.length} list${r.results.length === 1 ? "" : "s"}.`;
        setTimeout(reload, 1200);
      } catch (e) { msg.textContent = e.message; refresh.disabled = false; }
    } }, "Update all now");
    const report = Object.fromEntries(sum.lists.map((l) => [l.name, l.report]));
    const rows = [
      ...st.lists.map((l) => h("tr", {},
        h("td", {}, h("b", {}, l.name), h("div", { class: "small" }, l.url)),
        h("td", { class: "r cy" }, l.enabled && report[l.name] ? fmt(report[l.name].rules) : l.rules != null ? fmt(l.rules) : "—"),
        h("td", {}, l.updated_unix ? ago(l.updated_unix) : "never",
          l.last_error ? h("div", { class: "small bad-text" }, "Last attempt failed: " + l.last_error) : null),
        h("td", {}, h("span", { class: "tag " + (l.enabled ? "ok" : "") }, l.enabled ? "On" : "Off")),
        h("td", { class: "r actions" },
          h("button", { class: "quiet small-btn", type: "button", onclick: async (ev) => { ev.target.disabled = true; try { await api(`/lists/${l.id}`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enabled: !l.enabled }) }); reload(); } catch (e) { msg.textContent = e.message; } } }, l.enabled ? "Turn off" : "Turn on"),
          st.previous_versions[l.id] ? h("button", { class: "quiet small-btn", type: "button", title: `Saved ${ago(st.previous_versions[l.id].saved_unix)}`, onclick: async (ev) => { if (!confirm(`Go back to the version of “${l.name}” saved ${ago(st.previous_versions[l.id].saved_unix)}?`)) return; ev.target.disabled = true; try { await post(`/lists/${l.id}/restore`); reload(); } catch (e) { msg.textContent = e.message; ev.target.disabled = false; } } }, "Previous version") : null,
          h("button", { class: "quiet small-btn danger", type: "button", onclick: async (ev) => { if (!confirm(`Remove “${l.name}”?`)) return; ev.target.disabled = true; try { await api(`/lists/${l.id}`, { method: "DELETE" }); reload(); } catch (e) { msg.textContent = e.message; } } }, "Remove")))),
      ...st.local_lists.map((l) => h("tr", {},
        h("td", {}, h("b", {}, l.name), h("div", { class: "small" }, String(l.path))),
        h("td", { class: "r cy" }, report[l.name] ? fmt(report[l.name].rules) : "—"),
        h("td", {}, "local file"), h("td", {}, h("span", { class: "tag " + (l.enabled ? "ok" : "") }, l.enabled ? "On" : "Off")),
        h("td", { class: "r actions" },
          h("button", { class: "quiet small-btn", type: "button", onclick: async (ev) => { ev.target.disabled = true; try { await post("/local-lists", { name: l.name, action: l.enabled ? "off" : "on" }); reload(); } catch (e) { msg.textContent = e.message; } } }, l.enabled ? "Turn off" : "Turn on"),
          h("button", { class: "quiet small-btn danger", type: "button", onclick: async (ev) => { if (!confirm(`Remove “${l.name}”? The configuration file is not edited; you can bring it back below.`)) return; ev.target.disabled = true; try { await post("/local-lists", { name: l.name, action: "removed" }); reload(); } catch (e) { msg.textContent = e.message; } } }, "Remove")))),
    ];
    return [
      sys.filter_enabled ? null : h("p", { class: "err" }, "Filtering is turned off in the configuration file ([filter] enabled = false): lists are kept but nothing is blocked."),
      head("Blocklist Sources", `${fmt(sum.blocked_domains)} domains are blocked. Lists added here are downloaded over HTTPS, checked, and updated every day; if an update fails the previous copy stays in use.`, refresh),
      card("Your lists", null, rows.length
        ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "List"), h("th", { class: "r" }, "Rules"), h("th", {}, "Updated"), h("th", {}, "State"), h("th", {}))), h("tbody", {}, rows)))
        : h("p", { class: "empty" }, "No lists yet. Add one below — the recommended list is a good start."), msg),
      st.removed_local_lists.length ? h("p", { class: "note" }, "Removed from the configuration file's lists: ", st.removed_local_lists.map((n) => h("button", { class: "quiet small-btn", type: "button", onclick: async () => { try { await post("/local-lists", { name: n, action: "on" }); reload(); } catch (e) { msg.textContent = e.message; } } }, `Bring back ${n}`))) : null,
      h("div", { class: "section" }, card("Add lists", "Popular lists", listPicker(st, reload))),
      h("div", { class: "section" }, card("Your own rules", "Always checked before any list. A rule covers the domain and all its subdomains.", rulesPanel(ru, reload))),
      h("div", { class: "section" }, card("Custom rules", "Wildcards, regular expressions and exceptions, in the common blocklist syntax", customRulesPanel(reload))),
    ];
  },

  async settings() {
    const st = await api("/settings");
    return [
      head("Settings", "Changes are checked before they are applied and recorded in the activity log."),
      card("DNS server", "Where AEROLITH answers DNS queries", dnsPicker(st, () => render(true))),
      h("div", { class: "section" }, await protectPanel()),
      h("div", { class: "section" }, card("Web interface", "Where this page is served", webPicker(st))),
      h("div", { class: "section" }, await syncPanel().catch((e) => card("Two servers, same rules", null, h("p", { class: "err" }, e.message)))),
      h("div", { class: "section" }, await accountPanel().catch((e) => card("Account and security", null, h("p", { class: "err" }, e.message)))),
      h("div", { class: "section" }, await encryptedPanel().catch((e) => card("Encrypted DNS for your devices", null, h("p", { class: "err" }, e.message)))),
      h("div", { class: "section" }, await phoneAppPanel().catch((e) => card("Phone app (Android)", null, h("p", { class: "err" }, e.message)))),
      h("div", { class: "section" }, card("Backup", "Export and import your settings", backupPanel())),
      h("div", { class: "section" }, await dbBackupsPanel().catch((e) => card("Backups of the database", null, h("p", { class: "err" }, e.message)))),
      h("p", { class: "note" }, `Settings made here are stored in ${st.settings_file} on top of the configuration file. Delete that file and restart the service to go back to the file's values.`),
    ];
  },

  async cache() {
    const [c, pr, hs] = await Promise.all([api("/cache/stats"), api("/cache/profile"), api("/health-score")]);
    const ctl = (hs.timeline || []).map((p) => ({ a: p.cache_hits, b: Math.max(0, p.queries - p.cache_hits) }));
    if (!c.enabled) return [head("Cache Intelligence", "The cache is turned off in the configuration ([cache] enabled = false).")];
    const s = c.stats;
    const msg = h("span", { class: "ok-msg", role: "status" });
    const btn = h("button", { class: "quiet", type: "button", onclick: async () => {
      btn.disabled = true;
      try { const r = await post("/cache/clear"); msg.textContent = `Cleared ${fmt(r.cleared_entries)} entries`; }
      catch (e) { msg.textContent = e.message; msg.className = "err"; }
      btn.disabled = false;
    } }, "Clear cache");
    const types = Object.entries(s.per_type || {}).sort((a, b) => (b[1].hits + b[1].misses) - (a[1].hits + a[1].misses));
    return [
      head("Cache Intelligence", "Answers are kept exactly as long as their TTL allows — never longer. Cleanup starts at 70% full and evicts least recently used entries above 85%.", h("div", {}, btn, msg)),
      h("div", { class: "grid g4" },
        statCard("Hit ratio", s.hit_ratio == null ? na() : pct(s.hit_ratio), [h("span", {}, "hits / misses"), h("b", {}, `${fmt(s.hits)} / ${fmt(s.misses)}`)], "cy"),
        statCard("Utilisation", s.utilization_pct.toFixed(1) + "%", [h("span", {}, "entries"), h("b", {}, `${fmt(s.entries)} / ${fmt(s.capacity)}`)]),
        statCard("Memory", [(s.approx_bytes / 1024).toFixed(1), h("small", {}, "KiB")], [h("span", {}, "approximate")]),
        statCard("Cleanup runs", fmt(s.cleanups), [h("span", {}, "evicted / expired"), h("b", {}, `${fmt(s.evictions)} / ${fmt(s.expired_removed)}`)])),
      h("div", { class: "grid g11 section" },
        card("Hits over time", "Answered from cache every 30 seconds", stackBars(ctl, { aLabel: "From cache", bLabel: "Asked upstream", label: "Cache hits over time" })),
        card("Capacity", "How full the cache is", h("div", { class: "ring-row" }, ringGauge(Math.round(s.utilization_pct), "Cache utilisation", "#22d3ee"), h("div", {}, h("div", { class: "stat-label" }, `${fmt(s.entries)} of ${fmt(s.capacity)}`), h("p", { class: "small" }, "entries kept. Cleanup begins at 70% and evicts the least recently used above 85%."))))),
      h("div", { class: "section" }, card("Cache profile", pr.automatic ? "Chosen automatically from this server's memory" : "Chosen by you", profilePicker(pr))),
      h("div", { class: "grid g3 section" },
        statCard("Refreshed ahead", fmt(s.prefetches || 0), [h("span", {}, "popular names renewed before they expired")], "cy"),
        statCard("Saved by stale answers", fmt(s.stale_served || 0), [h("span", {}, "answered from an expired record while every resolver was down")]),
        statCard("Speed features", "On", [h("span", {}, "prefetch, stale answers, parallel backup query")])),
      h("div", { class: "section" }, card("By record type", null,
        types.length
          ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Type"), h("th", { class: "r" }, "Hits"), h("th", { class: "r" }, "Misses"))),
              h("tbody", {}, types.map(([t, v]) => h("tr", {}, h("td", {}, RTYPES[t] || "TYPE" + t), h("td", { class: "r" }, fmt(v.hits)), h("td", { class: "r" }, fmt(v.misses)))))))
          : h("p", { class: "empty" }, "No lookups yet."))),
    ];
  },

  async devices() {
    const d = await api("/devices");
    const fam = await api("/family").catch(() => ({ pauses: {}, now_unix: 0 }));
    const msg = h("p", { role: "status" });
    const doPause = async (key, minutes) => { try { await post("/pause", { key, minutes }); render(true); } catch (e) { msg.className = "err"; msg.textContent = e.message; } };
    const doResume = async (key) => { try { await post("/resume", { key }); render(true); } catch (e) { msg.className = "err"; msg.textContent = e.message; } };
    const clock = (u) => new Date(u * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const pauseSel = (key, label) => h("select", { class: "small-btn", "aria-label": "Pause internet for " + label, onchange: (ev) => { if (ev.target.value) doPause(key, Number(ev.target.value)); } }, h("option", { value: "" }, "Pause…"), ...[[15, "15 minutes"], [60, "1 hour"], [180, "3 hours"], [480, "8 hours"]].map(([v, t]) => h("option", { value: String(v) }, t)));
    const allPaused = fam.pauses && fam.pauses["*"];
    const rename = async (dev) => {
      const name = prompt(`Name for ${dev.ip}${dev.mac ? " (" + dev.mac + ")" : ""}`, dev.name_source === "you" ? dev.name : (dev.suggested_name || ""));
      if (name === null) return;
      try { await api("/devices/name", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ key: dev.key, name }) }); render(true); }
      catch (e) { msg.className = "err"; msg.textContent = e.message; }
    };
    const using = d.devices.filter((x) => x.uses_aerolith).length;
    return [
      head("Devices & profiles", "Devices this server can see on the network (ARP neighbours) and every client that sent it DNS queries. Names come from you, or from your router when it knows them."),
      h("div", { class: "section" }, card("Pause the internet", "Stops new lookups for one device or for everyone, for a while",
        h("div", { class: "btn-row" },
          allPaused ? h("span", { class: "tag warn" }, "Everyone paused until " + clock(allPaused)) : null,
          allPaused ? h("button", { type: "button", onclick: () => doResume(null) }, "Resume everyone") : pauseSel(null, "everyone"),
          h("span", { class: "small" }, "Pause one device from its row below.")),
        h("p", { class: "note" }, fam.note || ""))),
      h("div", { class: "grid g3" },
        statCard("Devices seen", fmt(d.devices.length), [h("span", {}, "on the network now or recently")]),
        statCard("Using AEROLITH", fmt(using), [h("span", {}, "sent DNS queries since start")], "cy"),
        statCard("Router", d.router || "—", [h("span", {}, "default gateway")])),
      h("div", { class: "grid g11 section" },
        card("DNS queries", "Share by device", hbars(d.devices.filter((x) => x.queries).sort((a, b) => b.queries - a.queries).slice(0, 8).map((x) => ({ label: x.name || String(x.ip), value: x.queries, note: x.blocked ? `${fmt(x.blocked)} blocked` : "" })), { empty: "No device has sent DNS queries yet. Set this server as the DNS of your router or devices." })),
        card("Device types", "What is on the network", hbars(Object.entries(d.devices.reduce((m, x) => { const k = x.category || "unidentified"; m[k] = (m[k] || 0) + 1; return m; }, {})).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ label: k, value: v, tone: k === "unidentified" ? "dim" : "" }))))),
      h("div", { class: "section" }, card(null, null,
        d.devices.length ? h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, h("th", {}, "Device"), h("th", {}, "Address"), h("th", { class: "r" }, "Queries"), h("th", { class: "r" }, "Blocked"), h("th", {}, "Last query"), h("th", {}, "Detected activity"), h("th", {}))),
          h("tbody", {}, d.devices.map((x) => h("tr", {},
            h("td", {}, h("b", {}, x.name || (x.is_router ? "Router" : "Unnamed device")), h("div", { class: "small" }, [x.name_source === "router" ? "name from router" : x.name_source === "DHCP server" ? "name from DHCP" : x.name_source === "you" ? "named by you" : x.name_source === "brand" ? "name from brand" : x.name_source === "your router" ? "name from your router" : "", x.vendor, x.category ? `${x.category} (from ${x.category_basis})` : "", x.randomized_mac ? "private Wi-Fi address" : ""].filter(Boolean).join(" · "))),
            h("td", { class: "num" }, String(x.ip), x.mac ? h("div", { class: "small" }, x.mac) : null, x.ipv6 && x.ipv6.length ? h("div", { class: "small" }, "IPv6 " + x.ipv6[0] + (x.ipv6.length > 1 ? ` +${x.ipv6.length - 1}` : "")) : null),
            h("td", { class: "r" }, x.queries == null ? "—" : fmt(x.queries)),
            h("td", { class: "r cy" }, x.blocked == null ? "—" : fmt(x.blocked)),
            h("td", {}, x.last_seen_unix ? ago(x.last_seen_unix) : h("span", { class: "small" }, "does not use AEROLITH")),
            h("td", {}, x.paused_until ? h("span", { class: "tag warn gap" }, "Paused until " + clock(x.paused_until)) : null, x.own_dns && x.own_dns.filter((p) => p !== "Firefox secure-DNS check").length ? h("span", { class: "tag warn gap", title: "It looked up a secure-DNS provider, so it may not be using this server for everything" }, "Own secure DNS: " + x.own_dns.filter((p) => p !== "Firefox secure-DNS check").join(", ")) : null, x.generated_names > 0 ? h("span", { class: "tag warn gap", title: "Names that do not exist and look machine-generated" }, x.generated_names + " odd names") : null, x.blocklists_off ? h("span", { class: "tag gap" }, "No blocklists") : null, x.activity && x.activity.profile ? h("span", { class: "tag gap " + (["gaming", "streaming", "video", "social", "downloading"].includes(x.activity.profile) ? "ok" : ""), title: x.activity.basis }, x.activity.label + (x.activity.service ? " · " + x.activity.service : "")) : null, x.policy ? h("span", { class: "tag warn gap" }, "Blocked: " + x.policy.blocked.join(", ") + (x.policy.schedule ? " (scheduled)" : "")) : null, x.services.slice(0, 3).map((v) => h("span", { class: "tag gap " + (d.now_unix - v.last_seen_unix < 600 ? "cy" : "") }, v.service))),
            h("td", { class: "r actions" }, !x.is_router && x.category !== "this server" ? (x.paused_until ? h("button", { class: "quiet small-btn", type: "button", onclick: () => doResume(x.key) }, "Resume") : pauseSel(x.key, x.name || String(x.ip))) : null, !x.is_router && x.category !== "this server" ? h("button", { class: "quiet small-btn", type: "button", onclick: () => policyDialog(x, () => render(true)) }, x.policy ? "Limits ●" : "Limits") : null, h("button", { class: "quiet small-btn", type: "button", onclick: () => rename(x) }, "Rename")))))))
          : h("p", { class: "empty" }, "No devices seen yet. Devices appear when they talk to this server or send it DNS queries."), msg,
        h("p", { class: "note" }, "Counters reset when the service restarts. Only counts are kept — never a list of visited sites. Devices seen only through IPv6 are listed under their IPv6 address."))),
      h("div", { class: "section" }, await quarantinePanel(d.devices).catch((e) => card("Quarantine for new devices", null, h("p", { class: "err" }, e.message)))),
      h("div", { class: "section" }, await groupsPanel(d.devices).catch((e) => card("Device groups", null, h("p", { class: "err" }, e.message)))),
      h("div", { class: "section" }, await autoProfilesPanel(d.devices).catch((e) => card("Automatic profiles", null, h("p", { class: "err" }, e.message)))),
    ];
  },

  async gaming() {
    const [top, ...rest] = await activityScreen("gaming", "Gaming", "Connection quality to the popular online games, and the games, launchers and voice chat seen on your network.");
    return [top, await gamePanel(), ...rest];
  },
  streaming() { return activityScreen("streaming", "Streaming", "Video and music streaming services detected from DNS lookups.", ["streaming", "video"]); },
  downloads() { return activityScreen("downloads", "Downloads", "System updates and game downloads detected from DNS lookups."); },

  async adaptive() {
    const d = await api("/devices");
    const now = d.now_unix;
    const rows = d.devices.filter((x) => x.services.length).map((x) => {
      const active = x.services.filter((v) => now - v.last_seen_unix < 600);
      const cats = [...new Set(active.map((v) => v.category))];
      return { x, active, cats };
    });
    const label = { gaming: "Gaming", streaming: "Streaming", video: "Video", downloads: "Downloading", social: "Social" };
    return [
      head("Adaptive network", "What each device is doing right now, recognised from the services it looks up. A device can do several things at once."),
      card("Now", "Activity per device (last 10 minutes)",
        rows.some((r) => r.active.length) ? h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, h("th", {}, "Device"), h("th", {}, "Activities"), h("th", {}, "Services"), h("th", {}, "Confidence"))),
          h("tbody", {}, rows.filter((r) => r.active.length).map(({ x, active, cats }) => {
            const n = active.reduce((a, v) => a + v.lookups, 0);
            return h("tr", {}, h("td", {}, h("b", {}, x.name || String(x.ip))),
              h("td", {}, cats.map((c) => h("span", { class: "tag cy gap" }, label[c] || c))),
              h("td", {}, active.map((v) => v.service).join(", ")),
              h("td", {}, n >= 20 ? "High" : n >= 5 ? "Medium" : "Low", h("div", { class: "small" }, `${fmt(n)} lookups`)));
          }))))
          : h("p", { class: "empty" }, "No recognised activity in the last 10 minutes.")),
      h("div", { class: "section" }, card("What AEROLITH does with this", null,
        h("ul", { class: "checks" },
          check(true, "Detection", "Activities are recognised from DNS lookups, per device, in real time."),
          check(null, "Automatic profiles (traffic priority)", "Needs AEROLITH in the traffic path (gateway or bridge mode) to shape traffic. Not available in a DNS-only installation."),
          check(null, "Ping and jitter of games", "DNS cannot change them; measuring them needs the traffic path as well.")))),
    ];
  },

  async bandwidth() {
    const [t, g] = await Promise.all([api("/traffic"), api("/gateway")]);
    const gate = h("div", { class: "section" }, card("Gateway mode — controlling the bandwidth of every device", g.status,
      h("ul", { class: "checks" }, g.checks.map((c) => check(c.ok ? true : null, c.name, c.detail))),
      h("p", {}, h("b", {}, "What it needs")), h("ul", {}, g.needs.map((n) => h("li", {}, n))),
      h("p", {}, h("b", {}, "What it would do")), h("ul", {}, g.what_it_would_do.map((n) => h("li", {}, n))),
      h("p", { class: "note" }, "Turning this on changes how your network works, so it needs your explicit approval and will be set up step by step with a way back."),
      h("p", {}, h("b", {}, "Guided setup")), gatewayWizard(null, null)));
    if (!t.interfaces.length) return [head("Bandwidth", "No network interface statistics are available on this system."), gate];
    return [
      head("Bandwidth", `Real traffic through this server's network interfaces, sampled every ${t.interval_secs} s (last 10 minutes).`),
      ...t.interfaces.map((i) => {
        const last = i.samples[i.samples.length - 1];
        const max = Math.max(1, ...i.samples.map((x) => Math.max(x.rx_bps, x.tx_bps)));
        return h("div", { class: "section" }, card(i.name, null,
          h("div", { class: "rates" },
            h("div", {}, h("span", { class: "stat cy" }, last ? rate(last.rx_bps) : "—"), h("div", { class: "small" }, "↓ download (received)")),
            h("div", {}, h("span", { class: "stat gr" }, last ? rate(last.tx_bps) : "—"), h("div", { class: "small" }, "↑ upload (sent)"))),
          bars(i.samples, max),
          h("p", { class: "note" }, `Total since boot: ${bytes(i.rx_total)} received, ${bytes(i.tx_total)} sent.`)));
      }),
      gate,
    ];
  },

  async diagnostics() {
    const hs = await api("/health-score");
    const out = h("div", { "aria-live": "polite" });
    const show = (r) => rc(out, 
      h("p", { class: r.checks.some((c) => c.status === "fail") ? "err" : "ok-text" }, r.summary),
      h("ul", { class: "checks section-gap" }, r.checks.map((c) => h("li", {},
        h("i", { class: c.status === "ok" ? "ok" : c.status === "fail" ? "bad" : "", "aria-hidden": "true" }, c.status === "ok" ? "✓" : c.status === "fail" ? "!" : c.status === "skip" ? "–" : "?"),
        h("div", {}, h("b", {}, c.name, c.ms != null ? h("span", { class: "tag gap" }, c.ms.toFixed(1) + " ms") : null), h("span", {}, c.detail))))),
      h("p", { class: "note" }, r.note));
    const run = h("button", { type: "button", onclick: async () => {
      run.disabled = true; rc(out, h("p", {}, "Testing router, internet, DNS and HTTPS…"));
      try { show(await post("/diagnostics")); } catch (e) { rc(out, h("p", { class: "err" }, e.message)); }
      run.disabled = false;
    } }, "Run diagnostics");
    setTimeout(() => run.click(), 0);
    const healthCard = hs.score == null
      ? card("Network health", "Insufficient data", h("p", {}, hs.message), h("p", { class: "note" }, `${hs.samples} of ${hs.needed} measurements so far.`))
      : card("Network health", `${hs.label} — last ${hs.window_minutes} minutes`,
          h("div", { class: "rates" }, h("div", {}, h("span", { class: "stat " + (hs.score >= 75 ? "gr" : hs.score >= 50 ? "cy" : "bad-text") }, String(hs.score), h("small", {}, " / 100"))), h("div", {}, h("p", {}, hs.explanation))),
          h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Factor"), h("th", { class: "r" }, "Measured"), h("th", { class: "r" }, "Score"), h("th", { class: "r" }, "Weight"), h("th", {}, "How it is scored"))),
            h("tbody", {}, hs.factors.map((f) => h("tr", {}, h("td", {}, f.name), h("td", { class: "r" }, f.value || "—"), h("td", { class: "r " + (f.score != null && f.score < 50 ? "bad-text" : "cy") }, f.score == null ? "no data" : String(f.score)), h("td", { class: "r" }, f.weight + "%"), h("td", { class: "small" }, f.how)))))),
          hs.gateway_ms != null ? h("p", { class: "note" }, `Router answers in ${hs.gateway_ms.toFixed(1)} ms. ${hs.gateway_note}`) : null);
    const ifs = hs.interfaces.length ? card("Network interfaces", "From the kernel's counters", h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Interface"), h("th", {}, "Type"), h("th", {}, "State"), h("th", { class: "r" }, "MTU"), h("th", { class: "r" }, "Speed"), h("th", { class: "r" }, "Errors"), h("th", { class: "r" }, "Dropped"))),
      h("tbody", {}, hs.interfaces.map((i) => h("tr", {}, h("td", {}, i.name), h("td", {}, i.kind), h("td", {}, i.state || "—"), h("td", { class: "r" }, i.mtu || "—"), h("td", { class: "r" }, i.speed_mbps ? i.speed_mbps + " Mbps" : "—"),
        h("td", { class: "r " + (i.rx_errors + i.tx_errors > 0 ? "bad-text" : "") }, fmt(i.rx_errors + i.tx_errors)), h("td", { class: "r" }, fmt(i.rx_dropped + i.tx_dropped)))))))) : null;
    const chart = hs.history && hs.history.length > 2 ? h("div", { class: "section" }, card("Last hour", "Response times", lineChart([
      { label: "Internet", color: "#22d3ee", values: hs.history.map((x) => x.net_ms) },
      { label: "DNS", color: "#34d399", values: hs.history.map((x) => x.dns_ms) },
      { label: "Router", color: "#a78bfa", values: hs.history.map((x) => x.gateway_ms) }], { label: "Response times" }))) : null;
    return [head("Diagnostics", "Network health from continuous measurements, plus a test of each layer from this server outwards.", run), healthCard, chart, h("div", { class: "section" }, netcheckPanel()), h("div", { class: "section" }, bloatPanel()), h("div", { class: "section" }, card("Test now", null, out)), h("div", { class: "section" }, ifs)];
  },

  async routing() {
    const [r, w] = await Promise.all([api("/routing"), api("/wans")]);
    return [
      head("Smart routing", "How this server reaches the network, as configured in its operating system."),
      h("div", { class: "grid g11" },
        card("Default gateway", r.gateway ? r.gateway.address : "None", h("p", { class: "note" }, r.gateway ? `Through interface ${r.gateway.interface}.` : "This server has no default route.")),
        card("Interfaces", null, kv(r.interfaces.map((i) => [i.name, String(i.ip)])))),
      h("div", { class: "section" }, card("Internet connections", w.advice,
        w.connections.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Interface"), h("th", {}, "Gateway"), h("th", { class: "r" }, "Metric"), h("th", { class: "r" }, "Response"), h("th", {}, "State"))),
          h("tbody", {}, w.connections.map((c) => h("tr", {}, h("td", {}, c.interface), h("td", { class: "num" }, String(c.gateway)), h("td", { class: "r" }, String(c.metric)), h("td", { class: "r" }, c.latency_ms == null ? "—" : c.latency_ms.toFixed(0) + " ms"),
            h("td", {}, c.active ? h("span", { class: "tag cy" }, "In use") : h("span", { class: "tag" }, "Standby"), c.reachable ? h("span", { class: "tag ok gap" }, "Answers") : h("span", { class: "tag bad gap" }, "No answer"), c.error ? h("div", { class: "small" }, c.error) : null)))))) : null,
        h("p", { class: "note" }, w.failover_note))),
      h("div", { class: "section" }, card("Routing table (IPv4)", null, r.routes.length
        ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Destination"), h("th", {}, "Gateway"), h("th", {}, "Interface"), h("th", { class: "r" }, "Metric"))),
            h("tbody", {}, r.routes.map((x) => h("tr", {}, h("td", { class: "num" }, x.destination), h("td", { class: "num" }, x.gateway || "direct"), h("td", {}, x.interface), h("td", { class: "r" }, String(x.metric)))))))
        : h("p", { class: "empty" }, "No routing table available on this system."))),
      h("div", { class: "section" }, card("Automatic failover", null, h("ul", { class: "checks" },
        check(true, "DNS failover", "If a resolver stops answering, the next one is used within one query; see DNS Intelligence."),
        check(null, "Gateway failover and WireGuard", "Changing routes needs AEROLITH in gateway mode. Not available yet.")))),
    ];
  },

  async servers() {
    const s = await api("/server");
    const memUsed = s.memory_total && s.memory_available != null ? s.memory_total - s.memory_available : null;
    return [
      head("Server manager", "Health of this AEROLITH server. Keeping a second server in step with this one is in Settings."),
      h("div", { class: "grid g4" },
        statCard("CPU load", s.load.length ? s.load[0].toFixed(2) : na("n/a"), [h("span", {}, "1-minute average"), h("b", {}, s.cpus ? `${s.cpus} CPU${s.cpus === 1 ? "" : "s"}` : "")]),
        statCard("Memory used", memUsed != null ? bytes(memUsed) : na("n/a"), [h("span", {}, "of"), h("b", {}, s.memory_total ? bytes(s.memory_total) : "—")], "cy"),
        statCard("AEROLITH memory", s.service_memory ? bytes(s.service_memory) : na("n/a"), [h("span", {}, "this service")]),
        statCard("Disk free", s.disk_free != null ? bytes(s.disk_free) : na("n/a"), [h("span", {}, "of"), h("b", {}, s.disk_total ? bytes(s.disk_total) : "—")])),
      h("div", { class: "section" }, card("System", null, kv([
        ["Operating system", s.os || "—"], ["Kernel", s.kernel || "—"], ["AEROLITH version", s.version],
        ["Service running for", duration(s.service_uptime_secs)], ["System up for", s.system_uptime_secs != null ? duration(s.system_uptime_secs) : "—"],
        ["Load (1 / 5 / 15 min)", s.load.length ? s.load.map((x) => x.toFixed(2)).join(" / ") : "—"], ["Data folder", String(s.data_dir)]]))),
    ];
  },

  async updates() {
    const u = await api("/updates");
    const cmd = "sudo /opt/aerolith/share/update.sh";
    const body = !u.configured ? [h("p", {}, "Update checks are not configured ([updates] github_owner / github_repo).")]
      : u.error ? [h("p", { class: "err" }, u.error)]
      : u.latest == null ? [h("p", {}, u.message), h("p", { class: "note" }, `Repository: ${u.repository}`)]
      : [h("div", { class: "stat " + (u.newer ? "cy" : "gr") }, u.newer ? `Version ${u.latest} is available` : "AEROLITH is up to date"),
        h("p", { class: "note" }, `Latest release ${u.latest}${u.published ? ", published " + new Date(u.published).toLocaleDateString() : ""}.`),
        u.newer ? [h("p", {}, "Install it on the server with:"), h("pre", { class: "code" }, cmd),
          h("p", { class: "note" }, "The updater verifies the download's SHA-256, keeps a backup and rolls back automatically if the new version does not start.")] : null,
        u.notes ? h("details", { class: "section-gap" }, h("summary", {}, "Release notes"), h("pre", { class: "code notes" }, u.notes)) : null];
    return [
      head("Update center", `This server runs AEROLITH ${u.current}.`),
      card("Latest version", null, ...body.flat()),
      h("p", { class: "note" }, "Installing from the browser is not available: the service runs without administrator rights by design."),
    ];
  },

  async activity() {
    const rows = await api("/journal?limit=100");
    return [
      head("Activity log", "Every change AEROLITH makes to its configuration or to the system, with the reason and the result."),
      card(null, null, rows.length
        ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "When"), h("th", {}, "Component"), h("th", {}, "Change"), h("th", {}, "Reason"), h("th", {}, "Result"))),
            h("tbody", {}, rows.map((r) => h("tr", {}, h("td", { class: "num" }, new Date(r.ts_unix * 1000).toLocaleString()), h("td", {}, r.component),
              h("td", {}, r.action.replaceAll("_", " ")), h("td", {}, r.reason), h("td", {}, h("span", { class: "tag " + (r.status === "applied" ? "ok" : r.status === "failed" ? "bad" : "") }, r.status.replace("_", " "))))))))
        : h("p", { class: "empty" }, "No changes recorded yet.")),
    ];
  },
};

function ago(ts) {
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (LANG === "es") return s < 90 ? "justo ahora" : s < 5400 ? `hace ${Math.round(s / 60)} min` : s < 129600 ? `hace ${Math.round(s / 3600)} h` : `hace ${Math.round(s / 86400)} días`;
  return s < 90 ? "just now" : s < 5400 ? `${Math.round(s / 60)} min ago` : s < 129600 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} days ago`;
}
const hostPort = (ip, port) => (String(ip).includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`);
const ipOf = (a) => String(a).replace(/:\d+$/, "").replace(/^\[|\]$/g, "");

// Checkboxes for the addresses DNS listens on; applied immediately by the service.
function dnsPicker(st, onSaved, label) {
  const current = new Set(st.dns_listen.map(ipOf));
  const port = h("input", { type: "number", min: "1", max: "65535", value: String((st.dns_listen[0] || ":53").split(":").pop()), class: "port", "aria-label": "Port" });
  const opts = [{ name: "This server only", ip: "127.0.0.1" }, ...st.interfaces];
  const boxes = opts.map((o) => {
    const cb = h("input", { type: "checkbox", value: o.ip, checked: current.has(o.ip) || null });
    return h("label", { class: "opt" }, cb, h("span", {}, h("b", {}, o.ip), h("small", {}, o.ip === "127.0.0.1" ? "Programs on this server (always recommended)" : `Network interface ${o.name}` + (String(o.ip).includes(":") ? " (IPv6)" : ""))));
  });
  const msg = h("p", { role: "status" });
  const save = h("button", { type: "submit", class: label ? "next" : null }, label || "Apply");
  async function submit(ev) {
    ev.preventDefault(); msg.className = ""; msg.textContent = "";
    const listen = boxes.map((b) => b.querySelector("input")).filter((c) => c.checked).map((c) => hostPort(c.value, port.value));
    if (!listen.length) { msg.className = "err"; msg.textContent = "Choose at least one address."; return; }
    save.disabled = true;
    try { await api("/settings/dns", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ listen }) }); msg.className = "ok-text"; msg.textContent = "Applied. DNS now listens on " + listen.join(", ") + "."; if (onSaved) setTimeout(onSaved, 900); }
    catch (e) { msg.className = "err"; msg.textContent = e.message; }
    save.disabled = false;
  }
  return h("form", { class: "stack", onsubmit: submit },
    h("div", { class: "opts" }, boxes),
    h("label", { class: "inline-label" }, "Port", port, h("small", {}, "Devices and routers expect 53.")),
    !st.interfaces.length ? h("p", { class: "note" }, "No network interfaces were found besides loopback.") : null,
    h("div", {}, save), msg);
}

// Address of the web interface; the service restarts to apply it.
function webPicker(st) {
  const cur = String(st.web_listen);
  const sel = h("select", { "aria-label": "Address" },
    [["127.0.0.1", "This server only (127.0.0.1)"], ...st.interfaces.filter((i) => !String(i.ip).includes(":")).map((i) => [i.ip, `${i.ip} (${i.name})`]), ["0.0.0.0", "All interfaces (0.0.0.0)"]]
      .map(([v, t]) => h("option", { value: v, selected: ipOf(cur) === v || null }, t)));
  const port = h("input", { type: "number", min: "1", max: "65535", value: cur.split(":").pop(), class: "port", "aria-label": "Port" });
  const msg = h("p", { role: "status" });
  async function submit(ev) {
    ev.preventDefault(); msg.className = ""; msg.textContent = "";
    const listen = hostPort(sel.value, port.value);
    if (sel.value === "127.0.0.1" && location.hostname !== "127.0.0.1" && location.hostname !== "localhost"
      && !confirm("Only programs on the server itself will reach the web interface. You will lose access from this computer. Continue?")) return;
    try {
      const r = await api("/settings/web", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ listen }) });
      const host = sel.value === "0.0.0.0" ? location.hostname : sel.value;
      const url = `${r.scheme}://${host.includes(":") ? `[${host}]` : host}:${port.value}/`;
      msg.className = "ok-text";
      msg.replaceChildren("Saved. The service is restarting; opening ", h("a", { href: url }, url), " in a few seconds (accept the certificate warning if the browser shows one).");
      setTimeout(() => { location.href = url; }, 6000);
    } catch (e) { msg.className = "err"; msg.textContent = e.message; }
  }
  return h("form", { class: "stack", onsubmit: submit },
    h("div", { class: "row" }, h("label", {}, "Address", sel), h("label", {}, "Port", port)),
    h("p", { class: "note" }, `Now: ${st.tls === "off" ? "http" : "https"}://${cur}/. Any address other than 127.0.0.1 is served over HTTPS with a self-signed certificate and is only reachable from private networks.`),
    h("div", {}, h("button", { type: "submit" }, "Save and restart")), msg);
}

// Catalog checkboxes plus "add by address".
function customRulesPanel(reload) {
  const msg = h("p", { class: "note", role: "status" });
  const area = h("textarea", { rows: "9", spellcheck: "false", "aria-label": "Custom rules", class: "code-area", placeholder: "||ads.example.com^\n@@||allowed.example.com^\n*tracker*.example.net\n/^ad[0-9]+\\.example\\.org$/" });
  const test = h("input", { type: "text", placeholder: "Test a domain, e.g. ad12.example.org", "aria-label": "Domain to test", spellcheck: "false" });
  const out = h("p", { class: "note", "aria-live": "polite" });
  api("/filter/custom-rules").then((r) => { area.value = r.text; msg.textContent = r.report.rules ? `${r.report.rules} rules active (${r.report.domains} domains, ${r.report.patterns} wildcard or expression).` : "No rules yet."; }).catch((e) => { msg.textContent = e.message; });
  const save = h("button", { type: "button", onclick: async (ev) => {
    ev.target.disabled = true; msg.className = "note";
    try { const r = await api("/filter/custom-rules", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text: area.value }) }); msg.textContent = `Saved and applied: ${r.report.rules} rules.`; }
    catch (e) { msg.className = "err"; msg.textContent = e.message; }
    ev.target.disabled = false;
  } }, "Save and apply");
  const doTest = async (ev) => {
    ev.preventDefault();
    try {
      const r = await api("/filter/explain?domain=" + encodeURIComponent(test.value.trim()));
      const d = r.result;
      out.textContent = d.decision === "block" ? `Blocked by ${d.because.origin.source_type === "list" ? "list “" + d.because.origin.list + "”" : "your rules"}: ${d.because.rule}` : d.because ? `Allowed by: ${d.because.rule}` : "Allowed: no rule matches.";
    } catch (e) { out.textContent = e.message; }
  };
  return h("div", {},
    h("p", { class: "small" }, "One rule per line. Lines starting with ! or # are comments."),
    h("ul", { class: "plain" },
      h("li", {}, h("code", {}, "||ads.example.com^"), " blocks the domain and its subdomains; ", h("code", {}, "@@"), " in front makes it an exception."),
      h("li", {}, h("code", {}, "*tracker*.example.net"), " wildcard: * is any run of letters, digits, dots and dashes."),
      h("li", {}, h("code", {}, "/^ad[0-9]+\\.example\\.org$/"), " regular expression on the whole name, not case sensitive.")),
    area, h("div", { class: "btn-row" }, save), msg,
    h("form", { class: "inline", onsubmit: doTest }, test, h("button", { type: "submit", class: "quiet" }, "Test")), out,
    h("p", { class: "note" }, "A rule with a mistake stops the whole save and tells you the line. Rules that need more than a name (paths, $important, cosmetic) are not possible in DNS and are refused."));
}

function listPicker(st, onAdded, preselect, label) {
  const msg = h("div", { class: "progress", role: "status" });
  const CAT = { ads: "Ads and trackers", malware: "Malware", phishing: "Phishing", scam: "Scams", adult: "Adult content", gambling: "Gambling", social: "Social networks", cryptomining: "Cryptomining", telemetry: "Telemetry", bypass: "Bypass protection" };
  const groups = [];
  const items = st.catalog.map((c) => {
    const cb = h("input", { type: "checkbox", value: c.url, checked: c.added || (preselect && c.recommended) || null, disabled: c.added || null });
    const lab = h("label", { class: "opt" }, cb, h("span", {}, h("b", {}, c.name, c.recommended ? h("span", { class: "tag cy" }, "Recommended") : null, c.added ? h("span", { class: "tag ok" }, "Added") : null), h("small", {}, c.description)));
    groups.push([c.category || "ads", lab]);
    return lab;
  });
  const order = Object.keys(CAT);
  const shown = [];
  for (const cat of order) {
    const here = groups.filter(([k]) => k === cat);
    if (!here.length) continue;
    shown.push(h("p", { class: "eyebrow section-gap" }, CAT[cat]), ...here.map(([, l]) => l));
  }
  const add = h("button", { type: "button", onclick: async () => {
    const chosen = items.map((l) => l.querySelector("input")).filter((c) => c.checked && !c.disabled);
    if (!chosen.length) { if (label && onAdded) onAdded(true); else msg.textContent = "Nothing selected."; return; }
    add.disabled = true; msg.replaceChildren();
    let allOk = true;
    for (const c of chosen) {
      const item = st.catalog.find((x) => x.url === c.value);
      const line = h("p", {}, `Downloading ${item.name}…`); msg.append(line);
      try { const r = await post("/lists", { name: item.name, url: item.url }); line.className = "ok-text"; line.textContent = `${item.name}: ${fmt(r.report.rules)} rules added.`; c.disabled = true; }
      catch (e) { allOk = false; line.className = "err"; line.textContent = `${item.name}: ${e.message}`; }
    }
    add.disabled = false;
    if (onAdded && (allOk || !label)) setTimeout(() => onAdded(allOk), 1200);
  } }, label || "Add selected");
  if (label) add.className = "next";
  const url = h("input", { type: "text", placeholder: "https://example.com/blocklist.txt", "aria-label": "List address", spellcheck: "false" });
  const name = h("input", { type: "text", placeholder: "Name (optional)", "aria-label": "List name" });
  async function addUrl(ev) {
    ev.preventDefault(); msg.replaceChildren(h("p", {}, "Downloading…"));
    try { const r = await post("/lists", { name: name.value, url: url.value }); msg.replaceChildren(h("p", { class: "ok-text" }, `${r.list.name}: ${fmt(r.report.rules)} rules added.`)); url.value = name.value = ""; if (onAdded) setTimeout(onAdded, 1500); }
    catch (e) { msg.replaceChildren(h("p", { class: "err" }, e.message)); }
  }
  return h("div", {},
    h("div", { class: "opts" }, shown), h("div", { class: "btn-row" }, add),
    h("p", { class: "eyebrow section-gap" }, "Or add a list by its address"),
    h("form", { class: "inline", onsubmit: addUrl }, url, name, h("button", { type: "submit", class: "quiet" }, "Add")),
    h("p", { class: "note" }, "Accepted formats: hosts files, plain domain lists and the common blocklist syntax (||example.com^). Only https:// addresses."),
    msg);
}

const bytes = (n) => { if (n == null) return "—"; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; let v = Number(n); while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; } return `${v.toFixed(v >= 100 || i === 0 ? 0 : 1)} ${u[i]}`; };
const rate = (bps) => { const b = bps * 8; return b >= 1e9 ? (b / 1e9).toFixed(2) + " Gbps" : b >= 1e6 ? (b / 1e6).toFixed(1) + " Mbps" : b >= 1e3 ? (b / 1e3).toFixed(0) + " kbps" : b.toFixed(0) + " bps"; };
/** replaceChildren that ignores null/false children (they would print as text). */
function rc(el, ...kids) { el.replaceChildren(...kids.flat().filter((k) => k != null && k !== false)); }
const SVGNS = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, String(v));
  for (const kid of kids.flat(Infinity)) if (kid) el.append(kid);
  return el;
}
/** Line chart; series = [{label, color, values: (number|null)[]}]. Gaps (null) break the line. */
function secLabel(n) { return n < 60 ? `${n} seconds` : n % 60 === 0 && n < 3600 ? `${n / 60} minute${n === 60 ? "" : "s"}` : n % 3600 === 0 ? `${n / 3600} hours` : `${n} seconds`; }
function lineChart(series, { unit = "ms", height = 150, label = "Chart" } = {}) {
  const W = 640, H = height, pad = { l: 38, r: 8, t: 8, b: 16 };
  const all = series.flatMap((s) => s.values).filter((v) => v != null);
  if (!all.length) return h("p", { class: "empty" }, "Collecting measurements…");
  const max = Math.max(1, ...all) * 1.15, n = Math.max(...series.map((s) => s.values.length));
  const x = (i) => pad.l + (n <= 1 ? 0 : (i * (W - pad.l - pad.r)) / (n - 1)), y = (v) => pad.t + (1 - v / max) * (H - pad.t - pad.b);
  const grid = [0, 0.5, 1].map((f) => svgEl("g", {}, svgEl("line", { x1: pad.l, x2: W - pad.r, y1: y(max * f), y2: y(max * f), stroke: "#1b2a3a", "stroke-width": 1 }),
    svgEl("text", { x: 2, y: y(max * f) + 3, fill: "#6b7f93", "font-size": 10 }, `${(max * f).toFixed(max < 10 ? 1 : 0)}${f === 1 ? " " + unit : ""}`)));
  const gid = "g" + Math.random().toString(36).slice(2, 8);
  const defs = svgEl("defs", {}, series.map((s, k) => svgEl("linearGradient", { id: `${gid}${k}`, x1: 0, y1: 0, x2: 0, y2: 1 },
    svgEl("stop", { offset: "0", "stop-color": s.color, "stop-opacity": ".32" }), svgEl("stop", { offset: "1", "stop-color": s.color, "stop-opacity": "0" }))));
  const lines = series.map((s, k) => {
    const segs = []; let cur = [];
    s.values.forEach((v, i) => { if (v == null) { if (cur.length) segs.push(cur); cur = []; } else cur.push([x(i), y(v)]); });
    if (cur.length) segs.push(cur);
    const fmtp = (p) => p.map(([px, py]) => `${px.toFixed(1)},${py.toFixed(1)}`).join(" ");
    return segs.map((p) => [
      series.length <= 2 && p.length > 1 ? svgEl("polygon", { points: `${fmtp(p)} ${p[p.length - 1][0].toFixed(1)},${H - pad.b} ${p[0][0].toFixed(1)},${H - pad.b}`, fill: `url(#${gid}${k})`, stroke: "none", class: "area" }) : null,
      svgEl("polyline", { points: fmtp(p), fill: "none", stroke: s.color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round", pathLength: 1, class: "trace" })]);
  });
  const legend = h("ul", { class: "legend" }, series.map((s) => { const last = [...s.values].reverse().find((v) => v != null); return h("li", {}, h("i", { class: "swatch", "data-c": s.color }), h("span", {}, s.label), h("b", {}, last == null ? "—" : `${last.toFixed(1)} ${unit}`)); }));
  legend.querySelectorAll(".swatch").forEach((e) => e.style.background = e.dataset.c);
  const cursor = svgEl("line", { y1: pad.t, y2: H - pad.b, stroke: "#8fb4d4", "stroke-width": 1, "stroke-dasharray": "3 3", class: "cursor" });
  const chart = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": label, preserveAspectRatio: "none" }, defs, grid, lines, cursor);
  const tip = h("div", { class: "tip", role: "status" });
  const box = h("div", { class: "chart inspect" }, chart, tip, legend);
  const show = (ev) => {
    const r = chart.getBoundingClientRect();
    if (!r.width) return;
    const px = ((ev.clientX - r.left) / r.width) * W;
    const i = Math.max(0, Math.min(n - 1, Math.round(((px - pad.l) / (W - pad.l - pad.r)) * (n - 1))));
    cursor.setAttribute("x1", x(i)); cursor.setAttribute("x2", x(i)); cursor.classList.add("on");
    tip.replaceChildren(...series.flatMap((s) => [h("span", { class: "tip-k" }, s.label), h("b", {}, s.values[i] == null ? "—" : `${s.values[i].toFixed(1)} ${unit}`)]));
    tip.classList.add("on");
    const br = box.getBoundingClientRect();
    const left = Math.max(4, Math.min(br.width - tip.offsetWidth - 4, ev.clientX - br.left - tip.offsetWidth / 2));
    tip.style.left = `${left}px`;
  };
  const hide = () => { cursor.classList.remove("on"); tip.classList.remove("on"); };
  chart.addEventListener("pointermove", show); chart.addEventListener("pointerdown", show);
  chart.addEventListener("pointerleave", hide); chart.addEventListener("pointercancel", hide);
  return box;
}
/** Stacked bars: items = [{a, b}] drawn as a (cyan) over b (grey). */
function stackBars(items, { height = 120, aLabel = "Allowed", bLabel = "Blocked", label = "Activity" } = {}) {
  const max = Math.max(1, ...items.map((i) => i.a + i.b));
  if (!items.length) return h("p", { class: "empty" }, "Collecting measurements…");
  return h("div", { class: "chart" },
    h("div", { class: "bars", role: "img", "aria-label": label }, items.map((i) => h("div", { class: "bar stack", title: `${aLabel} ${i.a}, ${bLabel} ${i.b}` },
      h("span", { class: "tx", pct: (i.b / max) * 100 }), h("span", { class: "rx", pct: (i.a / max) * 100 })))),
    h("ul", { class: "legend" }, h("li", {}, h("i", { class: "swatch cy-bg" }), h("span", {}, aLabel)), h("li", {}, h("i", { class: "swatch gr-bg" }), h("span", {}, bLabel))));
}
function ringGauge(value, label, color) {
  const r = 44, c = 2 * Math.PI * r, v = value == null ? 0 : Math.max(0, Math.min(100, value));
  return svgEl("svg", { viewBox: "0 0 110 110", class: "ring", role: "img", "aria-label": `${label}: ${value == null ? "no data" : value}` },
    svgEl("circle", { cx: 55, cy: 55, r, fill: "none", stroke: "#1b2a3a", "stroke-width": 9 }),
    svgEl("circle", { cx: 55, cy: 55, r, fill: "none", stroke: color, "stroke-width": 9, "stroke-linecap": "round", "stroke-dasharray": `${(c * v) / 100} ${c}`, transform: "rotate(-90 55 55)" }),
    svgEl("text", { x: 55, y: 62, "text-anchor": "middle", fill: "#e6edf5", "font-size": 26, "font-weight": 700 }, value == null ? "—" : String(Math.round(v))));
}

const NC_TITLE = { cgnat: "Your provider shares one public address between customers (CGNAT)", double_nat: "There are two NATs in a row (double NAT)", none_seen: "No sign of CGNAT", inconclusive: "Cannot tell from here: check your router's WAN address", unknown: "Not enough information to tell" };
const NC_TONE = { cgnat: "bad", double_nat: "warn", none_seen: "ok", unknown: "" };
const NC_NAT = { consistent: "Open-like (cone)", per_destination: "Strict (symmetric)", changes: "Shared address (changes per destination)", partial: "Partly measured", unknown: "Not measured" };
function netcheckPanel() {
  const out = h("div", { "aria-live": "polite" });
  const draw = (r) => {
    if (!r.verdict) { rc(out, h("p", { class: "empty" }, "Not checked yet. It runs by itself two minutes after start and every 6 hours, or press the button.")); return; }
    rc(out,
      h("div", { class: "ring-row" }, h("div", { class: "grade " + (NC_TONE[r.verdict] || "") }, r.verdict === "cgnat" ? "CGNAT" : r.verdict === "double_nat" ? "2×NAT" : r.verdict === "none_seen" ? "OK" : "?"),
        h("div", {}, h("b", {}, NC_TITLE[r.verdict]), h("p", { class: "small" }, `Checked ${ago(r.ran_unix)} from this server.`))),
      kv([["Public address seen", r.public_ip || "—"], ["NAT type", NC_NAT[r.nat_mapping.kind] || r.nat_mapping.kind], ["IPv6", r.ipv6.works ? "Works (" + r.ipv6.global_address + ")" : r.ipv6.global_address ? "Has an address but does not connect" : "Not available"]]),
      h("p", { class: "small" }, r.path.detail), h("p", { class: "small" }, r.nat_mapping.detail),
      r.path.hops.length ? h("p", { class: "small" }, "Path: " + r.path.hops.map((x) => x.address + (x.kind === "carrier_nat_range" ? " (carrier NAT range)" : x.kind === "private" ? " (private)" : "")).join(" → ")) : null,
      h("h3", {}, "What you can do"), h("ul", { class: "plain" }, r.advice.map((a) => h("li", {}, a))),
      h("p", { class: "note" }, r.limits));
  };
  const refresh = async () => { try { draw(await api("/netcheck")); } catch (e) { rc(out, h("p", { class: "err" }, e.message)); } };
  const run = h("button", { type: "button", onclick: async (ev) => {
    ev.target.disabled = true; ev.target.textContent = "Checking…";
    try { draw(await post("/netcheck")); } catch (e) { rc(out, h("p", { class: "err" }, e.message)); }
    ev.target.disabled = false; ev.target.textContent = "Check now";
  } }, "Check now");
  refresh();
  return card("Connection type", "Is your internet behind CGNAT or double NAT?", h("div", { class: "btn-row" }, run), out,
    h("p", { class: "note" }, "Sends two small STUN packets and traces the first hops. It only reads; AEROLITH cannot change your provider's NAT, so this tells you what to ask for or change."));
}

function bloatPanel() {
  const out = h("div", { "aria-live": "polite" });
  let timer = null;
  const gradeTone = (g) => (g === "A+" || g === "A" ? "ok" : g === "B" || g === "C" ? "warn" : g === "—" ? "" : "bad");
  const draw = (st) => {
    if (st.state === "running") {
      const names = { idle: "1/3 Measuring the ping with the line quiet", download: "2/3 Filling the download", upload: "3/3 Filling the upload" };
      rc(out, h("p", {}, names[st.stage] || "Testing…"), h("div", { class: "meter" }, h("span", { pct: Math.round(st.fraction * 100) })),
        h("p", { class: "note" }, (st.last_ping_ms != null ? `${st.last_ping_ms} ms` : "no answer") + (st.mbps != null ? ` · ${st.mbps.toFixed(1)} Mbps` : "")));
      timer = setTimeout(refresh, 700);
    } else if (st.state === "failed") {
      rc(out, h("p", { class: "err" }, st.error));
    } else if (st.state === "done") {
      const r = st.result, add = (a, l, m) => `${a == null ? "—" : "+" + a + " ms"} · ${l}% lost${m != null ? " · " + m + " Mbps" : ""}`;
      rc(out, 
        h("div", { class: "ring-row" }, h("div", { class: "grade " + gradeTone(r.grade) }, r.grade),
          h("div", {}, h("b", {}, r.grade === "—" ? "Could not grade this connection" : r.needs_fix ? (Math.max(r.down_added_ms || 0, r.up_added_ms || 0) >= 30 ? "The ping rises when the line is full" : "Some pings are lost when the line is full") : "The line holds up well when it is full"),
            h("p", { class: "small" }, `Measured ${ago(st.ran_unix)} from this server's internet connection.`))),
        kv([["Quiet", r.idle_ms == null ? "—" : r.idle_ms + " ms"], ["While downloading", add(r.down_added_ms, r.down_loss_percent, r.down_mbps)], ["While uploading", add(r.up_added_ms, r.up_loss_percent, r.up_mbps)]]),
        r.needs_fix ? h("p", { class: "note" }, `Fix it in your router, not here: turn on QoS / SQM (Smart Queue) and set it to about ${r.suggested_down_mbps ?? "?"} Mbps down and ${r.suggested_up_mbps ?? "?"} Mbps up (90% of what was measured). Run the test again afterwards: the grade should go up. AEROLITH does not change your router.`) : null);
    } else rc(out, h("p", { class: "empty" }, "Not run yet."));
  };
  const refresh = async () => { try { draw(await api("/bufferbloat")); } catch (e) { rc(out, h("p", { class: "err" }, e.message)); } };
  const run = h("button", { type: "button", onclick: async () => {
    if (!confirm("The test fills this server's internet connection for about 30 seconds, so everything on the network may feel slow meanwhile. Start it?")) return;
    try { await post("/bufferbloat"); } catch (e) { rc(out, h("p", { class: "err" }, e.message)); return; }
    refresh();
  } }, "Run bufferbloat test");
  refresh();
  return card("Bufferbloat", "Does your ping jump when the connection is busy?", h("div", { class: "btn-row" }, run), out,
    h("p", { class: "note" }, "Downloads and uploads test data to Cloudflare's speed-test servers while pinging Google and Quad9. It only measures; nothing is changed."));
}

/** Horizontal bars: items = [{label, value, note?, tone?}] sorted by the caller. */
function hbars(items, { empty = "Nothing to show yet." } = {}) {
  if (!items.length) return h("p", { class: "empty" }, empty);
  const max = Math.max(1, ...items.map((i) => i.value));
  return h("ul", { class: "hbars" }, items.map((i) => h("li", {}, h("span", { class: "hl" }, i.label), h("span", { class: "ht" }, h("i", { class: i.tone || "", pct2: Math.max(2, (i.value / max) * 100) })), h("b", {}, fmt(i.value)), i.note ? h("small", {}, i.note) : null)));
}
const POLICY_CATS = [["gaming", "Games and launchers"], ["streaming", "Streaming (music, TV)"], ["video", "Video sites"], ["social", "Social networks"], ["downloads", "Game and system downloads"]];
function policyDialog(dev, done) {
  const cur = new Set(dev.policy ? dev.policy.blocked : []);
  const boxes = POLICY_CATS.map(([id, label]) => [id, h("input", { type: "checkbox", checked: cur.has(id) || null }), label]);
  const dur = h("select", { "aria-label": "For how long" }, [[0, "Until I remove it"], [60, "1 hour"], [180, "3 hours"], [720, "12 hours"], [1440, "1 day"]].map(([v, t]) => h("option", { value: String(v) }, t)));
  const msg = h("p", { role: "status", class: "note" });
  const key = dev.mac || String(dev.ip);
  const sch = dev.policy && dev.policy.schedule;
  const useSch = h("input", { type: "checkbox", checked: sch ? true : null, "aria-label": "Only at certain times" });
  const hhmm = (m) => String(Math.floor(m / 60)).padStart(2, "0") + ":" + String(m % 60).padStart(2, "0");
  const from = h("input", { type: "time", value: sch ? hhmm(sch.from_min) : "22:00", "aria-label": "From" });
  const to = h("input", { type: "time", value: sch ? hhmm(sch.to_min) : "07:00", "aria-label": "Until" });
  const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
  const dayBoxes = DAYS.map((d, i) => h("label", { class: "optrow day" }, h("input", { type: "checkbox", checked: (sch ? sch.days.includes(i) : true) ? true : null }), h("span", {}, d)));
  const schBox = h("div", {}, h("div", { class: "btn-row" }, from, h("span", { class: "small" }, "to"), to), h("div", { class: "days" }, dayBoxes), h("p", { class: "small" }, "A window like 22:00 to 07:00 runs past midnight. Times are the server's local time."));
  schBox.hidden = !sch;
  useSch.addEventListener("change", () => { schBox.hidden = !useSch.checked; });
  const toMin = (v) => { const [a, b] = v.split(":").map(Number); return a * 60 + b; };
  const save = async (clear) => {
    const blocked = clear ? [] : boxes.filter(([, b]) => b.checked).map(([id]) => id);
    const schedule = !clear && useSch.checked ? { days: dayBoxes.map((l, i) => (l.querySelector("input").checked ? i : -1)).filter((i) => i >= 0), from_min: toMin(from.value), to_min: toMin(to.value) } : null;
    try { await api("/devices/policy", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ key, blocked, minutes: Number(dur.value) || null, schedule }) }); wrap.remove(); done(); }
    catch (e) { msg.className = "err"; msg.textContent = e.message; }
  };
  const wrap = h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": "Limits for " + (dev.name || dev.ip) },
    h("section", { class: "card" }, h("h2", {}, "Limits for " + (dev.name || String(dev.ip))),
      h("p", { class: "small" }, "Lookups of known services in the chosen categories are blocked for this device only. It works because the device uses AEROLITH as its DNS; apps with their own secure DNS can get around it."),
      h("div", { class: "btn-row" }, h("span", { class: "small" }, "Ready-made:"), ...[["bedtime", "Bedtime"], ["school", "School hours"], ["work", "Work focus"], ["guest", "Guest"]].map(([id, t]) => h("button", { class: "quiet small-btn", type: "button", title: "Replaces this device's limits", onclick: async () => { try { await post("/devices/preset", { key, preset: id }); wrap.remove(); done(); } catch (e) { msg.className = "err"; msg.textContent = e.message; } } }, t))),
      h("div", { class: "optlist" }, boxes.map(([, b, label]) => h("label", { class: "optrow" }, b, h("span", {}, label)))),
      h("label", { class: "optrow" }, h("input", { type: "checkbox", checked: dev.blocklists_off || null, onchange: async (ev) => { try { await api("/devices/filter", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ key, off: ev.target.checked }) }); msg.className = "ok-text"; msg.textContent = ev.target.checked ? "This device now skips the blocklists." : "Blocklists are back on for this device."; } catch (e) { msg.className = "err"; msg.textContent = e.message; } } }), h("span", {}, "Skip the blocklists for this device (its own limits still apply)")),
      h("div", { class: "btn-row" }, h("span", { class: "small" }, "For"), dur),
      h("label", { class: "optrow" }, useSch, h("span", {}, "Only at certain times")), schBox,
      h("div", { class: "btn-row" }, h("button", { type: "button", onclick: () => save(false) }, "Save"), dev.policy ? h("button", { class: "quiet", type: "button", onclick: () => save(true) }, "Remove limits") : null, h("button", { class: "quiet", type: "button", onclick: () => wrap.remove() }, "Cancel")),
      msg));
  document.body.append(wrap);
  wrap.querySelector("input")?.focus();
}

let pilotChoice = null;
function gatewayPilot(p, s, msg, load) {
  const active = p.pilot;
  const pick = (v) => { pilotChoice = v || null; load(p.interface, null, pilotChoice); };
  const devSel = h("select", { "aria-label": "Pilot device", onchange: () => pick(devSel.value) }, h("option", { value: "" }, "Loading devices…"));
  api("/devices").then((d) => {
    const opts = d.devices.filter((x) => x.mac && !x.is_router && x.category !== "this server" && String(x.ip).includes(".")).map((x) => h("option", { value: String(x.ip), selected: String(x.ip) === (active ? active.device_ip : null) || null }, `${x.name || "Unnamed device"} (${x.ip})`));
    devSel.replaceChildren(h("option", { value: "" }, "Choose a device…"), ...opts);
    const want = s.pilot_ip || pilotChoice;
    if (want) { if (![...devSel.options].some((o) => o.value === want)) devSel.append(h("option", { value: want }, `Typed address (${want})`)); devSel.value = want; }
  }).catch(() => {});
  const typed = h("input", { type: "text", inputmode: "decimal", placeholder: "or type its IP, e.g. 192.168.18.50", "aria-label": "Pilot device address", class: "short", value: pilotChoice || "" });
  typed.addEventListener("change", () => { const v = typed.value.trim(); if (v) pick(v); });
  const minutes = h("select", { "aria-label": "Duration" }, [[30, "30 minutes"], [60, "1 hour"], [180, "3 hours"]].map(([v, t]) => h("option", { value: String(v) }, t)));
  const counters = s.counters;
  const fmtN = (n) => Number(n).toLocaleString();
  return [
    active ? h("p", { class: "ok-text" }, `Pilot running for ${active.device_ip} until ${new Date(active.until_unix * 1000).toLocaleTimeString()}. It ends by itself.`) : null,
    active ? null : h("div", { class: "btn-row" }, h("span", { class: "small" }, "Device"), devSel, typed, h("span", { class: "small" }, "For"), minutes),
    !active && p.steps[2].commands.length ? [h("p", {}, "What will run (on this server only):"), h("pre", { class: "cmd" }, s.commands.join("\n")), h("details", {}, h("summary", {}, "Show the exact rules"), h("pre", { class: "cmd" }, s.script || ""))] : null,
    h("p", { class: "small" }, "Undo: " + s.undo),
    h("p", {}, h("b", {}, "On the pilot device")), h("ol", {}, s.device_steps.map((t) => h("li", { class: "small" }, t))),
    s.blockers.length && !active ? h("ul", { class: "checks" }, s.blockers.map((b) => check(null, "Not yet possible", b))) : null,
    counters ? h("p", {}, h("b", {}, "Traffic through this server from the pilot: "), `${fmtN(counters.packets_out)} packets out, ${fmtN(counters.packets_in)} packets in`, counters.packets_out + counters.packets_in === 0 ? " (nothing yet: set the device's gateway as above)" : "") : null,
    h("p", { class: "note" }, s.note),
    h("div", { class: "btn-row" },
      h("button", { type: "button", disabled: active ? true : null, onclick: async (ev) => {
        if (!devSel.value) { msg.className = "err"; msg.textContent = "Choose the pilot device first."; return; }
        if (!confirm(`Let ${devSel.value} use this server as its gateway for ${minutes.options[minutes.selectedIndex].text}?\n\nOnly that device is affected. It ends by itself and you can undo it at any time.`)) return;
        ev.target.disabled = true;
        try { await post("/gateway/pilot", { device_ip: devSel.value, wan: p.interface, minutes: Number(minutes.value) }); msg.className = "ok-text"; msg.textContent = "Pilot started. Now follow the steps on the device."; load(p.interface, null); }
        catch (e) { msg.className = "err"; msg.textContent = e.message; ev.target.disabled = false; }
      } }, "Start pilot"),
      h("button", { class: "quiet", type: "button", disabled: active ? null : true, onclick: async (ev) => {
        ev.target.disabled = true;
        try { await api("/gateway/pilot", { method: "DELETE" }); msg.className = "ok-text"; msg.textContent = "Pilot ended: rules removed and forwarding put back."; load(p.interface, null); }
        catch (e) { msg.className = "err"; msg.textContent = e.message; ev.target.disabled = false; }
      } }, "End pilot")),
  ];
}

function gatewayWizard(iface, mbps) {
  const box = h("div", { "aria-live": "polite" });
  const msg = h("p", { role: "status", class: "note" });
  const load = async (i, m, pl) => {
    try {
      const q = new URLSearchParams(); if (i) q.set("iface", i); if (m) q.set("mbps", String(m)); if (pl) q.set("pilot", pl);
      draw(await api("/gateway/plan" + (q.toString() ? "?" + q : "")));
    } catch (e) { rc(box, h("p", { class: "err" }, e.message)); }
  };
  const draw = (p) => {
    const sel = h("select", { "aria-label": "Interface", onchange: (ev) => load(ev.target.value, null) }, p.interfaces.map((n) => h("option", { value: n, selected: n === p.interface || null }, n)));
    const speed = h("input", { type: "number", min: "1", max: "10000", value: String(p.steps[1].mbps ?? ""), placeholder: "Mbps", "aria-label": "Upload speed in Mbps", class: "short" });
    speed.addEventListener("change", () => load(p.interface, Number(speed.value) || null));
    const cmds = (list) => h("pre", { class: "cmd" }, list.join("\n"));
    const step = (s, i) => h("li", { class: "wstep" },
      h("div", { class: "whead" }, h("b", {}, `${i + 1}. ${s.title}`), s.done ? h("span", { class: "tag ok" }, "Done") : h("span", { class: "tag" }, s.can_apply ? "Ready" : "Not applied")),
      h("p", { class: "small" }, s.why),
      s.id === "permission" ? [s.done ? null : h("p", {}, "You run this on the server (AEROLITH does not do it for you):"), s.done ? null : cmds(s.you_run), h("p", { class: "small" }, "Undo: " + s.undo)] : null,
      s.id === "cake" ? [
        h("div", { class: "btn-row" }, h("span", { class: "small" }, "Interface"), sel, h("span", { class: "small" }, "Upload speed (Mbps)"), speed),
        s.commands.length ? [h("p", {}, "Command that will run:"), cmds(s.commands)] : null,
        h("p", { class: "small" }, "Undo: " + s.undo),
        s.blockers.length ? h("ul", { class: "checks" }, s.blockers.map((b) => check(null, "Not yet possible", b))) : null,
        h("p", { class: "note" }, s.note),
        h("div", { class: "btn-row" },
          h("button", { type: "button", disabled: s.can_apply ? null : true, onclick: async (ev) => {
            if (!confirm(`Apply the smart queue on ${p.interface} at ${speed.value} Mbps?\n\nIt is undone automatically if the connection stops working, and you can undo it at any time.`)) return;
            ev.target.disabled = true;
            try { await post("/gateway/apply", { iface: p.interface, mbps: Number(speed.value) }); msg.className = "ok-text"; msg.textContent = "Applied and checked: the connection still works."; load(p.interface, null); }
            catch (e) { msg.className = "err"; msg.textContent = e.message; ev.target.disabled = false; }
          } }, "Apply"),
          h("button", { class: "quiet", type: "button", disabled: p.shaping_active ? null : true, onclick: async (ev) => {
            ev.target.disabled = true;
            try { await post("/gateway/undo", { iface: p.interface }); msg.className = "ok-text"; msg.textContent = "Undone: the previous queue is back."; load(p.interface, null); }
            catch (e) { msg.className = "err"; msg.textContent = e.message; ev.target.disabled = false; }
          } }, "Undo"))] : null,
      s.id === "gateway" ? gatewayPilot(p, s, msg, load) : null);
    rc(box, h("p", { class: "small" }, `Queue on ${p.interface} now: ${p.current_queue || "unknown"}`), h("ol", { class: "wsteps" }, p.steps.map(step)), msg);
  };
  load(iface, mbps, pilotChoice);
  return box;
}

const protoTag = (p) => (p === "dot" ? h("span", { class: "tag ok gap" }, "Encrypted · TLS") : p === "doh" ? h("span", { class: "tag ok gap" }, "Encrypted · HTTPS") : h("span", { class: "tag gap" }, "Plain"));
function bars(samples, max) {
  return h("div", { class: "bars", role: "img", "aria-label": "Traffic over the last minutes" },
    samples.map((x) => h("div", { class: "bar" }, h("span", { class: "rx", pct: (x.rx_bps / max) * 100, title: `↓ ${rate(x.rx_bps)}` }), h("span", { class: "tx", pct: (x.tx_bps / max) * 100, title: `↑ ${rate(x.tx_bps)}` }))));
}

async function threatPanel() {
  const t = await api("/threat-protection");
  const msg = h("p", { class: "note", role: "status" });
  const go = async (ev) => {
    ev.target.disabled = true; msg.className = "note"; msg.textContent = "Downloading the lists… this can take a minute.";
    try { const r = await post("/threat-protection", {}); const bad = r.results.filter((x) => x.result === "failed"); msg.className = bad.length ? "err" : "ok-text"; msg.textContent = bad.length ? bad.map((x) => `${x.name}: ${x.error}`).join("; ") : "Threat protection is on."; setTimeout(() => render(true), 1200); }
    catch (e) { msg.className = "err"; msg.textContent = e.message; ev.target.disabled = false; }
  };
  return card("Threat protection", "Block phishing, scams, malware and abused domains with one switch",
    h("ul", { class: "plain" }, t.lists.map((l) => h("li", {}, h("span", { class: "tag gap " + (l.on ? "ok" : "") }, l.on ? "On" : "Off"), h("b", {}, l.name), " — " + l.description))),
    t.all_on ? h("p", { class: "ok-text" }, "All the lists are on.") : h("div", { class: "btn-row" }, h("button", { type: "button", onclick: go }, t.on ? "Turn on the rest" : "Turn on threat protection")),
    h("p", { class: "note" }, "Lists are public and updated automatically. A blocked site shows as blocked in the query log, and you can allow it with a rule if a list gets it wrong."), msg);
}

async function syncPanel() {
  const s = await api("/sync");
  const msg = h("p", { class: "note", role: "status" });
  const url = h("input", { type: "text", value: s.following ? s.following.primary_url : "", placeholder: "https://192.168.1.10:8053", "aria-label": "Main server address", autocomplete: "off" });
  const tok = h("input", { type: "password", placeholder: s.following && s.following.token_saved ? "(saved; type to replace)" : "Read-only API token from the main server", "aria-label": "API token", autocomplete: "off" });
  const every = h("select", { "aria-label": "How often" }, [[5, "5 minutes"], [15, "15 minutes"], [60, "1 hour"]].map(([v, t]) => h("option", { value: String(v) }, "Every " + t)));
  every.value = String(s.following ? s.following.every_min : 15);
  const call = async (fn, ok) => { try { const r = await fn(); msg.className = "ok-text"; msg.textContent = ok(r); setTimeout(() => render(true), 1000); } catch (e) { msg.className = "err"; msg.textContent = e.message; } };
  const save = (ev) => { ev.preventDefault(); call(() => api("/sync", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ primary_url: url.value, token: tok.value || null, every_min: Number(every.value) }) }), () => "Saved. Use “Sync now” to copy the settings."); };
  return card("Two servers, same rules", "Follow another AEROLITH server so you set things once",
    s.following ? h("p", {}, "This server copies the settings of ", h("b", {}, s.following.primary_url), s.last_ok_unix ? `. Last successful sync ${ago(s.last_ok_unix)}${s.last_change_unix ? `, last change ${ago(s.last_change_unix)}` : ""}.` : ". It has not synced yet.") : h("p", { class: "empty" }, "This server is standalone."),
    s.last_error ? h("p", { class: "err" }, s.last_error) : null,
    h("form", { class: "stack", onsubmit: save },
      h("label", {}, "Main server (private address)", url), h("label", {}, "Read-only token", tok), h("label", {}, "Check", every),
      h("div", { class: "btn-row" }, h("button", { type: "submit" }, "Follow this server"),
        s.following ? h("button", { type: "button", class: "quiet", onclick: () => call(() => post("/sync/now", {}), (r) => (r.changed ? "Settings copied." : "Already up to date.")) }, "Sync now") : null,
        s.following ? h("button", { type: "button", class: "quiet", onclick: () => call(() => api("/sync", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ off: true }) }), () => "Stopped following.") }, "Stop following") : null)),
    h("p", { class: "note" }, "Shared: " + s.shares + ". Never shared: " + s.never_shared + ". Create the token on the main server (Settings → Account and security → API tokens, read-only). While following, local changes to shared settings are replaced at the next sync."), msg);
}

async function quarantinePanel(devices) {
  const q = await api("/quarantine");
  const msg = h("p", { class: "note", role: "status" });
  const run = async (fn, ok) => { try { await fn(); msg.className = "ok-text"; msg.textContent = ok; setTimeout(() => render(true), 900); } catch (e) { msg.className = "err"; msg.textContent = e.message; } };
  const nameOf = (x) => x.name || (devices.find((d) => d.mac === x.mac || String(d.ip) === x.mac) || {}).name || x.maker || "Unnamed device";
  const rows = q.devices.map((x) => h("tr", {}, h("td", {}, h("b", {}, nameOf(x)), h("div", { class: "small" }, [x.mac, x.ip, x.maker].filter(Boolean).join(" · "))),
    h("td", { class: "r actions" }, h("button", { class: "quiet small-btn", type: "button", onclick: () => run(() => post("/quarantine/" + encodeURIComponent(x.mac) + "/approve", {}), "Device approved.") }, "Approve"))));
  const pick = h("select", { "aria-label": "Device to put in quarantine" }, h("option", { value: "" }, "Choose a device…"),
    ...devices.filter((d) => !d.is_router && d.category !== "this server" && !q.devices.some((x) => x.mac === d.mac)).map((d) => h("option", { value: d.mac || String(d.ip) }, `${d.name || "Unnamed device"} (${d.ip})`)));
  pick.onchange = () => { if (pick.value) run(() => post("/quarantine/" + encodeURIComponent(pick.value) + "/add", {}), "Device placed in quarantine."); };
  return card("Quarantine for new devices", "A new device cannot look up names until you approve it",
    h("label", { class: "chk" }, h("input", { type: "checkbox", checked: q.enabled || null, onchange: (ev) => run(() => api("/quarantine/enabled", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enabled: ev.target.checked }) }), ev.target.checked ? "New devices will wait for your approval." : "New devices will no longer wait.") }), "Hold new devices until I approve them"),
    q.devices.length ? h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, rows))) : h("p", { class: "empty" }, "No devices are waiting for approval."),
    h("div", { class: "btn-row" }, pick, q.devices.length > 1 ? h("button", { class: "quiet", type: "button", onclick: () => run(() => post("/quarantine/approve-all", {}), "All devices approved.") }, "Approve all") : null),
    h("p", { class: "note" }, q.note), msg);
}

async function groupsPanel(devices) {
  const g = await api("/groups");
  const msg = h("p", { class: "note", role: "status" });
  const J = { "Content-Type": "application/json" };
  const run = async (fn, ok) => { try { await fn(); msg.className = "ok-text"; msg.textContent = ok; setTimeout(() => render(true), 900); } catch (e) { msg.className = "err"; msg.textContent = e.message; } };
  const nameOf = (k) => { const x = devices.find((d) => d.key === k || String(d.ip) === k); return x && x.name ? x.name : k; };
  const enc = (n) => encodeURIComponent(n);
  const rows = g.groups.map((x) => {
    const preset = h("select", { "aria-label": "Profile" }, h("option", { value: "" }, "Profile…"), ...[["bedtime", "Bedtime"], ["school", "School hours"], ["work", "Work focus"], ["guest", "Guest"], ["none", "No limits"]].map(([v, t]) => h("option", { value: v }, t)));
    preset.onchange = () => { if (preset.value) run(() => post("/groups/" + enc(x.name) + "/preset", { preset: preset.value }), "Profile applied to the group."); };
    return h("tr", {}, h("td", {}, h("b", {}, x.name), h("div", { class: "small" }, x.members.length ? x.members.map(nameOf).join(", ") : "No devices")),
      h("td", { class: "r actions" }, preset,
        h("button", { class: "quiet small-btn", type: "button", onclick: () => run(() => post("/groups/" + enc(x.name) + "/pause", { minutes: 60 }), "Group paused for 1 hour.") }, "Pause 1 h"),
        h("button", { class: "quiet small-btn", type: "button", onclick: () => run(() => post("/groups/" + enc(x.name) + "/resume", {}), "Group resumed.") }, "Resume"),
        h("button", { class: "quiet small-btn", type: "button", onclick: () => { if (confirm("Delete this group? The devices are not changed.")) run(() => api("/groups/" + enc(x.name), { method: "DELETE" }), "Group deleted."); } }, "Delete")));
  });
  const name = h("input", { type: "text", maxlength: 40, placeholder: "Group name, e.g. Kids", "aria-label": "Group name" });
  const real = devices.filter((x) => !x.is_router && x.category !== "this server");
  const boxes = real.map((x) => ({ k: x.mac || String(x.ip), el: h("input", { type: "checkbox" }), t: `${x.name || "Unnamed device"} (${x.ip})` }));
  const add = (ev) => { ev.preventDefault(); run(() => api("/groups", { method: "PUT", headers: J, body: JSON.stringify({ name: name.value, members: boxes.filter((b) => b.el.checked).map((b) => b.k) }) }), "Group saved."); };
  return card("Device groups", "Act on several devices at once",
    g.groups.length ? h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, rows))) : h("p", { class: "empty" }, "No groups yet."),
    h("form", { class: "stack", onsubmit: add }, h("h3", {}, "New group"), h("label", {}, "Name", name),
      h("fieldset", { class: "optrow" }, h("legend", {}, "Devices"), ...boxes.map((b) => h("label", { class: "chk" }, b.el, b.t))),
      h("div", { class: "btn-row" }, h("button", { type: "submit" }, "Save group"))),
    h("p", { class: "note" }, g.note), msg);
}

async function autoProfilesPanel(devices) {
  const a = await api("/auto-profiles");
  const grp = await api("/groups").catch(() => ({ groups: [] }));
  const msg = h("p", { class: "note", role: "status" });
  const CATS = { gaming: "gaming", streaming: "streaming", video: "videos", social: "social and messaging", downloads: "downloads and updates" };
  const save = async (profiles) => {
    try { await api("/auto-profiles", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ profiles }) }); render(true); }
    catch (e) { msg.className = "err"; msg.textContent = e.message; }
  };
  const who = (p) => p.devices.length ? p.devices.map((k) => { if (k.startsWith("group:")) return tr("Group") + " " + k.slice(6); const x = devices.find((d) => d.key === k || String(d.ip) === k); return x && x.name ? x.name : k; }).join(", ") : "any device";
  const describe = (p) => `When ${who(p)} is doing ${CATS[p.when] || p.when}: block ${p.block.map((c) => CATS[c] || c).join(", ")} on ${p.target === "same_device" ? "that same device" : "the other devices"}, and for ${p.hold_min} min after the activity is no longer detected.`;
  const activeRows = a.active.map((r) => h("li", {}, h("b", {}, r.name), " is on: blocking ", r.blocking.map((c) => CATS[c] || c).join(", "), ` on ${r.targets} device${r.targets === 1 ? "" : "s"}. It ends in about ${Math.max(0, Math.round((r.ends_unix - a.now_unix) / 60))} min if the activity does not come back.`));
  const rows = a.profiles.map((p, i) => h("tr", {},
    h("td", {}, h("b", {}, p.name), h("div", { class: "small" }, describe(p))),
    h("td", { class: "r actions" },
      h("label", { class: "chk" }, h("input", { type: "checkbox", checked: p.enabled || null, onchange: (ev) => { const next = a.profiles.map((q, j) => (j === i ? { ...q, enabled: ev.target.checked } : q)); save(next); } }), "On"),
      h("button", { class: "quiet small-btn", type: "button", onclick: () => save(a.profiles.filter((_, j) => j !== i)) }, "Remove"))));
  const tpl = a.templates.map((t) => h("button", { class: "quiet", type: "button", title: t.text, onclick: () => save([...a.profiles.filter((p) => p.name !== t.profile.name), t.profile]) }, t.title));
  const f = {
    name: h("input", { type: "text", maxlength: 60, placeholder: "Profile name", "aria-label": "Profile name" }),
    when: h("select", { "aria-label": "Activity that starts it" }, ...Object.entries(CATS).map(([k, v]) => h("option", { value: k }, v))),
    dev: h("select", { "aria-label": "Device" }, h("option", { value: "" }, "Any device"), ...grp.groups.map((g) => h("option", { value: "group:" + g.name }, tr("Group") + ": " + g.name)), ...devices.filter((x) => !x.is_router && x.category !== "this server").map((x) => h("option", { value: x.key }, `${x.name || "Unnamed device"} (${x.ip})`))),
    target: h("select", { "aria-label": "Where it applies" }, h("option", { value: "other_devices" }, "the other devices"), h("option", { value: "same_device" }, "that same device")),
    hold: h("input", { type: "number", min: 1, max: 240, value: 15, "aria-label": "Minutes to keep it" }),
  };
  const boxes = Object.entries(CATS).map(([k, v]) => ({ k, el: h("input", { type: "checkbox", value: k }), v }));
  const add = (ev) => {
    ev.preventDefault();
    const p = { name: f.name.value.trim(), enabled: true, when: f.when.value, devices: f.dev.value ? [f.dev.value] : [], block: boxes.filter((b) => b.el.checked).map((b) => b.k), target: f.target.value, hold_min: Number(f.hold.value) || 0 };
    save([...a.profiles, p]);
  };
  return card("Automatic profiles", "Change what is blocked while a device is gaming, streaming or downloading",
    h("p", { class: "note" }, `Activity is inferred from DNS lookups of known services in the last ${a.window_min} minutes (at least ${a.min_lookups}). It cannot see traffic, apps that keep their answers or use their own secure DNS may look quieter than they are, and blocking only stops new lookups — connections already open continue.`),
    a.active.length ? h("ul", { class: "plain" }, activeRows) : h("p", { class: "empty" }, "No profile is active right now."),
    a.profiles.length ? h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, rows))) : h("p", { class: "empty" }, "No automatic profiles yet. Add one from a template or build your own."),
    h("div", { class: "btn-row" }, tpl),
    h("form", { class: "stack", onsubmit: add },
      h("h3", {}, "New profile"),
      h("label", {}, "Name", f.name),
      h("label", {}, "When", f.dev, " is doing ", f.when),
      h("fieldset", { class: "optrow" }, h("legend", {}, "Block"), ...boxes.map((b) => h("label", { class: "chk" }, b.el, b.v))),
      h("label", {}, "On", f.target),
      h("label", {}, "Keep it on (minutes after the activity is no longer detected)", f.hold),
      h("div", { class: "btn-row" }, h("button", { type: "submit" }, "Add profile"))),
    msg);
}

async function alertsPanel() {
  const a = await api("/alerts");
  const NAMES = { dns_down: "DNS stops working", weekly_report: "Every Monday morning: a summary of the week", dns_recovered: "DNS works again", list_failed: "A blocklist fails to update", new_device: "A new device joins", anomaly: "A device acts unusually", backup_failed: "The daily backup fails", speed_low: "The internet is much slower than usual", service_down: "A popular service stops answering", router_down: "A router or switch stops answering", smart_device_new: "A new smart-home device appears" };
  const msg = h("p", { class: "note", role: "status" });
  const token = h("input", { type: "password", placeholder: a.telegram.configured ? "(saved; type to replace)" : "Bot token from @BotFather", autocomplete: "off", "aria-label": "Telegram bot token" });
  const chat = h("input", { type: "text", value: a.telegram.chat || "", placeholder: "Chat id", "aria-label": "Telegram chat id" });
  const hook = h("input", { type: "text", placeholder: "https://… (optional)", value: "", "aria-label": "Webhook address" });
  const ntfy = h("input", { type: "text", value: a.ntfy.url || "", placeholder: "https://ntfy.sh/your-topic (optional)", "aria-label": "ntfy topic address" });
  const haUrl = h("input", { type: "text", value: a.home_assistant.url || "", placeholder: "http://192.168.1.10:8123 (optional)", "aria-label": "Home Assistant address" });
  const haTok = h("input", { type: "password", placeholder: a.home_assistant.configured ? "(saved; type to replace)" : "Long-lived access token", autocomplete: "off", "aria-label": "Home Assistant access token" });
  const haSvc = h("input", { type: "text", value: a.home_assistant.service ? "notify." + a.home_assistant.service : "", placeholder: "notify.mobile_app_your_phone (optional)", "aria-label": "Home Assistant notify service" });
  const boxes = a.available_events.map((e) => { const c = h("input", { type: "checkbox", value: e }); c.checked = a.events.includes(e); return c; });
  const save = async (ev) => {
    ev.preventDefault();
    const body = { telegram_chat: chat.value, events: boxes.filter((b) => b.checked).map((b) => b.value), ntfy_url: ntfy.value, ha_url: haUrl.value, ha_service: haSvc.value };
    if (token.value) body.telegram_token = token.value;
    if (haTok.value) body.ha_token = haTok.value;
    if (hook.value) body.webhook_url = hook.value;
    try { await api("/alerts", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); msg.className = "ok-text"; msg.textContent = "Saved."; token.value = ""; haTok.value = ""; }
    catch (e) { msg.className = "err"; msg.textContent = e.message; }
  };
  const test = async () => {
    msg.className = "note"; msg.textContent = "Sending…";
    try { const r = await post("/alerts/test", {}); msg.className = r.results.every((x) => x.ok) && r.results.length ? "ok-text" : "err"; msg.textContent = r.error || r.results.map((x) => `${x.channel}: ${x.ok ? "sent" : x.error}`).join("; "); }
    catch (e) { msg.className = "err"; msg.textContent = e.message; }
  };
  return card("Alerts", "Get told when something needs you",
    h("form", { class: "stack", onsubmit: save },
      h("label", {}, "Telegram bot token", token), h("label", {}, "Telegram chat id", chat),
      h("label", {}, "Webhook " + (a.webhook.host ? `(now: ${a.webhook.host})` : ""), hook),
      h("label", {}, "ntfy topic (phone push without an account)", ntfy),
      h("label", {}, "Home Assistant address", haUrl), h("label", {}, "Home Assistant access token", haTok), h("label", {}, "Home Assistant notification service", haSvc),
      h("fieldset", { class: "optrow" }, h("legend", {}, "Tell me when"), ...a.available_events.map((e, i) => h("label", { class: "chk" }, boxes[i], NAMES[e] || e))),
      h("div", { class: "btn-row" }, h("button", { type: "submit" }, "Save"), h("button", { type: "button", class: "quiet", onclick: test }, "Send a test"))),
    msg, h("p", { class: "note" }, "The token is stored on this server and never shown again. Webhooks must use https (plain http only to an address on your own network)."),
    h("p", { class: "note" }, "Home Assistant: create a long-lived access token in your profile. Every alert is sent as the event aerolith_alert (use it as an automation trigger); if you also give a notification service, it is sent as a notification too. This has been tested against a simulated Home Assistant, not a real one."),
    a.recent.length ? h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, a.recent.slice(0, 8).map((x) => h("tr", {}, h("td", {}, new Date(x.ts * 1000).toLocaleString()), h("td", {}, h("b", {}, x.title)), h("td", { class: "small" }, x.text)))))) : null);
}

async function protectPanel() {
  const p = await api("/settings/protection");
  const msg = h("p", { class: "note", role: "status" });
  const save = async (body, ok) => { try { await api("/settings/protection", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); msg.className = "ok-text"; msg.textContent = ok; } catch (e) { msg.className = "err"; msg.textContent = e.message; } };
  const mode = h("select", { "aria-label": "How blocked names are answered" }, h("option", { value: "null_ip" }, "With 0.0.0.0 (recommended: apps give up fast)"), h("option", { value: "nxdomain" }, "As “does not exist” (NXDOMAIN)"));
  mode.value = p.block_mode;
  mode.addEventListener("change", () => save({ block_mode: mode.value }, "Saved."));
  const rate = h("select", { "aria-label": "Most queries per second from one device" }, [[0, "No limit"], [200, "200 a second"], [500, "500 a second"], [1000, "1,000 a second (default)"], [2000, "2,000 a second"]].map(([v, t]) => h("option", { value: String(v) }, t)));
  rate.value = String(p.rate_limit_qps);
  rate.addEventListener("change", () => save({ rate_limit_qps: Number(rate.value) }, "Saved."));
  return card("Protection options", "How blocking answers, and a guard against a misbehaving device",
    h("dl", { class: "kv" }, h("dt", {}, "Blocked names"), h("dd", {}, mode), h("dt", {}, "Limit per device"), h("dd", {}, rate), h("dt", {}, "Browser secure-DNS check"), h("dd", {}, h("label", { class: "chk" }, h("input", { type: "checkbox", checked: p.secure_dns_check || null, onchange: (ev) => save({ secure_dns_check: ev.target.checked }, "Saved.") }), "Tell Firefox to keep using this network's DNS"))),
    p.rate_limited ? h("p", { class: "note" }, `${fmt(p.rate_limited)} queries have been dropped by this limit since the service started.`) : null, msg);
}

async function accountPanel() {
  const [tf, tk, vw] = await Promise.all([api("/auth/2fa"), api("/tokens"), api("/auth/viewer").catch(() => ({ set: false }))]);
  const msg = h("p", { class: "note", role: "status" });
  const say = (t, bad) => { msg.className = bad ? "err" : "ok-text"; msg.textContent = t; };
  // password
  const cur = h("input", { type: "password", autocomplete: "current-password", "aria-label": "Current password", placeholder: "Current password" });
  const nw = h("input", { type: "password", autocomplete: "new-password", "aria-label": "New password", placeholder: "New password (10 or more characters)" });
  const pwForm = h("form", { class: "inline", onsubmit: async (ev) => { ev.preventDefault(); try { await post("/auth/password", { current: cur.value, new: nw.value }); cur.value = nw.value = ""; say("Password changed. Other sessions were signed out."); } catch (e) { say(e.message, true); } } }, cur, nw, h("button", { type: "submit" }, "Change password"));
  // two-step
  const tfBox = h("div", {});
  const drawTf = (enabled) => {
    if (enabled) {
      const pw = h("input", { type: "password", "aria-label": "Password to turn it off", placeholder: "Password" });
      rc(tfBox, h("p", {}, h("span", { class: "tag ok" }, "On"), " A code from your authenticator app is asked at every login."),
        h("form", { class: "inline", onsubmit: async (ev) => { ev.preventDefault(); try { await post("/auth/2fa/disable", { password: pw.value }); say("Two-step login is off."); drawTf(false); } catch (e) { say(e.message, true); } } }, pw, h("button", { type: "submit", class: "quiet danger" }, "Turn off")));
    } else {
      rc(tfBox, h("p", {}, "Ask for a 6-digit code from an app such as Google Authenticator, Aegis or 1Password at login."),
        h("button", { type: "button", onclick: async () => {
          try {
            const r = await post("/auth/2fa/begin");
            const q = await post("/qr", { text: r.uri });
            const code = h("input", { type: "text", inputmode: "numeric", maxlength: "7", "aria-label": "Code from the app", placeholder: "123456" });
            rc(tfBox, h("p", {}, "Scan this with your authenticator app, or type the key by hand:"),
              h("img", { class: "qr", alt: "QR code to add AEROLITH to your authenticator app", width: "180", height: "180", src: "data:image/svg+xml;utf8," + encodeURIComponent(q.svg) }),
              h("pre", { class: "cmd" }, r.secret),
              h("form", { class: "inline", onsubmit: async (ev) => { ev.preventDefault(); try { await post("/auth/2fa/enable", { code: code.value }); say("Two-step login is on."); drawTf(true); } catch (e) { say(e.message, true); } } }, code, h("button", { type: "submit" }, "Confirm and turn on")),
              h("p", { class: "note" }, "Keep the key somewhere safe. If you lose the phone, setting a new password from the server's command line (aerolithd set-admin-password) also turns two-step login off."));
          } catch (e) { say(e.message, true); }
        } }, "Set up two-step login"));
    }
  };
  drawTf(tf.enabled);
  // read-only login
  const vwBox = h("div", {});
  const drawVw = (isSet) => {
    const pw = h("input", { type: "password", autocomplete: "new-password", placeholder: "Password for the read-only login (10 or more characters)", "aria-label": "Password for the read-only login" });
    rc(vwBox,
      h("p", { class: "small" }, isSet ? "A read-only login exists. Whoever uses it can look at the status pages but cannot change anything, see the query log, tokens, alerts, backups or router details." : "No read-only login yet."),
      h("form", { class: "inline", onsubmit: async (ev) => { ev.preventDefault(); try { await post("/auth/viewer", { password: pw.value }); pw.value = ""; say("Read-only login saved. Anyone signed in with the old one is signed out."); drawVw(true); } catch (e) { say(e.message, true); } } }, pw, h("button", { type: "submit" }, isSet ? "Change its password" : "Create read-only login")),
      isSet ? h("button", { class: "quiet small-btn", type: "button", onclick: async () => { try { await api("/auth/viewer", { method: "DELETE" }); say("Read-only login removed."); drawVw(false); } catch (e) { say(e.message, true); } } }, "Remove it") : null);
  };
  drawVw(vw.set);
  // tokens
  const tokBox = h("div", {});
  const drawTok = (list, fresh) => {
    const name = h("input", { type: "text", placeholder: "Name, e.g. Home Assistant", "aria-label": "Token name", maxlength: "60" });
    const scope = h("select", { "aria-label": "What it may do" }, h("option", { value: "read" }, "Read only"), h("option", { value: "admin" }, "Full access"));
    rc(tokBox,
      fresh ? h("div", { class: "callout" }, h("b", {}, "Copy this token now, it is not shown again:"), h("pre", { class: "cmd" }, fresh)) : null,
      list.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Name", "Access", "Created", "Last used", ""].map((t) => h("th", {}, t)))),
        h("tbody", {}, list.map((t) => h("tr", {}, h("td", {}, h("b", {}, t.name)), h("td", {}, t.scope === "read" ? "Read only" : "Full access"), h("td", {}, ago(t.created_unix)), h("td", {}, t.last_used_unix ? ago(t.last_used_unix) : "never"),
          h("td", { class: "r" }, h("button", { class: "quiet small-btn danger", type: "button", onclick: async () => { if (!confirm(`Revoke “${t.name}”?`)) return; try { await api("/tokens/" + t.id, { method: "DELETE" }); drawTok((await api("/tokens")).tokens); } catch (e) { say(e.message, true); } } }, "Revoke"))))))) : h("p", { class: "empty" }, "No tokens."),
      h("form", { class: "inline", onsubmit: async (ev) => { ev.preventDefault(); try { const r = await post("/tokens", { name: name.value, scope: scope.value }); drawTok((await api("/tokens")).tokens, r.token); } catch (e) { say(e.message, true); } } }, name, scope, h("button", { type: "submit" }, "Create token")));
  };
  drawTok(tk.tokens);
  return card("Account and security", "Your password, two-step login and access for other programs",
    h("h3", {}, "Password"), pwForm,
    h("h3", {}, "Two-step login"), tfBox,
    h("h3", {}, "Read-only login"), vwBox,
    h("h3", {}, "API tokens"), h("p", { class: "small" }, "For scripts, Home Assistant or monitoring. Send it as “Authorization: Bearer …”. Read-only tokens can only look."), tokBox, msg);
}

async function phoneAppPanel() {
  const a = await api("/app/android");
  if (!a.available) {
    return card("Phone app (Android)", "Manage the network from your phone", h("p", { class: a.error ? "err" : "note" }, a.error || a.message));
  }
  const kb = a.size ? ` (${(a.size / 1024).toFixed(0)} KB)` : "";
  return card("Phone app (Android)", "Manage the network from your phone",
    h("p", {}, `AEROLITH for Android ${a.version}${kb}. Open this page on the phone and tap Download, then allow installing from this browser. Needs Android 10 or newer and this server on ${a.server_version} or newer.`),
    h("p", {}, h("a", { class: "btn", href: "/api/v1/app/android/apk", download: a.file }, "Download the app")),
    a.sha256 ? h("p", { class: "note" }, "SHA-256: ", h("code", {}, a.sha256)) : h("p", { class: "note" }, "The release has no checksum for this file."),
    h("p", { class: "note" }, "The server downloads the app from the project's GitHub release, checks it against the published SHA-256 and only then serves it. Steps to connect it: docs/ANDROID.md."));
}

async function dbBackupsPanel() {
  const b = await api("/backups");
  const msg = h("p", { class: "note", role: "status" });
  const run = async (fn, ok) => { try { await fn(); msg.className = "ok-text"; msg.textContent = ok; setTimeout(() => render(true), 900); } catch (e) { msg.className = "err"; msg.textContent = e.message; } };
  const pass = h("input", { type: "password", autocomplete: "new-password", placeholder: "Passphrase for the encrypted copy (10 or more characters)", "aria-label": "Passphrase for the encrypted copy" });
  const download = async (name) => {
    try {
      const r = await fetch("/api/v1/backups/" + encodeURIComponent(name) + "/export", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ passphrase: pass.value }), credentials: "same-origin" });
      if (!r.ok) { const j = await r.json().catch(() => ({})); throw new Error(j.error || "The copy could not be made."); }
      const a = h("a", { href: URL.createObjectURL(await r.blob()), download: `aerolith-${name}.enc` });
      document.body.appendChild(a); a.click(); a.remove();
      msg.className = "ok-text"; msg.textContent = "Encrypted copy downloaded. Keep the passphrase: without it the file cannot be opened.";
    } catch (e) { msg.className = "err"; msg.textContent = e.message; }
  };
  const rows = b.backups.map((x) => h("tr", {}, h("td", {}, h("b", {}, x.name), h("div", { class: "small" }, `${x.kind === "auto" ? tr("automatic") : tr("by hand")} · ${new Date(x.ts * 1000).toLocaleString()} · ${bytes(x.bytes)}`)),
    h("td", { class: "r actions" },
      h("button", { class: "quiet small-btn", type: "button", onclick: () => download(x.name) }, "Download encrypted copy"),
      h("button", { class: "quiet small-btn", type: "button", onclick: () => { if (confirm("Restore this backup? The service restarts and what is there now is kept as another backup.")) run(() => post("/backups/" + encodeURIComponent(x.name) + "/restore", {}), "Restoring: the service is restarting…"); } }, "Restore"),
      h("button", { class: "quiet small-btn", type: "button", onclick: () => { if (confirm("Delete this backup?")) run(() => api("/backups/" + encodeURIComponent(x.name), { method: "DELETE" }), "Backup deleted."); } }, "Delete"))));
  return card("Backups of the database", "Made every day and kept on this server; make one by hand or keep a copy elsewhere",
    b.backups.length ? h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, rows))) : h("p", { class: "empty" }, "No backups yet."),
    h("div", { class: "btn-row" }, h("button", { type: "button", onclick: () => run(() => post("/backups", {}), "Backup made.") }, "Make a backup now")),
    h("label", {}, "Encrypted copy for another place", pass),
    h("p", { class: "note" }, "A copy made here is not protected if someone takes this server. To keep one elsewhere, type a passphrase and press “Download encrypted copy”: the file is encrypted with it (ChaCha20-Poly1305) before it leaves the server. To put it back, copy the file to the server and run: sudo -u aerolith aerolithd --config /etc/aerolith/aerolith.toml restore-backup FILE.enc, then restart the service. The file also holds your alert tokens and router passwords, which is why it is encrypted."), msg);
}

function backupPanel() {
  const msg = h("p", { role: "status", class: "note" });
  const file = h("input", { type: "file", accept: "application/json,.json", "aria-label": "Settings file" });
  const exp = h("button", { type: "button", onclick: async () => {
    try {
      const data = await api("/export");
      const a = h("a", { href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" })), download: `aerolith-settings-${new Date().toISOString().slice(0, 10)}.json` });
      document.body.append(a); a.click(); a.remove();
      msg.className = "ok-text"; msg.textContent = "Exported. The file holds your lists, rules, resolvers and device names; it has no passwords.";
    } catch (e) { msg.className = "err"; msg.textContent = e.message; }
  } }, "Export settings");
  const imp = h("button", { class: "quiet", type: "button", onclick: async () => {
    const f = file.files[0];
    if (!f) { msg.className = "err"; msg.textContent = "Choose a settings file first."; return; }
    if (!confirm("This replaces your lists, rules, resolvers and device names with the ones in the file. Network addresses and the cache size stay as they are. Continue?")) return;
    imp.disabled = true; msg.className = "note"; msg.textContent = "Importing and downloading lists…";
    try { const r = await post("/import", JSON.parse(await f.text())); const bad = (r.lists || []).filter((x) => !x.ok); msg.className = bad.length ? "err" : "ok-text"; msg.textContent = bad.length ? `Imported; these lists failed to download: ${bad.map((b) => b.name).join(", ")}` : "Imported."; }
    catch (e) { msg.className = "err"; msg.textContent = e.message; }
    imp.disabled = false;
  } }, "Import settings");
  return h("div", {}, h("div", { class: "btn-row" }, exp, file, imp), msg);
}

function profilePicker(pr) {
  const msg = h("p", { role: "status", class: "note" });
  const set = async (profile) => {
    if (!confirm("The service restarts for a few seconds to apply the new cache size. The cache starts empty. Continue?")) return;
    try { await api("/cache/profile", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ profile }) }); msg.className = "ok-text"; msg.textContent = "Restarting…"; setTimeout(() => location.reload(), 4000); }
    catch (e) { msg.className = "err"; msg.textContent = e.message; }
  };
  return h("div", {},
    h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Profile"), h("th", {}, "For"), h("th", { class: "r" }, "Entries"), h("th", {}))),
      h("tbody", {}, pr.profiles.map((p) => h("tr", { class: p.active ? "active" : null }, h("td", {}, h("b", {}, p.name), p.active ? h("span", { class: "tag cy gap" }, "In use") : null), h("td", {}, p.description), h("td", { class: "r" }, fmt(p.entries)),
        h("td", { class: "r" }, p.active && !pr.automatic ? null : h("button", { class: "quiet small-btn", type: "button", onclick: () => set(p.id) }, "Use"))))))),
    h("div", { class: "btn-row" }, pr.automatic ? h("span", { class: "tag ok" }, "Automatic") : h("button", { class: "quiet small-btn", type: "button", onclick: () => set("auto") }, "Back to automatic")),
    msg);
}

function rulesPanel(ru, reload) {
  const msg = h("p", { role: "status", class: "note" });
  const domain = h("input", { type: "text", placeholder: "example.com", "aria-label": "Domain" });
  const action = h("select", { "aria-label": "Action" }, h("option", { value: "allow" }, "Never block"), h("option", { value: "deny" }, "Always block"));
  const dur = h("select", { "aria-label": "For how long" }, [["", "Permanently"], ["60", "1 hour"], ["1440", "1 day"], ["10080", "1 week"]].map(([v, t]) => h("option", { value: v }, t)));
  const add = h("button", { type: "button", onclick: async () => {
    add.disabled = true;
    try { await post("/rules", { domain: domain.value, action: action.value, minutes: dur.value ? Number(dur.value) : null }); reload(); }
    catch (e) { msg.className = "err"; msg.textContent = e.message; add.disabled = false; }
  } }, "Add rule");
  const rows = ru.rules.map((r) => h("tr", {},
    h("td", {}, h("b", {}, r.domain)),
    h("td", {}, h("span", { class: "tag " + (r.action === "allow" ? "ok" : "bad") }, r.action === "allow" ? "Never block" : "Always block")),
    h("td", {}, r.until_unix ? `ends in ${duration(r.until_unix - ru.now_unix)}` : "permanent"),
    h("td", { class: "r" }, h("button", { class: "quiet small-btn danger", type: "button", onclick: async () => { try { await post("/rules/remove", { domain: r.domain }); reload(); } catch (e) { msg.textContent = e.message; } } }, "Remove"))));
  return h("div", {},
    h("div", { class: "btn-row" }, domain, action, dur, add), msg,
    rows.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Domain"), h("th", {}, "Rule"), h("th", {}, "Lasts"), h("th", {}))), h("tbody", {}, rows)))
      : h("p", { class: "empty" }, "No rules yet. Use “Never block” when a site you need is blocked, even for just an hour."));
}

const openGames = new Set();
const GRADE_TONE = { Excellent: "ok", Good: "ok", Fair: "warn", Poor: "bad", Unreachable: "bad" };
function spark(points, key) {
  const v = points.map((p) => p[key]).filter((x) => x != null);
  if (v.length < 2) return h("span", { class: "na" }, "—");
  const W = 90, H = 24, max = Math.max(...v, 1), min = Math.min(...v, 0);
  const pts = v.map((x, i) => `${((i / (v.length - 1)) * W).toFixed(1)},${(H - 2 - ((x - min) / (max - min || 1)) * (H - 4)).toFixed(1)}`).join(" ");
  return svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, class: "spark", role: "img", "aria-label": `Trend of the last ${v.length} tests` }, svgEl("polyline", { points: pts, fill: "none", stroke: "currentColor", "stroke-width": 1.6, "stroke-linejoin": "round", "stroke-linecap": "round" }));
}
async function gamePanel() {
  const g = await api("/games");
  const msg = h("p", { class: "note", role: "status" });
  const start = async (ids, btn) => {
    if (btn) btn.disabled = true;
    try { await post("/games/test", ids ? { ids } : {}); msg.textContent = "Testing… this takes about 20 seconds."; poll(); }
    catch (e) { msg.textContent = e.message; if (btn) btn.disabled = false; }
  };
  const poll = () => setTimeout(async () => { const r = await api("/games").catch(() => null); if (r && r.running) { poll(); } else { render(true); } }, 2000);
  const tested = g.games.filter((x) => x.last);
  const rows = [...g.games].sort((a, b) => (b.active - a.active) || ((a.last ? a.last.avg_ms ?? 9e9 : 9e10) - (b.last ? b.last.avg_ms ?? 9e9 : 9e10)));
  const num = (v, u) => (v == null ? "—" : v + (u || ""));
  const body = rows.flatMap((x) => {
    const l = x.last;
    const open = openGames.has(x.id);
    const main = h("tr", { class: "clickable", tabindex: "0", "aria-expanded": String(open), onclick: () => { open ? openGames.delete(x.id) : openGames.add(x.id); render(true); }, onkeydown: (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); ev.currentTarget.click(); } } },
      h("td", {}, h("b", {}, x.name), x.active ? h("span", { class: "tag cy gap" }, "Playing now") : null),
      h("td", { class: "r" }, l ? num(l.avg_ms, " ms") : h("span", { class: "na" }, "not tested")),
      h("td", { class: "r" }, l ? num(l.jitter_ms, " ms") : "—"),
      h("td", { class: "r" }, l ? l.loss_percent + " %" : "—"),
      h("td", {}, l ? h("span", { class: "tag " + (GRADE_TONE[l.grade] || "") }, l.grade) : null),
      h("td", { class: "cy" }, x.history ? spark(x.history, "avg_ms") : null),
      h("td", { class: "r" }, h("button", { class: "quiet small-btn", type: "button", onclick: (ev) => { ev.stopPropagation(); start([x.id], ev.target); } }, "Test")));
    if (!open) return [main];
    const det = h("tr", { class: "detail" }, h("td", { colspan: "7" }, l ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Endpoint", "Address", "DNS lookup", "Ping (best / average / worst)", "Jitter", "Lost"].map((t) => h("th", {}, t)))),
      h("tbody", {}, l.endpoints.map((e) => h("tr", {}, h("td", {}, h("b", {}, e.label), h("div", { class: "small" }, e.host)), h("td", {}, e.ip || "no answer"), h("td", {}, num(e.dns_ms, " ms")),
        h("td", {}, e.avg_ms == null ? "no reply" : `${e.min_ms} / ${e.avg_ms} / ${e.max_ms} ms`), h("td", {}, num(e.jitter_ms, " ms")), h("td", {}, `${e.lost} of ${e.sent}`)))))) : h("p", { class: "empty" }, "Not tested yet."),
      x.detected_by_dns ? null : h("p", { class: "small" }, "AEROLITH cannot tell from DNS when this game is being played, so it is only tested when you ask.")));
    return [main, det];
  });
  const all = h("button", { type: "button", onclick: (ev) => start(null, ev.target) }, g.running ? "Testing…" : "Test every game now");
  if (g.running) { all.disabled = true; poll(); }
  return h("div", { class: "section" }, card("Game connection quality", `${tested.length ? "Last results" : "Not measured yet"}: delay, steadiness and lost packets towards each game's service`,
    h("div", { class: "btn-row" }, all), 
    h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Game"), h("th", { class: "r" }, "Ping"), h("th", { class: "r" }, "Jitter"), h("th", { class: "r" }, "Lost"), h("th", {}, "Quality"), h("th", {}, "Trend"), h("th", {}))), h("tbody", {}, body))),
    msg, h("p", { class: "note" }, g.limits + " Games being played by a device on this network are tested again every 5 minutes.")));
}

async function activityScreen(id, title, sub, cats) {
  cats = cats || [id];
  const d = await api("/devices");
  const now = d.now_unix;
  const rows = [];
  for (const x of d.devices) for (const v of x.services) if (cats.includes(v.category)) rows.push({ x, v });
  rows.sort((a, b) => b.v.last_seen_unix - a.v.last_seen_unix);
  const activeNow = rows.filter((r) => now - r.v.last_seen_unix < 600);
  const services = [...new Set(rows.map((r) => r.v.service))];
  return [
    head(title, sub),
    h("div", { class: "grid g3" },
      statCard("Active now", fmt(new Set(activeNow.map((r) => String(r.x.ip))).size), [h("span", {}, "devices, last 10 minutes")], "cy"),
      statCard("Services seen", fmt(services.length), [h("span", {}, "since the service started")]),
      statCard("Lookups", fmt(rows.reduce((a, r) => a + r.v.lookups, 0)), [h("span", {}, "for these services")])),
    h("div", { class: "grid g11 section" },
      card("Services", "Most used (DNS lookups)", hbars([...rows.reduce((m, r) => m.set(r.v.service, (m.get(r.v.service) || 0) + r.v.lookups), new Map())].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, v]) => ({ label: k, value: v })), { empty: "Nothing detected yet." })),
      card("Devices", "Who is using them", hbars([...rows.reduce((m, r) => m.set(r.x.name || String(r.x.ip), (m.get(r.x.name || String(r.x.ip)) || 0) + r.v.lookups), new Map())].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, v]) => ({ label: k, value: v })), { empty: "No device yet." }))),
    h("div", { class: "section" }, card("By device", null, rows.length
      ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Device"), h("th", {}, "Service"), h("th", { class: "r" }, "Lookups"), h("th", {}, "Last seen"), h("th", {}, "State"))),
          h("tbody", {}, rows.map(({ x, v }) => h("tr", {}, h("td", {}, h("b", {}, x.name || String(x.ip))), h("td", {}, v.service), h("td", { class: "r" }, fmt(v.lookups)), h("td", {}, ago(v.last_seen_unix)),
            h("td", {}, now - v.last_seen_unix < 600 ? h("span", { class: "tag cy" }, "Active") : h("span", { class: "tag" }, "Idle")))))))
      : h("p", { class: "empty" }, "Nothing detected yet. Devices must use AEROLITH as their DNS server to be recognised."))),
    h("p", { class: "note" }, "Recognised from DNS lookups: AEROLITH sees which services a device contacts, not how much data it moves. Game connection quality is measured on the Gaming screen from this server to each publisher's service endpoints."),
  ];
}

function check(state, title, detail) {
  const cls = state === true ? "ok" : state === false ? "bad" : "";
  return h("li", {}, h("i", { class: cls, "aria-hidden": "true" }, state === true ? "✓" : state === false ? "!" : "–"), h("div", {}, h("b", {}, title), h("span", {}, detail)));
}

function explain(r) {
  const res = r.result;
  if (res.decision === "allow" && !res.because) return h("p", {}, h("strong", { class: "allow" }, r.domain), " is not blocked. No rule matches it.");
  const b = res.because;
  const where = b.origin.source_type === "list" ? `list “${b.origin.list}”, line ${b.origin.line}` : b.origin.source_type === "user_deny" ? "your denylist" : "your allowlist";
  return h("p", {}, h("strong", { class: res.decision }, r.domain), res.decision === "block" ? " is blocked" : " is allowed",
    ` by the rule “${b.rule}” in ${where}`, b.matched !== r.domain ? ` (it matches the parent domain ${b.matched}).` : ".");
}

// ---------- login and first-run setup ----------
function gate(title, sub, ...body) {
  document.body.classList.add("locked");
  return [h("div", { class: "gate" }, h("section", { class: "card" },
    h("div", { class: "brand" }, h("img", { class: "logo", src: "/logo.svg", alt: "", width: "30", height: "30" }), h("span", {}, h("b", {}, "AEROLITH"), h("small", {}, "Network intelligence"))),
    h("h1", {}, title), h("p", { class: "sub" }, sub), ...body))];
}

function loginScreen() {
  const msg = h("p", { class: "err", role: "alert" });
  const pw = h("input", { type: "password", name: "password", autocomplete: "current-password", required: true });
  const code = h("input", { type: "text", name: "code", inputmode: "numeric", autocomplete: "one-time-code", pattern: "[0-9 ]*", maxlength: "7", placeholder: "123456" });
  const codeRow = h("label", { hidden: true }, "Code from your authenticator app", code);
  async function submit(ev) {
    ev.preventDefault(); msg.textContent = "";
    try { await post("/auth/login", { password: pw.value, code: code.value.trim() || undefined }); render(false); }
    catch (e) {
      msg.textContent = e.message;
      if (/code/i.test(e.message)) { codeRow.hidden = false; code.focus(); } else pw.select();
    }
  }
  setTimeout(() => pw.focus(), 0);
  return gate("Log in", "Enter the administrator password for this server.",
    h("form", { class: "stack", onsubmit: submit }, h("label", {}, "Password", pw), codeRow, h("button", { type: "submit" }, "Log in")), msg);
}

function steps(active) {
  const names = ["Welcome", "Administrator", "Network", "Blocklists", "Devices", "Done"];
  return h("ol", { class: "steps", "aria-label": "Setup progress" }, names.map((n, i) =>
    h("li", { class: i < active ? "done" : i === active ? "now" : null, "aria-current": i === active ? "step" : null }, n)));
}
function wizard(active, title, sub, ...body) {
  return gate(title, sub, ...body).map((g) => { g.firstChild.insertBefore(steps(active), g.firstChild.children[1]); g.classList.add("wide"); return g; });
}

async function setupScreen() {
  const st = await api("/auth/status").catch(() => ({}));
  if (!st.setup_open) {
    return gate("Setup is closed", "No administrator password exists yet, but first-run setup is not open. Restart the service to get a new setup code:",
      h("pre", { class: "code" }, "sudo systemctl restart aerolith\nsudo cat /var/lib/aerolith/setup-code"));
  }
  return wizard(0, "Welcome to AEROLITH", "This assistant takes about two minutes. Everything can be changed later in Settings and Blocklist Sources.",
    h("ul", { class: "checks" },
      check(true, "DNS server is running", "Answering queries and caching them"),
      check(null, "Administrator password", "Protects this page"),
      check(null, "Network", "Choose where your devices reach the DNS server"),
      check(null, "Blocklists", "Choose what to block: ads, trackers, malware"),
      check(null, "Your devices", "Point your router or devices at this server")),
    h("button", { type: "button", class: "next", onclick: () => show(async () => adminStep()) }, "Get started"));
}

function adminStep() {
  const msg = h("p", { class: "err", role: "alert" });
  const code = h("input", { type: "text", name: "code", autocomplete: "one-time-code", spellcheck: "false", placeholder: "XXXX-XXXX-XXXX-XXXX", required: true });
  const pw = h("input", { type: "password", name: "new-password", autocomplete: "new-password", minlength: "10", required: true });
  const pw2 = h("input", { type: "password", name: "confirm-password", autocomplete: "new-password", minlength: "10", required: true });
  async function submit(ev) {
    ev.preventDefault(); msg.textContent = "";
    if (pw.value !== pw2.value) { msg.textContent = "The passwords do not match."; pw2.select(); return; }
    try {
      await post("/auth/setup", { code: code.value, password: pw.value });
      document.getElementById("main").replaceChildren(...(await networkStep()));
    } catch (e) { msg.textContent = e.message; }
  }
  setTimeout(() => code.focus(), 0);
  return wizard(1, "Create the administrator password", "The setup code was printed at the end of the installation. You can also read it on the server with: sudo cat /var/lib/aerolith/setup-code",
    h("form", { class: "stack", onsubmit: submit },
      h("label", {}, "Setup code", code), h("label", {}, "New password (at least 10 characters)", pw), h("label", {}, "Repeat password", pw2),
      h("button", { type: "submit" }, "Create password")), msg);
}

const show = async (step) => { document.getElementById("main").replaceChildren(...(await step())); window.scrollTo(0, 0); };

async function networkStep() {
  const st = await api("/settings");
  return wizard(2, "Where should DNS listen?", "Tick the address your devices use to reach this server. Usually that is the LAN address, together with 127.0.0.1 for the server itself.",
    dnsPicker(st, () => show(listsStep), "Save and continue"));
}

async function listsStep() {
  const st = await api("/settings");
  return wizard(3, "Choose blocklists", "Lists decide which domains are blocked. Start with the recommended one; you can add or remove lists at any time.",
    listPicker(st, () => show(devicesStep), true, "Add selected and continue"),
    h("p", { class: "note" }, h("a", { href: "#", onclick: (ev) => { ev.preventDefault(); show(devicesStep); } }, "Skip this step")));
}

async function encryptedPanel() {
  const e = await api("/encrypted-server");
  const ip = (e.server_ips && e.server_ips[0]) || location.hostname;
  const port = (e.doh.listen.match(/:(\d+)$/) || [])[1];
  const url = `https://${ip}${port && port !== "443" ? ":" + port : ""}/dns-query`;
  const dot = e.dot.listening;
  const self = e.certificate.mode === "self_signed";
  const dlCert = () => { location.href = "/api/v1/encrypted-server/certificate"; };
  return card("Encrypted DNS for your devices", "Let phones, PCs and browsers ask AEROLITH over HTTPS or TLS",
    kv([
      ["DNS over HTTPS", e.doh.enabled ? "On: " + url : "Off (needs the web interface on HTTPS and api.doh = true)"],
      ["DNS over TLS", dot.length ? "On: " + dot.join(", ") : "Off. Turn it on in the configuration file: [dns] dot_listen = [\"" + ip + ":853\"], then restart the service."],
      ["Certificate", self ? "Self-signed (made by AEROLITH). Devices must be told to trust it." : e.certificate.mode === "custom" ? "Yours (from the configuration file)" : "None"],
      ["Who can use it", "Only devices on private networks (home / LAN)"],
    ]),
    self ? h("div", { class: "btn-row" }, h("button", { type: "button", class: "quiet", onclick: dlCert }, "Download certificate (aerolith.crt)")) : null,
    h("h3", {}, "What works on each device"),
    h("dl", { class: "kv howto" },
      h("dt", {}, "Windows 11"), h("dd", {}, "Install aerolith.crt in Trusted Root Certification Authorities, then run as administrator: netsh dns add encryption server=" + ip + " dohtemplate=" + url + " autoupgrade=yes udpfallback=no"),
      h("dt", {}, "Chrome / Edge"), h("dd", {}, "Settings → Privacy → Security → Use secure DNS → Custom → " + url + " (the certificate must be trusted by Windows)."),
      h("dt", {}, "Firefox"), h("dd", {}, "Settings → Privacy & Security → DNS over HTTPS → Custom → " + url + ". Import the certificate in Firefox's own certificate list."),
      h("dt", {}, "Android 9+ (Private DNS)"), h("dd", {}, "Needs a host name with a certificate from a public authority; a self-signed one is refused by Android. See the note below."),
      h("dt", {}, "iPhone / Mac"), h("dd", {}, "Needs a DNS configuration profile that trusts the certificate. AEROLITH does not generate signed profiles yet."),
      h("dt", {}, "Consoles"), h("dd", {}, "PlayStation and Xbox only use plain DNS: point them at this server's address as usual.")),
    h("p", { class: "note" }, "To make phones accept it without installing anything: give this server a name (for example dns.yourdomain.com, pointing to its LAN address in your router or here) and use a free Let's Encrypt certificate for that name via the DNS challenge. Then set api.tls = \"custom\" with that certificate and use the name instead of the address. A self-signed certificate is fine for PCs and browsers where you can install it."),
    h("p", { class: "note" }, "Encrypted DNS only protects the path between the device and AEROLITH. AEROLITH then uses its own encrypted upstreams (DNS Intelligence)."));
}

async function devicesStep() {
  const sys = await api("/system").catch(() => ({}));
  const lan = (sys.dns_listen || []).filter((a) => !a.startsWith("127.") && !a.startsWith("[::1]"));
  const ips = lan.map((a) => a.replace(/:\d+$/, "").replace(/^\[|\]$/g, ""));
  const nonStd = lan.some((a) => !a.endsWith(":53"));
  const body = ips.length
    ? [h("p", {}, "Set this DNS server address:"), h("pre", { class: "code big" }, ips.join("\n")),
      nonStd ? h("p", { class: "err" }, "This server listens on a port other than 53. Most devices and routers can only use port 53.") : null,
      h("dl", { class: "kv howto" },
        h("dt", {}, "Whole network"), h("dd", {}, "Router admin page → DHCP / LAN settings → DNS server"),
        h("dt", {}, "Windows"), h("dd", {}, "Settings → Network & internet → your connection → DNS server assignment → Manual"),
        h("dt", {}, "Android"), h("dd", {}, "Wi-Fi → your network → IP settings: Static → DNS 1"),
        h("dt", {}, "iPhone / iPad"), h("dd", {}, "Settings → Wi-Fi → (i) → Configure DNS → Manual"),
        h("dt", {}, "Check it works"), h("dd", {}, "nslookup example.com " + ips[0]))]
    : [h("p", {}, "DNS currently listens only on this server itself (" + (sys.dns_listen || []).join(", ") + "), so other devices cannot use it yet."),
      h("p", { class: "note" }, "Go back and tick the server's LAN address, or do it later in Settings."),
      h("button", { type: "button", class: "quiet", onclick: () => show(networkStep) }, "Back to Network")];
  return wizard(4, "Point your devices at AEROLITH", "Devices use AEROLITH once their DNS server is this machine. Changing it on the router covers every device at once.",
    ...body, h("button", { type: "button", class: "next", onclick: () => show(async () => doneStep()) }, "Continue"));
}

function doneStep() {
  return wizard(5, "All set", "AEROLITH is protecting the devices that use it. The dashboard shows every query as it happens.",
    h("button", { type: "button", class: "next", onclick: () => { location.hash = "#overview"; render(false); } }, "Open the dashboard"));
}

// ---------- shell ----------
function buildNav(current) {
  document.getElementById("nav-groups").replaceChildren(...NAV.flatMap(([title, items]) => [
    h("h2", {}, title),
    ...items.map(([id, label]) => {
      const off = !(id in SCREENS) && id !== "activity";
      return h("a", { href: "#" + id, class: "item" + (off ? " off" : ""), "aria-current": id === current ? "page" : null },
        svg(id), h("span", { class: "lbl" }, label), off ? h("span", { class: "soon", title: "Not available yet" }, "Soon") : null);
    }),
  ]));
}

async function sysBox(ok) {
  const box = document.getElementById("sys");
  const st = await api("/auth/status").catch(() => null);
  const logout = st && st.required && st.authenticated
    ? h("button", { class: "quiet", type: "button", onclick: async () => { await post("/auth/logout").catch(() => {}); render(false); } }, "Log out") : null;
  const ro = st && st.role === "viewer" ? h("p", { class: "note" }, "Read-only login: you can look but not change anything.") : null;
  const lang = h("select", { class: "langsel", "aria-label": "Language", onchange: (ev) => setLang(ev.target.value) },
    h("option", { value: "en", selected: LANG === "en" ? true : null }, "English"), h("option", { value: "es", selected: LANG === "es" ? true : null }, "Español"));
  box.replaceChildren(h("div", { class: "label" }, "System status"),
    h("div", {}, h("span", { class: "dot " + (ok ? "ok" : "bad") }), h("strong", {}, ok ? "Service running" : "Service not reachable")), ...[ro, lang, logout].filter(Boolean));
}

async function render(first) {
  clearTimeout(timer);
  const id = location.hash.slice(1) || "overview";
  const main = document.getElementById("main");
  const label = NAV.flatMap((g) => g[1]).find((i) => i[0] === id)?.[1] || "Not found";
  document.title = `${tr(label)} — AEROLITH Server`;
  try {
    let content;
    if (SCREENS[id]) content = await SCREENS[id]();
    else if (PLANNED[id]) { await api("/dns/stats"); content = [head(label, null, h("span", { class: "pill" }, "Not available yet")), h("div", { class: "planned" }, card("Planned", "What this screen will do", h("p", {}, PLANNED[id])))]; }
    else content = [head("Page not found", null), h("p", {}, h("a", { href: "#overview" }, "Go to the overview"))];
    document.body.classList.remove("locked");
    buildNav(id);
    main.replaceChildren(...content.filter(Boolean));
    sysBox(true);
  } catch (e) {
    if (e.setup) { main.replaceChildren(...(await setupScreen())); return; }
    if (e.login) { main.replaceChildren(...loginScreen()); return; }
    document.body.classList.remove("locked");
    buildNav(id); sysBox(false);
    main.replaceChildren(head(label, null), h("p", { class: "err" }, "Could not load data from the service: " + e.message));
  }
  if (!first) { window.scrollTo(0, 0); main.focus({ preventScroll: true }); }
  if (LIVE.has(id) && !(id === "overview" && ovEdit)) timer = setTimeout(() => render(true), LIVE_MS);
}

// ---------- command palette: Ctrl+K (or /) jumps to any screen ----------
function openPalette() {
  if (document.querySelector(".palette")) return;
  const items = NAV.flatMap(([group, list]) => list.map(([id, name]) => ({ id, name, group })));
  const input = h("input", { type: "text", placeholder: "Go to…", "aria-label": "Go to a screen", spellcheck: "false", autocomplete: "off" });
  const ul = h("ul", { role: "listbox" });
  let sel = 0, shown = items;
  const close = () => { wrap.remove(); document.removeEventListener("keydown", onKey, true); };
  const go = (it) => { close(); location.hash = "#" + it.id; };
  const draw = () => {
    const q = input.value.trim().toLowerCase();
    shown = items.filter((i) => !q || i.name.toLowerCase().includes(q) || i.group.toLowerCase().includes(q) || i.id.includes(q));
    sel = Math.min(sel, Math.max(0, shown.length - 1));
    rc(ul, shown.map((it, i) => h("li", {}, h("a", { href: "#" + it.id, role: "option", "aria-selected": String(i === sel), onclick: (ev) => { ev.preventDefault(); go(it); } }, it.name, h("small", {}, it.group)))));
    if (!shown.length) rc(ul, h("li", { class: "empty", style: "padding:12px" }, "Nothing matches."));
  };
  const onKey = (ev) => {
    if (ev.key === "Escape") { ev.preventDefault(); close(); }
    else if (ev.key === "ArrowDown") { ev.preventDefault(); sel = Math.min(sel + 1, shown.length - 1); draw(); }
    else if (ev.key === "ArrowUp") { ev.preventDefault(); sel = Math.max(sel - 1, 0); draw(); }
    else if (ev.key === "Enter" && shown[sel]) { ev.preventDefault(); go(shown[sel]); }
  };
  const wrap = h("div", { class: "palette", role: "dialog", "aria-modal": "true", "aria-label": "Go to a screen", onclick: (ev) => { if (ev.target === wrap) close(); } }, h("div", { class: "box" }, input, ul));
  input.addEventListener("input", () => { sel = 0; draw(); });
  document.addEventListener("keydown", onKey, true);
  document.body.append(wrap); draw(); input.focus();
}
document.getElementById("find")?.addEventListener("click", openPalette);
document.addEventListener("keydown", (ev) => {
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || "");
  if ((ev.key === "k" && (ev.ctrlKey || ev.metaKey)) || (ev.key === "/" && !typing)) { ev.preventDefault(); openPalette(); }
});

window.addEventListener("hashchange", () => render(false));
document.documentElement.lang = LANG;
translateStatic();
render(true);

// Phone menu drawer: open with the button, close when a screen is picked, on Escape, or by tapping outside.
(() => {
  const btn = document.getElementById("menu-btn");
  if (!btn) return;
  const set = (open) => { document.body.classList.toggle("menu-open", open); btn.setAttribute("aria-expanded", String(open)); };
  btn.addEventListener("click", () => set(!document.body.classList.contains("menu-open")));
  window.addEventListener("hashchange", () => set(false));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") set(false); });
  document.addEventListener("click", (e) => { if (document.body.classList.contains("menu-open") && !e.target.closest(".side, .menu-btn, .tabbar")) set(false); });
})();

// Phone tab bar: the main screens one tap away, and "More" opens the full menu drawer.
(() => {
  const bar = document.getElementById("tabbar");
  if (!bar) return;
  const tabs = [["overview", "Overview"], ["devices", "Devices"], ["protection", "Protection"], ["doctor", "Doctor"]];
  const mark = () => {
    const cur = location.hash.replace(/^#\/?/, "").split(/[/?]/)[0] || "overview";
    for (const a of bar.querySelectorAll("a")) a.removeAttribute("aria-current");
    for (const a of bar.querySelectorAll("a")) if (a.dataset.id === cur) a.setAttribute("aria-current", "page");
  };
  for (const [id, label] of tabs) bar.append(h("a", { href: "#" + id, "data-id": id }, svg(id), h("span", {}, label)));
  const more = h("button", { type: "button", class: "tab-more", "aria-label": "Menu" }, svg("settings"), h("span", {}, "More"));
  more.addEventListener("click", () => document.getElementById("menu-btn").click());
  bar.append(more);
  window.addEventListener("hashchange", mark);
  mark();
})();
