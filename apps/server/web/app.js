"use strict";
// AEROLITH Server web interface. Visual language from the AEROLITH Figma design; every number
// comes from the engine's API. Screens whose engine is not built yet say so and show no data.

const ICONS = {
  overview: "M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z",
  dns: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c2.5 3 2.5 15 0 18M12 3c-2.5 3-2.5 15 0 18",
  protection: "M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6z",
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
  ["Workspace", [["overview", "Overview"], ["dns", "DNS Intelligence"], ["protection", "DNS Protection"], ["blocklists", "Blocklist Sources"], ["cache", "Cache Intelligence"]]],
  ["Network", [["devices", "Devices & profiles"], ["adaptive", "Adaptive network"], ["bandwidth", "Bandwidth"], ["gaming", "Gaming"], ["streaming", "Streaming"], ["downloads", "Downloads"], ["diagnostics", "Diagnostics"], ["routing", "Smart routing"]]],
  ["System", [["activity", "Activity log"], ["servers", "Server manager"], ["settings", "Settings"], ["updates", "Update center"]]],
];

const PLANNED = {};

const RTYPES = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS" };
const LIVE = new Set(["overview", "cache", "devices", "gaming", "streaming", "downloads", "adaptive", "bandwidth", "servers"]);
const LIVE_MS = 5000;
let timer = null;

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "grow") el.style.flexGrow = String(v); // CSSOM: allowed by the CSP
    else if (k === "pct") el.style.height = `${Math.max(0, Math.min(100, v))}%`;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat(Infinity)) if (k != null && k !== false) el.append(k instanceof Node ? k : String(k));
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

// ---------- screens ----------
const SCREENS = {
  async overview() {
    const [health, s, cache, ups, sys] = await Promise.all([api("/health"), api("/dns/stats"), api("/cache/stats"), api("/dns/upstreams"), api("/system")]);
    const pref = preferred(ups);
    const parts = [["blocked", "Blocked", s.blocked], ["cached", "From cache", s.cache_hits], ["forwarded", "Forwarded", s.forwarded], ["failed", "Failed", s.upstream_failures]];
    const blockedShare = s.queries ? (s.blocked / s.queries) : null;
    const healthy = ups.filter((u) => u.healthy).length;
    return [
      head(greeting(), "Your network's DNS protection, measured since the service started.", protectionPill(sys, ups)),
      h("p", { class: "eyebrow" }, "Network overview"), h("h2", {}, "Live DNS activity"),
      h("div", { class: "grid g4" },
        statCard("Queries handled", h("span", {}, fmt(s.queries)), [h("span", {}, "since start"), h("b", {}, duration(health.uptime_secs))], ""),
        statCard("Blocked", h("span", {}, fmt(s.blocked)), [h("span", {}, "of all queries"), h("b", {}, blockedShare == null ? "—" : pct(blockedShare))], "cy"),
        statCard("DNS response", pref && pref.avg_latency_ms != null ? [pref.avg_latency_ms.toFixed(1), h("small", {}, "ms")] : na(),
          [h("span", {}, pref ? pref.name + " average" : "no healthy resolver"), h("span", { class: "tag" }, "Plain DNS")], "gr"),
        statCard("Cache hit ratio", cache.enabled && cache.stats.hit_ratio != null ? pct(cache.stats.hit_ratio) : na(cache.enabled ? null : "Cache off"),
          [h("span", {}, "entries"), h("b", {}, cache.enabled ? `${fmt(cache.stats.entries)} / ${fmt(cache.stats.capacity)}` : "—")], "")),
      h("div", { class: "grid g21 section" },
        card("Query pipeline", "Where every query went",
          h("div", { class: "flow-bar", role: "img", "aria-label": parts.map((p) => `${p[1]} ${p[2]}`).join(", ") },
            s.queries ? parts.filter((p) => p[2] > 0).map((p) => h("span", { class: "seg-" + p[0], grow: p[2] })) : null),
          h("ul", { class: "legend" }, parts.map((p) => h("li", { class: p[0] }, h("b", {}, fmt(p[2])), h("span", {}, p[1])))),
          s.queries ? null : h("p", { class: "note" }, "No queries yet. Point a device's DNS at this server, or test with: nslookup example.com " + lanAddr(sys))),
        card("Protection center", "Your network shield",
          h("ul", { class: "checks" },
            check(sys.filter_enabled && sys.blocked_domains > 0, "Ads, trackers & malware filtering", sys.filter_enabled ? `${fmt(sys.blocked_domains)} domains on ${sys.lists} list${sys.lists === 1 ? "" : "s"}` : "Filtering is turned off"),
            check(healthy > 0, "Upstream resolvers", `${healthy} of ${ups.length} healthy, automatic failover`),
            check(null, "Encrypted DNS (DoH / DoT)", "Not available yet — queries to upstreams are plain DNS"),
            check(sys.tls !== "off" || String(sys.web_listen).startsWith("127."), "Admin access", sys.tls !== "off" ? "HTTPS and login required" : "Local only, login required")))),
      h("div", { class: "grid g11 section" },
        card("Connection details", "This server", kv([
          ["Hostname", sys.hostname || "—"], ["DNS listening on", (sys.dns_listen || []).join(", ")],
          ["Web interface", `${sys.tls !== "off" ? "https" : "http"}://${sys.web_listen}`], ["Blocking mode", sys.block_mode === "nxdomain" ? "NXDOMAIN" : "0.0.0.0 / ::"],
          ["Cache profile", String(sys.cache_profile).replace("_", " ")], ["Query logging", sys.query_log ? "On" : "Off (privacy)"], ["Version", sys.version]])),
        card("Resolvers", "Upstream health",
          h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, ups.map((u) => h("tr", {},
            h("td", {}, h("span", { class: "dot " + (u.healthy ? "ok" : "bad") }), u.name),
            h("td", { class: "r" }, u.avg_latency_ms == null ? na("no queries yet") : u.avg_latency_ms.toFixed(1) + " ms")))))),
          h("p", { class: "note" }, "Response time is DNS resolution only — it is not your connection's ping."))),
    ];
  },

  async dns() {
    const [rv, sys] = await Promise.all([api("/dns/resolvers"), api("/system")]);
    const ups = rv.upstreams;
    const pref = preferred(ups);
    const out = h("div", { "aria-live": "polite" });
    const msg = h("p", { role: "status" });
    const save = async (list, note) => {
      try { await api("/settings/upstreams", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ upstreams: list.map((u) => ({ name: u.name, address: u.address })) }) }); msg.className = "ok-text"; msg.textContent = note; setTimeout(() => render(true), 900); }
      catch (e) { msg.className = "err"; msg.textContent = e.message; }
    };
    const showBench = (b) => {
      if (!b) { out.replaceChildren(h("p", { class: "empty" }, "No benchmark yet. Run one to compare resolvers from this server's connection.")); return; }
      const cur = new Set(b.current);
      out.replaceChildren(
        h("p", { class: "note" }, `Measured ${ago(b.ran_unix)} with ${b.names_tested.length * 2} real lookups per resolver (${b.names_tested.slice(0, 4).join(", ")}…).`),
        h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, h("th", {}, "Resolver"), h("th", {}, "Address"), h("th", { class: "r" }, "Median"), h("th", { class: "r" }, "Jitter"), h("th", { class: "r" }, "Success"), h("th", {}))),
          h("tbody", {}, b.results.map((r, i) => h("tr", { class: i === 0 && r.score != null ? "active" : null },
            h("td", {}, r.name, i === 0 && r.score != null ? h("span", { class: "tag cy gap" }, "Fastest") : null),
            h("td", { class: "num" }, r.address),
            h("td", { class: "r" + (i === 0 ? " cy" : "") }, r.median_ms == null ? "—" : r.median_ms.toFixed(1) + " ms"),
            h("td", { class: "r" }, r.jitter_ms == null ? "—" : r.jitter_ms.toFixed(1) + " ms"),
            h("td", { class: "r" + (r.success_rate < 0.9 ? " bad-text" : "") }, (r.success_rate * 100).toFixed(0) + "%"),
            h("td", { class: "r actions" }, cur.has(r.address)
              ? (ups[0] && ups[0].address === r.address ? h("span", { class: "tag ok" }, "In use · first") : h("button", { class: "quiet small-btn", type: "button", onclick: () => { const rest = ups.filter((u) => u.address !== r.address); const me = ups.find((u) => u.address === r.address); save([me, ...rest], `${r.name} is now tried first.`); } }, "Use first"))
              : r.score != null ? h("button", { class: "quiet small-btn", type: "button", onclick: () => save([...ups, { name: r.name, address: r.address }], `${r.name} added.`) }, "Add") : null)))))));
    };
    showBench(rv.last_benchmark);
    const run = h("button", { type: "button", onclick: async () => {
      run.disabled = true; out.replaceChildren(h("p", {}, "Testing resolvers… (about 10 seconds)"));
      try { showBench(await post("/dns/benchmark", { catalog: true })); } catch (e) { out.replaceChildren(h("p", { class: "err" }, e.message)); }
      run.disabled = false;
    } }, "Run benchmark");
    const auto = h("input", { type: "checkbox", checked: rv.auto_select || null, onchange: async (ev) => {
      try { await api("/settings/auto-select", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enabled: ev.target.checked }) }); msg.className = "ok-text"; msg.textContent = ev.target.checked ? "Automatic selection is on." : "Automatic selection is off."; }
      catch (e) { msg.className = "err"; msg.textContent = e.message; }
    } });
    const move = (i, d) => { const l = ups.slice(); const [x] = l.splice(i, 1); l.splice(i + d, 0, x); save(l, "Order saved."); };
    return [
      head("DNS Intelligence", "Upstream resolvers answer the questions AEROLITH cannot answer from its cache. They are tried in order; the next takes over automatically when one stops answering.", protectionPill(sys, ups)),
      h("div", { class: "grid g11" },
        card("Preferred resolver", pref ? pref.name : "No healthy resolver",
          h("div", { class: "stat cy" }, pref && pref.avg_latency_ms != null ? [pref.avg_latency_ms.toFixed(1), h("small", {}, "ms average on real queries")] : na()),
          h("label", { class: "opt section-gap" }, auto, h("span", {}, h("b", {}, "Choose the fastest automatically"), h("small", {}, "Every 6 hours the resolvers are measured; the fastest moves first only when it is more than 20% faster, so the order does not flap.")))),
        card("DNS engine status", "Plain DNS over UDP and TCP",
          kv([["Failover", `after ${sys.failure_threshold} consecutive failure${sys.failure_threshold === 1 ? "" : "s"}`], ["Recovery check", `every ${sys.recovery_secs} s`],
            ["Upstream timeout", `${sys.upstream_timeout_ms} ms`], ["Encrypted transport (DoH/DoT)", h("span", { class: "tag" }, "Not available yet")]]))),
      h("div", { class: "section" }, card("Resolvers in use", "Order of preference",
        h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, h("th", {}, "#"), h("th", {}, "Resolver"), h("th", {}, "Address"), h("th", { class: "r" }, "Avg. response"), h("th", { class: "r" }, "Queries"), h("th", { class: "r" }, "Failures"), h("th", {}, "State"), h("th", {}))),
          h("tbody", {}, ups.map((u, i) => h("tr", { class: u === pref ? "active" : null },
            h("td", {}, String(i + 1)), h("td", {}, u.name), h("td", { class: "num" }, u.address),
            h("td", { class: "r " + (u === pref ? "cy" : "") }, u.avg_latency_ms == null ? na("—") : u.avg_latency_ms.toFixed(1) + " ms"),
            h("td", { class: "r" }, fmt(u.queries)), h("td", { class: "r" }, fmt(u.failures)),
            h("td", {}, u === pref ? h("span", { class: "tag cy" }, "Active") : u.healthy ? h("span", { class: "tag ok" }, "Standby") : h("span", { class: "tag bad" }, `Down (${u.consecutive_failures})`)),
            h("td", { class: "r actions" },
              i > 0 ? h("button", { class: "quiet small-btn", type: "button", "aria-label": "Move up", onclick: () => move(i, -1) }, "↑") : null,
              i < ups.length - 1 ? h("button", { class: "quiet small-btn", type: "button", "aria-label": "Move down", onclick: () => move(i, 1) }, "↓") : null,
              ups.length > 1 ? h("button", { class: "quiet small-btn danger", type: "button", onclick: () => confirm(`Remove ${u.name}?`) && save(ups.filter((x) => x !== u), `${u.name} removed.`) }, "Remove") : null)))))), msg)),
      h("div", { class: "section" }, card("Benchmark", "Compare resolvers from this connection", h("div", { class: "btn-row" }, run), out,
        h("p", { class: "note" }, "Response time here is DNS resolution only — it does not change the ping of games or calls."))),
    ];
  },

  async protection() {
    const sum = await api("/filter/summary");
    const out = h("div", { class: "verdict", "aria-live": "polite" });
    const input = h("input", { type: "text", name: "domain", placeholder: "ads.example.com", "aria-label": "Domain to check", autocomplete: "off", spellcheck: "false" });
    async function onCheck(ev) {
      ev.preventDefault(); out.replaceChildren();
      try { out.append(explain(await api("/filter/explain?domain=" + encodeURIComponent(input.value.trim())))); }
      catch (e) { out.append(h("p", { class: "err" }, e.message)); }
    }
    return [
      head("DNS Protection", `${fmt(sum.blocked_domains)} domains are blocked, together with all of their subdomains.`),
      card("Explain a decision", "Is this domain blocked?",
        h("form", { class: "inline", onsubmit: onCheck }, input, h("button", { type: "submit" }, "Check domain")), out,
        h("p", { class: "note" }, "Precedence: your allowlist, your denylist, exceptions in lists, then list rules. DNS filtering cannot remove ads served from the same domain as the content.")),
    ];
  },

  async blocklists() {
    const [st, sum, sys] = await Promise.all([api("/settings"), api("/filter/summary"), api("/system")]);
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
          h("button", { class: "quiet small-btn danger", type: "button", onclick: async (ev) => { if (!confirm(`Remove “${l.name}”?`)) return; ev.target.disabled = true; try { await api(`/lists/${l.id}`, { method: "DELETE" }); reload(); } catch (e) { msg.textContent = e.message; } } }, "Remove")))),
      ...st.local_lists.map((l) => h("tr", {},
        h("td", {}, h("b", {}, l.name), h("div", { class: "small" }, String(l.path))),
        h("td", { class: "r cy" }, report[l.name] ? fmt(report[l.name].rules) : "—"),
        h("td", {}, "local file"), h("td", {}, h("span", { class: "tag " + (l.enabled ? "ok" : "") }, l.enabled ? "On" : "Off")),
        h("td", { class: "r small" }, "Edit in the configuration file"))),
    ];
    return [
      sys.filter_enabled ? null : h("p", { class: "err" }, "Filtering is turned off in the configuration file ([filter] enabled = false): lists are kept but nothing is blocked."),
      head("Blocklist Sources", `${fmt(sum.blocked_domains)} domains are blocked. Lists added here are downloaded over HTTPS, checked, and updated every day; if an update fails the previous copy stays in use.`, refresh),
      card("Your lists", null, rows.length
        ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "List"), h("th", { class: "r" }, "Rules"), h("th", {}, "Updated"), h("th", {}, "State"), h("th", {}))), h("tbody", {}, rows)))
        : h("p", { class: "empty" }, "No lists yet. Add one below — the recommended list is a good start."), msg),
      h("div", { class: "section" }, card("Add lists", "Popular lists", listPicker(st, reload))),
    ];
  },

  async settings() {
    const st = await api("/settings");
    return [
      head("Settings", "Changes are checked before they are applied and recorded in the activity log."),
      card("DNS server", "Where AEROLITH answers DNS queries", dnsPicker(st, () => render(true))),
      h("div", { class: "section" }, card("Web interface", "Where this page is served", webPicker(st))),
      h("p", { class: "note" }, `Settings made here are stored in ${st.settings_file} on top of the configuration file. Delete that file and restart the service to go back to the file's values.`),
    ];
  },

  async cache() {
    const c = await api("/cache/stats");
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
      h("div", { class: "section" }, card("By record type", null,
        types.length
          ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Type"), h("th", { class: "r" }, "Hits"), h("th", { class: "r" }, "Misses"))),
              h("tbody", {}, types.map(([t, v]) => h("tr", {}, h("td", {}, RTYPES[t] || "TYPE" + t), h("td", { class: "r" }, fmt(v.hits)), h("td", { class: "r" }, fmt(v.misses)))))))
          : h("p", { class: "empty" }, "No lookups yet."))),
    ];
  },

  async devices() {
    const d = await api("/devices");
    const msg = h("p", { role: "status" });
    const rename = async (dev) => {
      const name = prompt(`Name for ${dev.ip}${dev.mac ? " (" + dev.mac + ")" : ""}`, dev.name_source === "you" ? dev.name : "");
      if (name === null) return;
      try { await api("/devices/name", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ key: dev.key, name }) }); render(true); }
      catch (e) { msg.className = "err"; msg.textContent = e.message; }
    };
    const using = d.devices.filter((x) => x.uses_aerolith).length;
    return [
      head("Devices & profiles", "Devices this server can see on the network (ARP neighbours) and every client that sent it DNS queries. Names come from you, or from your router when it knows them."),
      h("div", { class: "grid g3" },
        statCard("Devices seen", fmt(d.devices.length), [h("span", {}, "on the network now or recently")]),
        statCard("Using AEROLITH", fmt(using), [h("span", {}, "sent DNS queries since start")], "cy"),
        statCard("Router", d.router || "—", [h("span", {}, "default gateway")])),
      h("div", { class: "section" }, card(null, null,
        d.devices.length ? h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, h("th", {}, "Device"), h("th", {}, "Address"), h("th", { class: "r" }, "Queries"), h("th", { class: "r" }, "Blocked"), h("th", {}, "Last query"), h("th", {}, "Detected activity"), h("th", {}))),
          h("tbody", {}, d.devices.map((x) => h("tr", {},
            h("td", {}, h("b", {}, x.name || (x.is_router ? "Router" : "Unnamed device")), h("div", { class: "small" }, x.name_source === "router" ? "name from router" : x.name_source === "you" ? "named by you" : x.randomized_mac ? "private (randomised) Wi-Fi address" : "")),
            h("td", { class: "num" }, String(x.ip), x.mac ? h("div", { class: "small" }, x.mac) : null),
            h("td", { class: "r" }, x.queries == null ? "—" : fmt(x.queries)),
            h("td", { class: "r cy" }, x.blocked == null ? "—" : fmt(x.blocked)),
            h("td", {}, x.last_seen_unix ? ago(x.last_seen_unix) : h("span", { class: "small" }, "does not use AEROLITH")),
            h("td", {}, x.services.slice(0, 3).map((v) => h("span", { class: "tag gap " + (d.now_unix - v.last_seen_unix < 600 ? "cy" : "") }, v.service))),
            h("td", { class: "r" }, h("button", { class: "quiet small-btn", type: "button", onclick: () => rename(x) }, "Rename")))))))
          : h("p", { class: "empty" }, "No devices seen yet. Devices appear when they talk to this server or send it DNS queries."), msg,
        h("p", { class: "note" }, "Counters reset when the service restarts. Only counts are kept — never a list of visited sites. IPv6-only neighbours are not listed yet."))),
    ];
  },

  gaming() { return activityScreen("gaming", "Gaming", "Games, launchers and voice chat detected from DNS lookups."); },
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
    const t = await api("/traffic");
    if (!t.interfaces.length) return [head("Bandwidth", "No network interface statistics are available on this system.")];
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
      h("p", { class: "note" }, "This is the server's own traffic. Shaping other devices' bandwidth needs AEROLITH in the traffic path (gateway mode), which is not available yet."),
    ];
  },

  async diagnostics() {
    const out = h("div", { "aria-live": "polite" });
    const show = (r) => out.replaceChildren(
      h("p", { class: r.checks.some((c) => c.status === "fail") ? "err" : "ok-text" }, r.summary),
      h("ul", { class: "checks section-gap" }, r.checks.map((c) => h("li", {},
        h("i", { class: c.status === "ok" ? "ok" : c.status === "fail" ? "bad" : "", "aria-hidden": "true" }, c.status === "ok" ? "✓" : c.status === "fail" ? "!" : c.status === "skip" ? "–" : "?"),
        h("div", {}, h("b", {}, c.name, c.ms != null ? h("span", { class: "tag gap" }, c.ms.toFixed(1) + " ms") : null), h("span", {}, c.detail))))),
      h("p", { class: "note" }, r.note));
    const run = h("button", { type: "button", onclick: async () => {
      run.disabled = true; out.replaceChildren(h("p", {}, "Testing router, internet, DNS and HTTPS…"));
      try { show(await post("/diagnostics")); } catch (e) { out.replaceChildren(h("p", { class: "err" }, e.message)); }
      run.disabled = false;
    } }, "Run diagnostics");
    setTimeout(() => run.click(), 0);
    return [head("Diagnostics", "Tests each layer from this server outwards and explains where a problem most likely is.", run), card(null, null, out)];
  },

  async routing() {
    const r = await api("/routing");
    return [
      head("Smart routing", "How this server reaches the network, as configured in its operating system."),
      h("div", { class: "grid g11" },
        card("Default gateway", r.gateway ? r.gateway.address : "None", h("p", { class: "note" }, r.gateway ? `Through interface ${r.gateway.interface}.` : "This server has no default route.")),
        card("Interfaces", null, kv(r.interfaces.map((i) => [i.name, String(i.ip)])))),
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
      head("Server manager", "Health of this AEROLITH server. Managing several servers from one place is part of the Windows app."),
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
function listPicker(st, onAdded, preselect, label) {
  const msg = h("div", { class: "progress", role: "status" });
  const items = st.catalog.map((c) => {
    const cb = h("input", { type: "checkbox", value: c.url, checked: c.added || (preselect && c.recommended) || null, disabled: c.added || null });
    return h("label", { class: "opt" }, cb, h("span", {}, h("b", {}, c.name, c.recommended ? h("span", { class: "tag cy" }, "Recommended") : null, c.added ? h("span", { class: "tag ok" }, "Added") : null), h("small", {}, c.description)));
  });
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
    h("div", { class: "opts" }, items), h("div", { class: "btn-row" }, add),
    h("p", { class: "eyebrow section-gap" }, "Or add a list by its address"),
    h("form", { class: "inline", onsubmit: addUrl }, url, name, h("button", { type: "submit", class: "quiet" }, "Add")),
    h("p", { class: "note" }, "Accepted formats: hosts files, plain domain lists and AdGuard DNS syntax (||example.com^). Only https:// addresses."),
    msg);
}

const bytes = (n) => { if (n == null) return "—"; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; let v = Number(n); while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; } return `${v.toFixed(v >= 100 || i === 0 ? 0 : 1)} ${u[i]}`; };
const rate = (bps) => { const b = bps * 8; return b >= 1e9 ? (b / 1e9).toFixed(2) + " Gbps" : b >= 1e6 ? (b / 1e6).toFixed(1) + " Mbps" : b >= 1e3 ? (b / 1e3).toFixed(0) + " kbps" : b.toFixed(0) + " bps"; };
function bars(samples, max) {
  return h("div", { class: "bars", role: "img", "aria-label": "Traffic over the last minutes" },
    samples.map((x) => h("div", { class: "bar" }, h("span", { class: "rx", pct: (x.rx_bps / max) * 100, title: `↓ ${rate(x.rx_bps)}` }), h("span", { class: "tx", pct: (x.tx_bps / max) * 100, title: `↑ ${rate(x.tx_bps)}` }))));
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
    h("div", { class: "section" }, card("By device", null, rows.length
      ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Device"), h("th", {}, "Service"), h("th", { class: "r" }, "Lookups"), h("th", {}, "Last seen"), h("th", {}, "State"))),
          h("tbody", {}, rows.map(({ x, v }) => h("tr", {}, h("td", {}, h("b", {}, x.name || String(x.ip))), h("td", {}, v.service), h("td", { class: "r" }, fmt(v.lookups)), h("td", {}, ago(v.last_seen_unix)),
            h("td", {}, now - v.last_seen_unix < 600 ? h("span", { class: "tag cy" }, "Active") : h("span", { class: "tag" }, "Idle")))))))
      : h("p", { class: "empty" }, "Nothing detected yet. Devices must use AEROLITH as their DNS server to be recognised."))),
    h("p", { class: "note" }, "Recognised from DNS lookups: AEROLITH sees which services a device contacts, not how much data it moves. Latency, jitter and packet loss of games need AEROLITH in the traffic path (gateway mode), not available yet."),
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
    h("div", { class: "brand" }, h("span", { class: "logo", "aria-hidden": "true" }, "A"), h("span", {}, h("b", {}, "AEROLITH"), h("small", {}, "Network intelligence"))),
    h("h1", {}, title), h("p", { class: "sub" }, sub), ...body))];
}

function loginScreen() {
  const msg = h("p", { class: "err", role: "alert" });
  const pw = h("input", { type: "password", name: "password", autocomplete: "current-password", required: true });
  async function submit(ev) {
    ev.preventDefault(); msg.textContent = "";
    try { await post("/auth/login", { password: pw.value }); render(false); }
    catch (e) { msg.textContent = e.message; pw.select(); }
  }
  setTimeout(() => pw.focus(), 0);
  return gate("Log in", "Enter the administrator password for this server.",
    h("form", { class: "stack", onsubmit: submit }, h("label", {}, "Password", pw), h("button", { type: "submit" }, "Log in")), msg);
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
  box.replaceChildren(h("div", { class: "label" }, "System status"),
    h("div", {}, h("span", { class: "dot " + (ok ? "ok" : "bad") }), h("strong", {}, ok ? "Service running" : "Service not reachable")), logout);
}

async function render(first) {
  clearTimeout(timer);
  const id = location.hash.slice(1) || "overview";
  const main = document.getElementById("main");
  const label = NAV.flatMap((g) => g[1]).find((i) => i[0] === id)?.[1] || "Not found";
  document.title = `${label} — AEROLITH Server`;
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
  if (LIVE.has(id)) timer = setTimeout(() => render(true), LIVE_MS);
}

window.addEventListener("hashchange", () => render(false));
render(true);
