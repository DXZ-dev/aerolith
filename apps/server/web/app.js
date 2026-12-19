"use strict";
// AEROLITH Server web interface. Shows only data returned by the engine's API;
// screens whose engine is not built yet say so and show no numbers.

const NAV = [
  ["Protection", [
    ["overview", "Overview"], ["dns", "DNS Intelligence"], ["protection", "DNS Protection"],
    ["blocklists", "Blocklist Sources"], ["cache", "Cache Intelligence"]]],
  ["Network", [
    ["devices", "Device Manager"], ["adaptive", "Adaptive Network"], ["bandwidth", "Bandwidth Allocation"],
    ["gaming", "Gaming Intelligence"], ["streaming", "Streaming Intelligence"], ["downloads", "Download Intelligence"],
    ["diagnostics", "Network Diagnostics"], ["routing", "Smart Routing"]]],
  ["System", [
    ["activity", "Activity Log"], ["servers", "Server Manager"], ["settings", "Settings"], ["updates", "Update Center"]]],
];

const PLANNED = {
  devices: "Lists every device on your network (DHCP leases, ARP and IPv6 neighbours), with names you can edit and the profile applied to each.",
  adaptive: "Recognises what each device is doing — several activities at once — and applies a matching profile, showing how confident each detection is.",
  bandwidth: "Shapes traffic with CAKE / FQ-CoDel when this server sits in the traffic path (gateway or bridge). A DNS-only install cannot shape traffic.",
  gaming: "Detects games and reports DNS resolution, latency, jitter and packet loss separately. DNS changes do not lower the ping of a running game.",
  streaming: "Detects streaming sessions and reports their throughput and stability, with the confidence of each detection.",
  downloads: "Detects large downloads and keeps them from crowding out interactive traffic when the link is congested.",
  diagnostics: "Tests gateway, DNS, internet reachability, loss, jitter and MTU, and explains where a problem most likely is.",
  routing: "Route diagnostics, gateway failover and optional WireGuard, with every change validated and reversible.",
  servers: "Manages several AEROLITH servers from one place. Used mainly by the Windows desktop app.",
  settings: "Edits configuration from the browser. For now, edit /etc/aerolith/aerolith.toml and restart the service.",
  updates: "Checks GitHub Releases, shows release notes and installs verified updates. For now run: sudo /opt/aerolith/share/update.sh",
};

const RTYPES = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS" };
const LIVE_MS = 5000;
let timer = null;

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "grow") el.style.flexGrow = String(v); // CSSOM: allowed by the CSP, unlike inline style attributes
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) el.append(k instanceof Node ? k : String(k));
  return el;
}
const fmt = (n) => (n == null ? "—" : Number(n).toLocaleString());
const pct = (x) => (x == null ? null : (x * 100).toFixed(1) + " %");
const na = (text) => h("span", { class: "na" }, text || "No measurements yet");

async function api(path, opts) {
  const r = await fetch("/api/v1" + path, Object.assign({ headers: { Accept: "application/json" } }, opts));
  const body = await r.json().catch(() => ({}));
  if (!r.ok) {
    const e = new Error(body.error || `request failed (${r.status})`);
    e.setup = !!body.setup_required;
    e.login = !!body.login_required;
    throw e;
  }
  return body;
}

function duration(s) {
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d} d ${hh} h` : hh ? `${hh} h ${m} min` : `${m} min ${s % 60} s`;
}

function page(title, lede, ...body) {
  return [h("h1", {}, title), lede ? h("p", { class: "lede" }, lede) : null, ...body];
}

// ---------- screens ----------
const SCREENS = {
  async overview() {
    const [health, s, cache, ups] = await Promise.all([api("/health"), api("/dns/stats"), api("/cache/stats"), api("/dns/upstreams")]);
    const parts = [
      ["blocked", "Blocked", s.blocked],
      ["cached", "Answered from cache", s.cache_hits],
      ["forwarded", "Forwarded to upstream", s.forwarded],
      ["failed", "Failed", s.upstream_failures],
    ];
    const bar = s.queries
      ? h("div", { class: "flow-bar", role: "img", "aria-label": parts.map((p) => `${p[1]} ${p[2]}`).join(", ") },
          parts.filter((p) => p[2] > 0).map((p) => h("span", { class: "seg-" + p[0], grow: p[2] })))
      : h("div", { class: "flow-bar", "aria-hidden": "true" });
    const healthy = ups.filter((u) => u.healthy).length;
    return page("Overview", "What happened to the DNS queries this server received since it started.",
      h("section", { class: "flow", "aria-label": "Query pipeline" },
        h("div", { class: "flow-total num" }, fmt(s.queries), h("small", {}, s.queries === 1 ? "query received" : "queries received")),
        bar,
        h("ul", { class: "flow-legend" }, parts.map((p) => h("li", {}, h("i", { class: "seg-" + p[0] }), h("b", {}, fmt(p[2])), h("span", {}, p[1])))),
        s.queries ? null : h("p", { class: "note" }, "No queries yet. Point a device's DNS at this server, or test with: dig @127.0.0.1 example.com")),
      h("dl", { class: "facts" },
        fact("Service", h("span", {}, h("span", { class: "dot " + (health.status === "ok" ? "ok" : "warn") }), health.status === "ok" ? "Running" : "Degraded")),
        fact("Upstream resolvers", `${healthy} of ${ups.length} healthy`),
        fact("Cache hit ratio", cache.enabled ? (pct(cache.stats.hit_ratio) || na()) : na("Cache disabled")),
        fact("Cache entries", cache.enabled ? `${fmt(cache.stats.entries)} of ${fmt(cache.stats.capacity)}` : "—"),
        fact("Failovers", fmt(s.failovers)),
        fact("Uptime", duration(health.uptime_secs)),
        fact("Version", health.version)));
  },

  async dns() {
    const ups = await api("/dns/upstreams");
    return page("DNS Intelligence", "Upstream resolvers in order of preference. AEROLITH fails over to the next one when a resolver stops answering, and returns to it once it recovers.",
      h("table", {},
        h("thead", {}, h("tr", {}, h("th", {}, "Resolver"), h("th", {}, "Address"), h("th", {}, "Protocol"), h("th", {}, "State"),
          h("th", { class: "r" }, "Queries"), h("th", { class: "r" }, "Failures"), h("th", { class: "r" }, "Avg. response"))),
        h("tbody", {}, ups.map((u) => h("tr", {},
          h("td", {}, u.name), h("td", { class: "num" }, u.address), h("td", {}, u.protocol.toUpperCase()),
          h("td", {}, h("span", { class: "dot " + (u.healthy ? "ok" : "bad") }), u.healthy ? "Healthy" : `Unhealthy (${u.consecutive_failures} failures)`),
          h("td", { class: "r" }, fmt(u.queries)), h("td", { class: "r" }, fmt(u.failures)),
          h("td", { class: "r" }, u.avg_latency_ms == null ? na() : u.avg_latency_ms.toFixed(1) + " ms"))))),
      h("p", { class: "note" }, "Response time is measured on real queries this server forwarded. It is DNS resolution time only, not your connection's ping. Benchmarking and automatic resolver selection, DNS over HTTPS and DNS over TLS are not available yet."));
  },

  async protection() {
    const sum = await api("/filter/summary");
    const out = h("div", { class: "verdict", "aria-live": "polite" });
    const input = h("input", { type: "text", name: "domain", placeholder: "ads.example.com", "aria-label": "Domain to check", autocomplete: "off", spellcheck: "false" });
    async function check(ev) {
      ev.preventDefault();
      out.replaceChildren();
      try {
        const r = await api("/filter/explain?domain=" + encodeURIComponent(input.value.trim()));
        out.append(explain(r));
      } catch (e) { out.append(h("p", { class: "err" }, e.message)); }
    }
    return page("DNS Protection", `${fmt(sum.blocked_domains)} domains are blocked, together with all of their subdomains.`,
      h("div", { class: "panel" },
        h("form", { class: "inline", onsubmit: check }, input, h("button", { type: "submit" }, "Check domain")),
        out),
      h("p", { class: "note" }, "Order of precedence: your allowlist, your denylist, exceptions in lists, then list rules. DNS filtering cannot remove ads served from the same domain as the content."));
  },

  async blocklists() {
    const sum = await api("/filter/summary");
    const rows = sum.lists.map((l) => h("tr", {},
      h("td", {}, l.name), h("td", { class: "r" }, fmt(l.report.rules)), h("td", { class: "r" }, fmt(l.report.duplicates)),
      h("td", { class: "r" }, fmt(l.report.malformed)), h("td", { class: "r" }, fmt(l.report.unsupported)), h("td", { class: "r" }, fmt(l.report.lines))));
    return page("Blocklist Sources", "Lists loaded when the service started, with what was found in each.",
      sum.lists.length
        ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "List"), h("th", { class: "r" }, "Rules"), h("th", { class: "r" }, "Duplicates"),
            h("th", { class: "r" }, "Malformed"), h("th", { class: "r" }, "Unsupported"), h("th", { class: "r" }, "Lines"))), h("tbody", {}, rows))
        : h("p", { class: "empty" }, "No lists are loaded. Add a [[filter.lists]] entry to /etc/aerolith/aerolith.toml and restart the service."),
      h("p", { class: "note" }, "Downloading lists from the internet, scheduled updates and restoring earlier versions are not available yet. Lists are read from local files."));
  },

  async cache() {
    const c = await api("/cache/stats");
    if (!c.enabled) return page("Cache Intelligence", "The cache is turned off in the configuration ([cache] enabled = false).");
    const s = c.stats;
    const msg = h("span", { class: "toast", role: "status" });
    const btn = h("button", { class: "quiet", type: "button", onclick: async () => {
      btn.disabled = true;
      try { const r = await api("/cache/clear", { method: "POST" }); msg.textContent = `Cleared ${fmt(r.cleared_entries)} entries`; }
      catch (e) { msg.textContent = e.message; msg.className = "err"; }
      btn.disabled = false;
    } }, "Clear cache");
    const types = Object.entries(s.per_type).sort((a, b) => (b[1].hits + b[1].misses) - (a[1].hits + a[1].misses));
    return page("Cache Intelligence", "Answers are kept for exactly as long as their TTL allows — never longer. Cleanup starts at 70 % full and evicts the least recently used entries above 85 %.",
      h("dl", { class: "facts" },
        fact("Entries", `${fmt(s.entries)} of ${fmt(s.capacity)}`), fact("Utilisation", s.utilization_pct.toFixed(1) + " %"),
        fact("Hit ratio", pct(s.hit_ratio) || na()), fact("Hits / misses", `${fmt(s.hits)} / ${fmt(s.misses)}`),
        fact("Evictions", fmt(s.evictions)), fact("Expired removed", fmt(s.expired_removed)),
        fact("Approx. memory", (s.approx_bytes / 1024).toFixed(1) + " KiB"), fact("Cleanup runs", fmt(s.cleanups))),
      h("h3", {}, "By record type"),
      types.length
        ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Type"), h("th", { class: "r" }, "Hits"), h("th", { class: "r" }, "Misses"))),
            h("tbody", {}, types.map(([t, v]) => h("tr", {}, h("td", {}, RTYPES[t] || "TYPE" + t), h("td", { class: "r" }, fmt(v.hits)), h("td", { class: "r" }, fmt(v.misses))))))
        : h("p", { class: "empty" }, "No lookups yet."),
      h("p", {}, btn, msg));
  },

  async activity() {
    const rows = await api("/journal?limit=100");
    return page("Activity Log", "Every change AEROLITH makes to its configuration or to the system, with the reason and the previous state.",
      rows.length
        ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "When"), h("th", {}, "Component"), h("th", {}, "Change"), h("th", {}, "Reason"), h("th", {}, "Result"))),
            h("tbody", {}, rows.map((r) => h("tr", {}, h("td", { class: "num" }, new Date(r.ts_unix * 1000).toLocaleString()), h("td", {}, r.component),
              h("td", {}, r.action), h("td", {}, r.reason), h("td", {}, r.status.replace("_", " "))))))
        : h("p", { class: "empty" }, "No changes recorded yet."));
  },
};
const LIVE = new Set(["overview", "dns", "cache"]);

function fact(label, value) { return h("div", {}, h("dt", {}, label), h("dd", {}, value)); }

function explain(r) {
  const res = r.result;
  if (res.decision === "allow" && !res.because) return h("p", {}, h("strong", { class: "allow" }, r.domain), " is not blocked. No rule matches it.");
  const b = res.because;
  const where = b.origin.source_type === "list" ? `list “${b.origin.list}”, line ${b.origin.line}`
    : b.origin.source_type === "user_deny" ? "your denylist" : "your allowlist";
  return h("p", {}, h("strong", { class: res.decision }, r.domain), res.decision === "block" ? " is blocked" : " is allowed",
    ` by the rule “${b.rule}” in ${where}`, b.matched !== r.domain ? ` (it matches the parent domain ${b.matched}).` : ".");
}

// ---------- shell ----------
function buildNav(current) {
  const groups = document.getElementById("nav-groups");
  groups.replaceChildren(...NAV.map(([title, items]) => [
    h("h2", {}, title),
    ...items.map(([id, label]) => {
      const off = !(id in SCREENS);
      return h("a", { href: "#" + id, class: off ? "off" : null, "aria-current": id === current ? "page" : null },
        label, off ? h("small", {}, "Not available yet") : null);
    }),
  ]).flat());
}

async function render(first) {
  clearTimeout(timer);
  const id = location.hash.slice(1) || "overview";
  const main = document.getElementById("main");
  buildNav(id);
  const label = NAV.flatMap((g) => g[1]).find((i) => i[0] === id)?.[1] || "Not found";
  document.title = `${label} — AEROLITH Server`;
  try {
    if (SCREENS[id]) main.replaceChildren(...(await SCREENS[id]()).filter(Boolean));
    else if (PLANNED[id]) main.replaceChildren(...page(label, null, h("p", { class: "note" }, "Not available yet. When it is, this screen will do the following:"), h("p", { class: "lede" }, PLANNED[id])));
    else main.replaceChildren(...page("Page not found", null, h("p", {}, h("a", { href: "#overview" }, "Go to the overview"))));
    setStatus(true);
  } catch (e) {
    if (e.setup) { setStatus(true); main.replaceChildren(...setupScreen()); return; }
    if (e.login) { setStatus(true); main.replaceChildren(...loginScreen()); return; }
    setStatus(false);
    main.replaceChildren(...page(label, null, h("p", { class: "err" }, "Could not load data from the service: " + e.message)));
  }
  if (!first) main.focus();
  if (LIVE.has(id)) timer = setTimeout(() => render(true), LIVE_MS);
}

function setStatus(ok) {
  const f = document.getElementById("nav-foot");
  f.replaceChildren(h("span", { class: "dot " + (ok ? "ok" : "bad") }), ok ? "Connected to the service" : "Service not reachable");
  api("/auth/status").then((st) => {
    if (st.required && st.authenticated) {
      f.append(h("br"), h("button", { class: "quiet small", type: "button", onclick: async () => {
        await api("/auth/logout", { method: "POST" }).catch(() => {});
        render(false);
      } }, "Log out"));
    }
  }).catch(() => {});
}

function loginScreen() {
  const msg = h("p", { class: "err", role: "alert" });
  const pw = h("input", { type: "password", name: "password", autocomplete: "current-password", "aria-label": "Administrator password", required: true });
  async function submit(ev) {
    ev.preventDefault();
    msg.textContent = "";
    try {
      await api("/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: pw.value }) });
      render(false);
    } catch (e) { msg.textContent = e.message; pw.select(); }
  }
  setTimeout(() => pw.focus(), 0);
  return page("Log in", "Enter the administrator password for this server.",
    h("div", { class: "panel login" }, h("form", { class: "inline", onsubmit: submit }, pw, h("button", { type: "submit" }, "Log in")), msg));
}

function setupScreen() {
  return page("Set an administrator password", "The web interface is locked until an administrator password exists. Run this on the server, then reload this page:",
    h("pre", { class: "code" }, "sudo -u aerolith /opt/aerolith/bin/aerolithd \\\n  --config /etc/aerolith/aerolith.toml set-admin-password"),
    h("p", { class: "note" }, "The password is stored only as an argon2id hash on the server. It needs at least 10 characters."));
}

window.addEventListener("hashchange", () => render(false));
render(true);
