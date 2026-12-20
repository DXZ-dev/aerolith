//! Network doctor: reads what AEROLITH has measured and says, in plain words, what is fine, what
//! is not, why it matters and what to do. Every finding carries the evidence it is based on;
//! when nothing has been measured it says so instead of guessing.
use super::{alerts, games, Control, Ctl};
use aerolith_core::journal::now_unix;
use axum::extract::{Query, State};
use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Serialize, Clone)]
pub struct Finding {
    /// ok | info | warn | bad
    pub severity: &'static str,
    pub area: &'static str,
    pub title: String,
    pub evidence: String,
    pub advice: Option<String>,
}

fn f(severity: &'static str, area: &'static str, title: impl Into<String>, evidence: impl Into<String>, advice: Option<&str>) -> Finding {
    Finding {
        severity,
        area,
        title: title.into(),
        evidence: evidence.into(),
        advice: advice.map(str::to_string),
    }
}

fn med(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    Some(v[v.len() / 2])
}

impl Control {
    pub(super) fn findings(&self) -> Vec<Finding> {
        let mut out = vec![];
        let now = now_unix();

        // --- DNS resolvers
        let ups = self.resolver.upstreams().status();
        let healthy = ups.iter().filter(|u| u.healthy).count();
        if ups.is_empty() || healthy == 0 {
            out.push(f(
                "bad",
                "DNS",
                "No DNS resolver is answering",
                format!("0 of {} resolvers respond", ups.len()),
                Some("Check that this server has internet access. AEROLITH keeps trying and will switch back on its own."),
            ));
        } else if healthy < ups.len() {
            out.push(f(
                "warn",
                "DNS",
                format!("{} of {} resolvers are not answering", ups.len() - healthy, ups.len()),
                ups.iter()
                    .filter(|u| !u.healthy)
                    .map(|u| u.name.clone())
                    .collect::<Vec<_>>()
                    .join(", "),
                Some("Traffic uses the ones that work. The automatic selection will drop a resolver that keeps failing."),
            ));
        } else {
            let enc = ups.iter().any(|u| u.protocol.encrypted());
            out.push(f(
                "ok",
                "DNS",
                format!("{healthy} resolver{} answering", if healthy == 1 { "" } else { "s" }),
                if enc {
                    "At least one uses encrypted DNS."
                } else {
                    "DNS questions leave this server unencrypted."
                },
                if enc {
                    None
                } else {
                    Some("Turn on encrypted DNS in DNS Intelligence so your provider cannot read or change the lookups.")
                },
            ));
        }

        // --- measured latency and loss
        let health = self.health.view();
        let hist = health["history"].as_array().cloned().unwrap_or_default();
        let dns: Vec<f64> = hist.iter().filter_map(|h| h["dns_ms"].as_f64()).collect();
        let net: Vec<f64> = hist.iter().filter_map(|h| h["net_ms"].as_f64()).collect();
        let gw: Vec<f64> = hist.iter().filter_map(|h| h["gateway_ms"].as_f64()).collect();
        let lost = hist.iter().filter(|h| h["ok"] == false).count();
        if hist.len() >= 10 {
            if lost * 100 / hist.len() >= 5 {
                out.push(f("bad", "Internet", "The internet connection drops", format!("{lost} of the last {} checks reached nothing", hist.len()), Some("If the router is on Wi-Fi to the server, use a cable. Otherwise restart the modem and, if it continues, contact your provider with these numbers.")));
            }
            if let (Some(g), Some(n)) = (med(gw.clone()), med(net.clone())) {
                if g > 15.0 {
                    out.push(f("warn", "Local network", "Slow answers from your router", format!("median {g:.0} ms to the router, {n:.0} ms to the internet"), Some("The problem is inside your home network: a weak Wi-Fi link or a busy router, not your provider. Move this server to a cable or check the router.")));
                } else if n > 80.0 {
                    out.push(f(
                        "warn",
                        "Internet",
                        "The internet is slow to answer",
                        format!("median {n:.0} ms to the internet, {g:.1} ms to the router"),
                        Some("Your router is fine, so the delay is on your provider's side or beyond. Changing DNS will not fix it."),
                    ));
                } else {
                    out.push(f(
                        "ok",
                        "Internet",
                        "Connection delay is normal",
                        format!("median {n:.0} ms to the internet, {g:.1} ms to the router"),
                        None,
                    ));
                }
            }
            if let Some(d) = med(dns) {
                if d > 100.0 {
                    out.push(f("warn", "DNS", "DNS lookups are slow", format!("median {d:.0} ms"), Some("Open DNS Intelligence and run a scan: AEROLITH switches to the fastest resolver by itself, and the cache hides the delay for names you use often.")));
                }
            }
        } else {
            out.push(f(
                "info",
                "Internet",
                "Still measuring",
                format!("{} of 10 checks done", hist.len()),
                None,
            ));
        }

        // --- bufferbloat (only if someone ran it)
        if let Ok(v) = serde_json::to_value(self.bloat.view()) {
            if v["state"] == "done" {
                let r = &v["result"];
                let age = now - v["ran_unix"].as_i64().unwrap_or(now);
                let grade = r["grade"].as_str().unwrap_or("—");
                if r["needs_fix"] == true {
                    out.push(f("warn", "Internet", format!("Delay rises when the line is busy (grade {grade})"), format!("measured {} ago: +{:?} ms downloading, +{:?} ms uploading", age_text(age), r["down_added_ms"], r["up_added_ms"]), Some("Turn on the smart queue (SQM/QoS) in your router at about 90% of your speed, or use the guided setup in Bandwidth. Games and calls improve most.")));
                } else {
                    out.push(f(
                        "ok",
                        "Internet",
                        format!("The line holds up when busy (grade {grade})"),
                        format!("measured {} ago", age_text(age)),
                        None,
                    ));
                }
            } else {
                out.push(f(
                    "info",
                    "Internet",
                    "Busy-line test not run yet",
                    "It shows whether games lag while someone downloads.",
                    Some("Run the bufferbloat test in Diagnostics when nobody else is using the network."),
                ));
            }
        }

        // --- connection type
        if let Some(n) = self.netcheck.lock().clone() {
            match n["verdict"].as_str() {
                Some("cgnat") => out.push(f(
                    "warn",
                    "Provider",
                    "Your provider shares one public address between customers (CGNAT)",
                    n["path"]["detail"].as_str().unwrap_or("").to_string(),
                    Some("Ask the provider for a public IPv4 address, or use IPv6. Opening ports in the router will not work."),
                )),
                Some("double_nat") => out.push(f(
                    "warn",
                    "Local network",
                    "Two routers in a row (double NAT)",
                    n["path"]["detail"].as_str().unwrap_or("").to_string(),
                    Some("Put the provider's modem in bridge mode, or keep a single router."),
                )),
                Some("inconclusive") => out.push(f(
                    "info",
                    "Provider",
                    "Cannot tell from here whether there is CGNAT",
                    n["path"]["detail"].as_str().unwrap_or("").to_string(),
                    Some("Compare the WAN address in your router with the public address AEROLITH sees (Diagnostics → Connection type)."),
                )),
                _ => {}
            }
            if n["nat_mapping"]["kind"] == "per_destination" {
                out.push(f(
                    "warn",
                    "Games",
                    "Strict NAT: consoles and voice chat may fail to connect",
                    n["nat_mapping"]["detail"].as_str().unwrap_or("").to_string(),
                    Some("Look for a NAT type or UPnP setting in the router."),
                ));
            }
            if n["ipv6"]["works"] == false {
                out.push(f(
                    "info",
                    "Provider",
                    "IPv6 is not available",
                    "No working global IPv6 address on this server.",
                    Some("If your provider offers IPv6, enabling it in the router can reduce delay to large services."),
                ));
            }
        }

        // --- games measured
        for (name, grade, avg) in games::tested() {
            if matches!(grade, "Poor" | "Fair" | "Unreachable") {
                out.push(f(if grade == "Fair" { "warn" } else { "bad" }, "Games", format!("{name}: connection quality {}", grade.to_lowercase()), avg.map_or("no reply".to_string(), |a| format!("average {a} ms")), Some("Compare with the other games: if only this one is bad, the publisher's route is the cause; if all are, see Internet above.")));
            }
        }

        // --- protection
        let sys_blocked = self.resolver.filter().blocked_domains();
        if sys_blocked == 0 {
            out.push(f(
                "warn",
                "Protection",
                "No blocklist is active",
                "0 domains are blocked.",
                Some("Add a list in Blocklist Sources to block ads, trackers and malware."),
            ));
        } else {
            out.push(f(
                "ok",
                "Protection",
                "Blocking is on",
                format!("{sys_blocked} domains blocked"),
                None,
            ));
        }
        let rl = self.resolver.stats().rate_limited;
        if rl > 0 {
            out.push(f(
                "warn",
                "Devices",
                "A device sent too many lookups and some were dropped",
                format!("{rl} queries dropped by the per-device limit"),
                Some("See Unusual behaviour below, or raise the limit in Settings → Protection options."),
            ));
        }

        // --- devices that skip this server
        let up_secs = self.started.elapsed().as_secs();
        if up_secs > 3600 {
            let used: std::collections::HashSet<String> = self.resolver.clients().snapshot().keys().map(|k| k.to_string()).collect();
            let own: Vec<String> = if_addrs::get_if_addrs()
                .unwrap_or_default()
                .iter()
                .map(|i| i.ip().to_string())
                .collect();
            let gw = crate::insight::default_gateway().map(|(g, _)| g.to_string());
            let silent: Vec<String> = crate::insight::arp_table()
                .into_iter()
                .filter(|n| {
                    let ip = n.ip.to_string();
                    !used.contains(&ip) && !own.contains(&ip) && gw.as_deref() != Some(ip.as_str())
                })
                .map(|n| n.ip.to_string())
                .collect();
            if !silent.is_empty() {
                out.push(f("info", "Devices", format!("{} device{} on the network never asked this server for DNS", silent.len(), if silent.len() == 1 { "" } else { "s" }), silent.join(", "), Some("They may use another DNS, an app with its own secure DNS, or a router that was not changed. Point the router's DHCP DNS at this server so all devices use it.")));
            }
        }

        // --- devices that appear to use their own secure DNS
        {
            let snap = self.resolver.clients().snapshot();
            let mut own: Vec<String> = snap
                .iter()
                .filter(|(_, c)| c.own_dns.iter().any(|p| *p != "Firefox secure-DNS check"))
                .map(|(ip, c)| {
                    let who: Vec<&str> = c.own_dns.iter().copied().filter(|p| *p != "Firefox secure-DNS check").collect();
                    format!("{} ({})", self.label_for(*ip), who.join(", "))
                })
                .collect();
            own.sort();
            if !own.is_empty() {
                out.push(f(
                    "warn",
                    "Devices",
                    format!("{} device{} looked up a secure-DNS provider", own.len(), if own.len() == 1 { "" } else { "s" }),
                    own.join("; "),
                    Some("They are probably using that resolver instead of this server, so blocking and limits may not reach them. Turn off “Private DNS” (Android) or secure DNS in the browser, or add the DNS/VPN/proxy bypass list in Blocklist sources."),
                ));
            }
        }

        // --- backups
        match super::backup::list(&self.data_dir).first() {
            Some(b) if now - b.ts < 3 * 86_400 => out.push(f(
                "ok",
                "Maintenance",
                "A recent backup exists",
                format!("last one {} ago", age_text(now - b.ts)),
                None,
            )),
            Some(b) => out.push(f(
                "warn",
                "Maintenance",
                "The last backup is old",
                format!("{} ago", age_text(now - b.ts)),
                Some("Make one in Settings → Backups; daily backups should be automatic."),
            )),
            None => {
                if up_secs > 86_400 {
                    out.push(f(
                        "warn",
                        "Maintenance",
                        "There is no backup",
                        "No backup has been made.",
                        Some("Make one in Settings → Backups."),
                    ));
                }
            }
        }

        // --- unusual behaviour in the last day
        for a in alerts::recent_anomalies().into_iter().filter(|a| now - a.ts < 86_400).take(5) {
            out.push(f(
                "warn",
                "Devices",
                format!("Unusual behaviour: {}", a.device),
                format!("{}: {} ({} ago)", a.what, a.detail, age_text(now - a.ts)),
                Some("Check what that device is doing. A burst can be an update or a backup; many names that do not exist can be malware."),
            ));
        }
        out
    }

    fn doctor_view(&self) -> Value {
        let fs = self.findings();
        let count = |s: &str| fs.iter().filter(|x| x.severity == s).count();
        let (bad, warn) = (count("bad"), count("warn"));
        let summary = if bad > 0 {
            format!(
                "{bad} problem{} need{} attention",
                if bad == 1 { "" } else { "s" },
                if bad == 1 { "s" } else { "" }
            )
        } else if warn > 0 {
            format!("Working, with {warn} thing{} to improve", if warn == 1 { "" } else { "s" })
        } else {
            "Everything measured looks healthy".to_string()
        };
        json!({ "summary": summary, "bad": bad, "warn": warn, "findings": fs, "alerts": alerts::recent(None, 20), "anomalies": alerts::recent_anomalies() })
    }

    /// The report as plain text for a message.
    pub(super) fn report_text(&self, days: i64) -> String {
        let r = self.report_view(days);
        let n = |k: &str| r[k].as_i64().unwrap_or(0);
        let mut t = format!(
            "Last {} days: {} lookups, {} blocked{}, {} answered from cache{}.\n",
            r["days"],
            n("queries"),
            n("blocked"),
            r["blocked_share"].as_f64().map(|p| format!(" ({p}%)")).unwrap_or_default(),
            n("cache_hits"),
            r["cache_share"].as_f64().map(|p| format!(" ({p}%)")).unwrap_or_default(),
        );
        if n("queries") == 0 {
            t.push_str("No statistics are stored for this period yet.\n");
        }
        if let Some(d) = r["devices_since_start"].as_array().filter(|d| !d.is_empty()) {
            t.push_str("Busiest devices since the service started: ");
            t.push_str(
                &d.iter()
                    .take(3)
                    .map(|x| format!("{} ({})", x["name"].as_str().unwrap_or("?"), x["queries"]))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            t.push_str(".\n");
        }
        match r["things_to_improve"].as_array() {
            Some(a) if !a.is_empty() => {
                t.push_str("To look at:\n");
                for x in a.iter().take(5) {
                    t.push_str(&format!("- {}\n", x["title"].as_str().unwrap_or("")));
                }
            }
            _ => t.push_str("Nothing needs attention.\n"),
        }
        t
    }

    fn report_view(&self, days: i64) -> Value {
        let days = days.clamp(1, 30);
        let now = now_unix();
        let from = (now - days * 86_400) / 3600 * 3600;
        let rows = self.storage.dns_stats_since(from).unwrap_or_default();
        let (mut q, mut b, mut c, mut fl) = (0i64, 0i64, 0i64, 0i64);
        let mut per_day: std::collections::BTreeMap<i64, (i64, i64)> = Default::default();
        let mut busiest: Option<(i64, i64)> = None;
        for (hour, qq, bb, cc, ff) in &rows {
            q += qq;
            b += bb;
            c += cc;
            fl += ff;
            let e = per_day.entry(hour / 86_400).or_default();
            e.0 += qq;
            e.1 += bb;
            if busiest.is_none_or(|(_, m)| *qq > m) {
                busiest = Some((*hour, *qq));
            }
        }
        let clients = self.resolver.clients().snapshot();
        let mut top: Vec<(String, u64, u64)> = clients.iter().map(|(ip, s)| (self.label_for(*ip), s.queries, s.blocked)).collect();
        top.sort_by_key(|t| std::cmp::Reverse(t.1));
        let findings = self.findings();
        json!({
            "days": days, "from_unix": from, "to_unix": now,
            "queries": q, "blocked": b, "cache_hits": c, "failures": fl,
            "blocked_share": (q > 0).then(|| (b as f64 / q as f64 * 1000.0).round() / 10.0),
            "cache_share": (q > 0).then(|| (c as f64 / q as f64 * 1000.0).round() / 10.0),
            "busiest_hour": busiest.map(|(h, n)| json!({ "hour_unix": h, "queries": n })),
            "daily": per_day.into_iter().map(|(d, (qq, bb))| json!({ "day_unix": d * 86_400, "queries": qq, "blocked": bb })).collect::<Vec<_>>(),
            "devices_since_start": top.iter().take(8).map(|(n, qq, bb)| json!({ "name": n, "queries": qq, "blocked": bb })).collect::<Vec<_>>(),
            "things_to_improve": findings.iter().filter(|x| matches!(x.severity, "warn" | "bad")).collect::<Vec<_>>(),
            "data_note": if rows.is_empty() { "No statistics are stored for this period yet." } else { "Totals come from hourly counters saved by the server; the device list covers the time since the service last started." },
        })
    }
}

fn esc(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            c => c.to_string(),
        })
        .collect()
}

fn day_label(ts: i64) -> String {
    super::qlog::chrono_like(ts)
        .map(|s| s.chars().take(10).collect())
        .unwrap_or_default()
}

/// A self-contained page (no scripts, no external files) that prints well; "Save as PDF" in the browser makes a PDF.
fn report_html(r: &Value, alerts: &[alerts::AlertRecord], host: &str) -> String {
    let n = |k: &str| r[k].as_i64().unwrap_or(0);
    let pct = |k: &str| r[k].as_f64().map_or("no data".to_string(), |p| format!("{p}%"));
    let max_day = r["daily"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|d| d["queries"].as_i64().unwrap_or(0))
        .max()
        .unwrap_or(0)
        .max(1);
    let mut days = String::new();
    for d in r["daily"].as_array().into_iter().flatten() {
        let (q, b) = (d["queries"].as_i64().unwrap_or(0), d["blocked"].as_i64().unwrap_or(0));
        days.push_str(&format!(
            "<tr><td>{}</td><td class=\"r\">{q}</td><td class=\"r\">{b}</td><td><span class=\"bar\" style=\"width:{}%\"></span></td></tr>",
            esc(&day_label(d["day_unix"].as_i64().unwrap_or(0))),
            (q * 100 / max_day).clamp(0, 100)
        ));
    }
    let mut devs = String::new();
    for d in r["devices_since_start"].as_array().into_iter().flatten() {
        devs.push_str(&format!(
            "<tr><td>{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td></tr>",
            esc(d["name"].as_str().unwrap_or("?")),
            d["queries"],
            d["blocked"]
        ));
    }
    let mut todo = String::new();
    for f in r["things_to_improve"].as_array().into_iter().flatten() {
        todo.push_str(&format!(
            "<li><b>{}</b><br><span class=\"s\">{}</span></li>",
            esc(f["title"].as_str().unwrap_or("")),
            esc(f["advice"].as_str().or_else(|| f["evidence"].as_str()).unwrap_or(""))
        ));
    }
    let from = r["from_unix"].as_i64().unwrap_or(0);
    let to = r["to_unix"].as_i64().unwrap_or(0);
    let mut ev = String::new();
    for a in alerts.iter().filter(|a| a.ts >= from).take(30) {
        ev.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&super::qlog::chrono_like(a.ts).unwrap_or_default().replace('T', " ")),
            esc(&a.title),
            esc(&a.text)
        ));
    }
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>AEROLITH report</title><style>\
body{{font:15px/1.5 system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#14202b}}h1{{margin:0}}h2{{margin-top:2rem;border-bottom:1px solid #ccd5dd;padding-bottom:.2rem}}\
.k{{display:flex;gap:1rem;flex-wrap:wrap}}.k div{{flex:1;min-width:150px;border:1px solid #ccd5dd;border-radius:8px;padding:.6rem .8rem}}.k b{{display:block;font-size:1.5rem}}\
table{{border-collapse:collapse;width:100%}}td,th{{padding:.25rem .5rem;border-bottom:1px solid #e4e9ee;text-align:left;vertical-align:top}}.r{{text-align:right}}\
.bar{{display:block;height:.6rem;background:#1c8ab0;border-radius:3px}}.s{{color:#51606d;font-size:.9rem}}.n{{color:#51606d;font-size:.85rem;margin-top:2rem}}@media print{{body{{margin:0}}}}</style></head><body>\
<h1>AEROLITH report</h1><p class=\"s\">Server {} · {} to {} (UTC)</p>\
<div class=\"k\"><div><b>{}</b>lookups</div><div><b>{}</b>blocked ({})</div><div><b>{}</b>answered from cache ({})</div><div><b>{}</b>failed lookups</div></div>\
<h2>Day by day</h2>{}<h2>Busiest devices (since the service last started)</h2>{}<h2>Things to look at</h2>{}<h2>Alerts in this period</h2>{}\
<p class=\"n\">{} Generated by your own AEROLITH server; nothing was sent anywhere.</p></body></html>",
        esc(host),
        esc(&day_label(from)),
        esc(&day_label(to)),
        n("queries"),
        n("blocked"),
        pct("blocked_share"),
        n("cache_hits"),
        pct("cache_share"),
        n("failures"),
        if days.is_empty() { "<p>No statistics are stored for this period yet.</p>".to_string() } else { format!("<table><tr><th>Day</th><th class=\"r\">Lookups</th><th class=\"r\">Blocked</th><th></th></tr>{days}</table>") },
        if devs.is_empty() { "<p>No device activity recorded yet.</p>".to_string() } else { format!("<table><tr><th>Device</th><th class=\"r\">Lookups</th><th class=\"r\">Blocked</th></tr>{devs}</table>") },
        if todo.is_empty() { "<p>Nothing needs attention.</p>".to_string() } else { format!("<ul>{todo}</ul>") },
        if ev.is_empty() { "<p>No alerts were recorded (alerts are kept in memory since the service last started).</p>".to_string() } else { format!("<table>{ev}</table>") },
        esc(r["data_note"].as_str().unwrap_or("")),
    )
}

fn age_text(s: i64) -> String {
    let s = s.max(0);
    if s < 90 {
        "a moment".into()
    } else if s < 5400 {
        format!("{} min", s / 60)
    } else if s < 129_600 {
        format!("{} h", s / 3600)
    } else {
        format!("{} days", s / 86_400)
    }
}

#[derive(Deserialize)]
struct ReportQ {
    days: Option<i64>,
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route("/api/v1/doctor", get(|State(c): State<Ctl>| async move { Json(c.doctor_view()) }))
        .route(
            "/api/v1/report/export",
            get(|State(c): State<Ctl>, Query(q): Query<ReportQ>| async move {
                let r = c.report_view(q.days.unwrap_or(30));
                let host = std::fs::read_to_string("/etc/hostname")
                    .map(|h| h.trim().to_string())
                    .unwrap_or_default();
                let body = report_html(&r, &alerts::recent(None, 100), &host);
                let mut resp: Response = body.into_response();
                let h = resp.headers_mut();
                h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
                h.insert(
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_static("attachment; filename=\"aerolith-report.html\""),
                );
                h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                h.insert(
                    header::CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"),
                );
                resp
            }),
        )
        .route(
            "/api/v1/report",
            get(|State(c): State<Ctl>, Query(q): Query<ReportQ>| async move { Json(c.report_view(q.days.unwrap_or(7))) }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report_page_escapes_everything_it_prints() {
        let r = json!({
            "days": 7, "from_unix": 1_700_000_000, "to_unix": 1_700_600_000, "queries": 10, "blocked": 2, "cache_hits": 3, "failures": 0,
            "blocked_share": 20.0, "cache_share": null,
            "daily": [{"day_unix": 1_700_000_000, "queries": 10, "blocked": 2}],
            "devices_since_start": [{"name": "<script>alert(1)</script>", "queries": 5, "blocked": 1}],
            "things_to_improve": [{"title": "a & b", "advice": "\"quoted\" <b>"}],
            "data_note": "note",
        });
        let a = vec![alerts::AlertRecord {
            ts: 1_700_100_000,
            kind: "dns_down",
            title: "<i>x</i>".into(),
            text: "t".into(),
        }];
        let h = report_html(&r, &a, "host<1>");
        assert!(!h.contains("<script"), "{h}");
        assert!(h.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(h.contains("a &amp; b") && h.contains("&quot;quoted&quot; &lt;b&gt;"));
        assert!(h.contains("host&lt;1&gt;") && h.contains("&lt;i&gt;x&lt;/i&gt;"));
        assert!(h.contains("no data"), "an unmeasured share must say so");
        assert!(h.contains("2023-11-14"));
    }

    #[test]
    fn age_and_median_helpers() {
        assert_eq!(age_text(10), "a moment");
        assert_eq!(age_text(600), "10 min");
        assert_eq!(age_text(7200), "2 h");
        assert_eq!(age_text(3 * 86_400), "3 days");
        assert_eq!(med(vec![3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(med(vec![]), None);
    }
}
