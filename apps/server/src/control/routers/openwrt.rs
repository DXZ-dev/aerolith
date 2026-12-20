//! OpenWrt through its `ubus` JSON-RPC over HTTP(S) (`uhttpd-mod-ubus` with `rpcd`, which every
//! standard image with LuCI has). It logs in with a user, then only calls read methods:
//! `system.board`, `system.info`, `network.device.status` and the DHCP lease / host-hint lists.
use serde_json::{json, Value};
use std::time::Duration;

const NO_SESSION: &str = "00000000000000000000000000000000";

pub struct Read {
    pub board: Value,
    pub info: Value,
    pub devices: Value,
    pub leases: Vec<(String, String, Option<String>)>,
}

async fn rpc(c: &reqwest::Client, url: &str, session: &str, obj: &str, method: &str, args: Value) -> Result<Value, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "call", "params": [session, obj, method, args] });
    let r = c
        .post(format!("{url}/ubus"))
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("could not reach the router: {e}"))?;
    if !r.status().is_success() {
        return Err(format!(
            "the router answered {} (is the ubus web interface installed? package uhttpd-mod-ubus)",
            r.status()
        ));
    }
    let b = r.bytes().await.map_err(|e| e.to_string())?;
    if b.len() > 4 << 20 {
        return Err("the router's answer is too large".into());
    }
    let v: Value = serde_json::from_slice(&b).map_err(|e| format!("not an OpenWrt answer: {e}"))?;
    if let Some(e) = v.get("error") {
        return Err(format!(
            "the router refused the call: {}",
            e.get("message").and_then(Value::as_str).unwrap_or("error")
        ));
    }
    let res = v
        .get("result")
        .and_then(Value::as_array)
        .ok_or("unexpected answer from the router")?;
    match res.first().and_then(Value::as_i64) {
        Some(0) => Ok(res.get(1).cloned().unwrap_or(Value::Null)),
        Some(6) => Err(format!(
            "this user may not call {obj}.{method} (a read-only user needs read access to it)"
        )),
        Some(c) => Err(format!("{obj}.{method} failed with code {c}")),
        None => Err("unexpected answer from the router".into()),
    }
}

pub async fn read(url: &str, user: &str, pass: &str) -> Result<Read, String> {
    let c = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| e.to_string())?;
    let login = rpc(
        &c,
        url,
        NO_SESSION,
        "session",
        "login",
        json!({ "username": user, "password": pass }),
    )
    .await
    .map_err(|e| {
        if e.contains("code 6") || e.contains("may not") {
            "the router refused the user name or password".to_string()
        } else {
            e
        }
    })?;
    let session = login
        .get("ubus_rpc_session")
        .and_then(Value::as_str)
        .ok_or("the router refused the user name or password")?
        .to_string();
    let board = rpc(&c, url, &session, "system", "board", json!({})).await?;
    let info = rpc(&c, url, &session, "system", "info", json!({})).await?;
    let devices = rpc(&c, url, &session, "network.device", "status", json!({})).await?;
    // Names come from the DHCP leases; hosts that use a static address show up in the host hints.
    let mut leases = vec![];
    if let Ok(v) = rpc(&c, url, &session, "luci-rpc", "getDHCPLeases", json!({ "family": 4 })).await {
        for l in v.get("dhcp_leases").and_then(Value::as_array).into_iter().flatten() {
            let (Some(mac), Some(ip)) = (l.get("macaddr").and_then(Value::as_str), l.get("ipaddr").and_then(Value::as_str)) else {
                continue;
            };
            let host = l
                .get("hostname")
                .and_then(Value::as_str)
                .filter(|h| !h.is_empty() && *h != "*")
                .map(str::to_string);
            leases.push((ip.to_string(), mac.to_lowercase(), host));
        }
    }
    if leases.is_empty() {
        if let Ok(Value::Object(m)) = rpc(&c, url, &session, "luci-rpc", "getHostHints", json!({})).await {
            for (mac, h) in m {
                let ip = h
                    .get("ipaddrs")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .and_then(Value::as_str);
                if let Some(ip) = ip {
                    leases.push((
                        ip.to_string(),
                        mac.to_lowercase(),
                        h.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()).map(str::to_string),
                    ));
                }
            }
        }
    }
    Ok(Read {
        board,
        info,
        devices,
        leases,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    use axum::{Json, Router};

    async fn fake() -> String {
        let app: Router = Router::new().route(
            "/ubus",
            post(|Json(b): Json<Value>| async move {
                let p = &b["params"];
                let (sess, obj, method) = (
                    p[0].as_str().unwrap_or(""),
                    p[1].as_str().unwrap_or(""),
                    p[2].as_str().unwrap_or(""),
                );
                let ok = |v: Value| Json(json!({"jsonrpc":"2.0","id":1,"result":[0, v]}));
                let denied = || Json(json!({"jsonrpc":"2.0","id":1,"result":[6]}));
                match (obj, method) {
                    ("session", "login") => {
                        if p[3]["username"] == "aerolith" && p[3]["password"] == "s3cret" {
                            ok(json!({"ubus_rpc_session":"abc123"}))
                        } else {
                            denied()
                        }
                    }
                    _ if sess != "abc123" => denied(),
                    ("system", "board") => {
                        ok(json!({"hostname":"OpenWrt-AP","model":"TP-Link Archer C7","release":{"description":"OpenWrt 23.05.3 r23809"}}))
                    }
                    ("system", "info") => {
                        ok(json!({"uptime":93784,"load":[13107,6553,0],"memory":{"total":125_000_000u64,"free":40_000_000u64}}))
                    }
                    ("network.device", "status") => ok(json!({
                        "br-lan":{"up":true,"type":"bridge","statistics":{"rx_bytes":1_000_000u64,"tx_bytes":2_000_000u64}},
                        "wan":{"up":false,"type":"Network device","statistics":{"rx_bytes":0,"tx_bytes":0}}})),
                    ("luci-rpc", "getDHCPLeases") => ok(json!({"dhcp_leases":[
                        {"macaddr":"AA:BB:CC:00:11:22","ipaddr":"192.168.1.50","hostname":"Pixel-8"},
                        {"macaddr":"AA:BB:CC:00:11:23","ipaddr":"192.168.1.51","hostname":"*"}]})),
                    _ => denied(),
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{a}")
    }

    #[tokio::test]
    async fn logs_in_and_reads_the_router() {
        let url = fake().await;
        let r = read(&url, "aerolith", "s3cret").await.unwrap();
        assert_eq!(r.board["hostname"], "OpenWrt-AP");
        assert_eq!(r.info["memory"]["total"], 125_000_000u64);
        assert_eq!(r.devices["br-lan"]["statistics"]["rx_bytes"], 1_000_000u64);
        assert_eq!(r.leases.len(), 2);
        assert_eq!(
            r.leases[0],
            ("192.168.1.50".into(), "aa:bb:cc:00:11:22".into(), Some("Pixel-8".into()))
        );
        assert_eq!(r.leases[1].2, None, "a lease shown as * has no name");
    }

    #[tokio::test]
    async fn a_wrong_password_is_reported_plainly() {
        let url = fake().await;
        let e = read(&url, "aerolith", "nope").await.err().unwrap();
        assert!(e.contains("refused the user name or password"), "{e}");
        let e = read("http://127.0.0.1:9", "a", "b").await.err().unwrap();
        assert!(e.contains("could not reach"), "{e}");
    }
}
