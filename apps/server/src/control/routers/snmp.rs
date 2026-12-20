//! A small, read-only SNMP v2c client: GET-NEXT only (it can walk a table, it cannot set anything).
//! It reads the standard tables every managed switch and router has: system, interfaces
//! (IF-MIB, with 64-bit counters when the device has them) and the ARP table.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;

const T_INT: u8 = 0x02;
const T_OCT: u8 = 0x04;
const T_NULL: u8 = 0x05;
const T_OID: u8 = 0x06;
const T_SEQ: u8 = 0x30;
const T_GETNEXT: u8 = 0xA1;
const T_RESPONSE: u8 = 0xA2;

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Int(i64),
    Uint(u64),
    Text(Vec<u8>),
    Oid(Vec<u32>),
    Ticks(u64),
    /// noSuchObject / noSuchInstance / endOfMibView
    End,
    Null,
}

fn enc_len(n: usize, out: &mut Vec<u8>) {
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.extend([0x81, n as u8]);
    } else {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    }
}

fn tlv(t: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    enc_len(body.len(), &mut v);
    v.extend(body);
    v
}

fn enc_int(i: i64) -> Vec<u8> {
    let mut b = i.to_be_bytes().to_vec();
    while b.len() > 1 && ((b[0] == 0 && b[1] & 0x80 == 0) || (b[0] == 0xff && b[1] & 0x80 != 0)) {
        b.remove(0);
    }
    tlv(T_INT, &b)
}

pub fn enc_oid(o: &[u32]) -> Vec<u8> {
    let mut b = vec![(o[0] * 40 + o[1]) as u8];
    for &n in &o[2..] {
        let mut chunk = vec![(n & 0x7f) as u8];
        let mut m = n >> 7;
        while m > 0 {
            chunk.push(((m & 0x7f) as u8) | 0x80);
            m >>= 7;
        }
        chunk.reverse();
        b.extend(chunk);
    }
    tlv(T_OID, &b)
}

pub fn parse_oid(s: &str) -> Vec<u32> {
    s.split('.').filter_map(|p| p.parse().ok()).collect()
}

pub fn get_next_request(community: &str, req_id: i32, oid: &[u32]) -> Vec<u8> {
    let vb = tlv(T_SEQ, &[enc_oid(oid), tlv(T_NULL, &[])].concat());
    let pdu = tlv(
        T_GETNEXT,
        &[enc_int(req_id as i64), enc_int(0), enc_int(0), tlv(T_SEQ, &vb)].concat(),
    );
    tlv(T_SEQ, &[enc_int(1), tlv(T_OCT, community.as_bytes()), pdu].concat())
}

/// One TLV: (tag, body, rest).
fn take(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let t = *b.first()?;
    let l = *b.get(1)? as usize;
    let (len, off) = if l < 128 {
        (l, 2)
    } else {
        let n = l & 0x7f;
        if n == 0 || n > 3 {
            return None;
        }
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | *b.get(2 + i)? as usize;
        }
        (v, 2 + n)
    };
    let body = b.get(off..off.checked_add(len)?)?;
    Some((t, body, &b[off + len..]))
}

fn dec_uint(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x))
}

fn dec_int(b: &[u8]) -> i64 {
    let mut v: i64 = if b.first().is_some_and(|x| x & 0x80 != 0) { -1 } else { 0 };
    for x in b {
        v = (v << 8) | i64::from(*x);
    }
    v
}

fn dec_oid(b: &[u8]) -> Vec<u32> {
    let mut out = vec![];
    if let Some(f) = b.first() {
        out.push(u32::from(f / 40));
        out.push(u32::from(f % 40));
    }
    let mut cur = 0u32;
    for x in b.iter().skip(1) {
        cur = (cur << 7) | u32::from(x & 0x7f);
        if x & 0x80 == 0 {
            out.push(cur);
            cur = 0;
        }
    }
    out
}

/// The first variable binding of a response, checking the request id and the error status.
pub fn parse_response(b: &[u8], req_id: i32) -> Result<(Vec<u32>, Val), String> {
    let (t, msg, _) = take(b).ok_or("not an SNMP message")?;
    if t != T_SEQ {
        return Err("not an SNMP message".into());
    }
    let (_, _ver, rest) = take(msg).ok_or("bad message")?;
    let (_, _comm, rest) = take(rest).ok_or("bad message")?;
    let (pt, pdu, _) = take(rest).ok_or("bad message")?;
    if pt != T_RESPONSE {
        return Err("not a response".into());
    }
    let (_, id, rest) = take(pdu).ok_or("bad pdu")?;
    if dec_int(id) != i64::from(req_id) {
        return Err("answer to another request".into());
    }
    let (_, err, rest) = take(rest).ok_or("bad pdu")?;
    if dec_int(err) != 0 {
        return Err(format!("the device reported SNMP error {}", dec_int(err)));
    }
    let (_, _idx, rest) = take(rest).ok_or("bad pdu")?;
    let (_, vbs, _) = take(rest).ok_or("bad pdu")?;
    let (_, vb, _) = take(vbs).ok_or("no variable")?;
    let (ot, oid, rest) = take(vb).ok_or("bad variable")?;
    if ot != T_OID {
        return Err("bad variable".into());
    }
    let (vt, v, _) = take(rest).ok_or("bad variable")?;
    let val = match vt {
        T_INT => Val::Int(dec_int(v)),
        T_OCT => Val::Text(v.to_vec()),
        T_OID => Val::Oid(dec_oid(v)),
        0x41 | 0x42 | 0x46 => Val::Uint(dec_uint(v)),
        0x43 => Val::Ticks(dec_uint(v)),
        0x80..=0x82 => Val::End,
        _ => Val::Null,
    };
    Ok((dec_oid(oid), val))
}

pub struct Client {
    sock: UdpSocket,
    community: String,
    next_id: i32,
}

impl Client {
    pub async fn connect(addr: SocketAddr, community: &str) -> Result<Self, String> {
        let sock = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })
            .await
            .map_err(|e| e.to_string())?;
        sock.connect(addr).await.map_err(|e| e.to_string())?;
        Ok(Self {
            sock,
            community: community.to_string(),
            next_id: 1000,
        })
    }

    async fn next(&mut self, oid: &[u32]) -> Result<(Vec<u32>, Val), String> {
        self.next_id += 1;
        let id = self.next_id;
        let req = get_next_request(&self.community, id, oid);
        let mut buf = vec![0u8; 4096];
        for _ in 0..2 {
            self.sock.send(&req).await.map_err(|e| format!("could not reach the device: {e}"))?;
            match tokio::time::timeout(Duration::from_secs(3), self.sock.recv(&mut buf)).await {
                Ok(Ok(n)) => match parse_response(&buf[..n], id) {
                    Ok(r) => return Ok(r),
                    Err(e) if e == "answer to another request" => continue,
                    Err(e) => return Err(e),
                },
                Ok(Err(e)) => return Err(format!("could not reach the device: {e}")),
                Err(_) => continue,
            }
        }
        Err("the device did not answer (check the address, that SNMP is on, and the community)".into())
    }

    /// Everything under `prefix`, as (suffix, value). Limited to `max` rows.
    pub async fn walk(&mut self, prefix: &[u32], max: usize) -> Result<Vec<(Vec<u32>, Val)>, String> {
        let mut out = vec![];
        let mut cur = prefix.to_vec();
        while out.len() < max {
            let (oid, v) = self.next(&cur).await?;
            if v == Val::End || !oid.starts_with(prefix) || oid.len() <= prefix.len() || oid <= cur {
                break;
            }
            out.push((oid[prefix.len()..].to_vec(), v));
            cur = oid;
        }
        Ok(out)
    }
}

#[derive(Debug, Default)]
pub struct IfRow {
    pub name: String,
    pub up: bool,
    pub admin_down: bool,
    pub rx: u64,
    pub tx: u64,
}

#[derive(Debug, Default)]
pub struct Read {
    pub descr: Option<String>,
    pub name: Option<String>,
    pub uptime_secs: Option<u64>,
    pub ifaces: Vec<IfRow>,
    pub arp: usize,
}

fn text(v: &Val) -> Option<String> {
    match v {
        Val::Text(b) => Some(String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(120).collect()),
        _ => None,
    }
}
fn num(v: &Val) -> Option<u64> {
    match v {
        Val::Uint(u) | Val::Ticks(u) => Some(*u),
        Val::Int(i) => u64::try_from(*i).ok(),
        _ => None,
    }
}

/// Reads the standard tables from a device.
pub async fn read(addr: SocketAddr, community: &str) -> Result<Read, String> {
    let mut c = Client::connect(addr, community).await?;
    let one = |rows: Vec<(Vec<u32>, Val)>| rows.into_iter().next().map(|(_, v)| v);
    let mut r = Read {
        descr: one(c.walk(&parse_oid("1.3.6.1.2.1.1.1"), 1).await?).as_ref().and_then(text),
        name: one(c.walk(&parse_oid("1.3.6.1.2.1.1.5"), 1).await?).as_ref().and_then(text),
        uptime_secs: one(c.walk(&parse_oid("1.3.6.1.2.1.1.3"), 1).await?)
            .as_ref()
            .and_then(num)
            .map(|t| t / 100),
        ..Default::default()
    };
    let col = |rows: Vec<(Vec<u32>, Val)>| -> HashMap<u32, Val> { rows.into_iter().filter_map(|(s, v)| Some((*s.last()?, v))).collect() };
    let descr = col(c.walk(&parse_oid("1.3.6.1.2.1.2.2.1.2"), 512).await?);
    let names = col(c.walk(&parse_oid("1.3.6.1.2.1.31.1.1.1.1"), 512).await.unwrap_or_default());
    let oper = col(c.walk(&parse_oid("1.3.6.1.2.1.2.2.1.8"), 512).await?);
    let admin = col(c.walk(&parse_oid("1.3.6.1.2.1.2.2.1.7"), 512).await?);
    let in32 = col(c.walk(&parse_oid("1.3.6.1.2.1.2.2.1.10"), 512).await?);
    let out32 = col(c.walk(&parse_oid("1.3.6.1.2.1.2.2.1.16"), 512).await?);
    // 64-bit counters (IF-MIB ifXTable) when the device has them: a 32-bit counter wraps in minutes on a fast link.
    let in64 = col(c.walk(&parse_oid("1.3.6.1.2.1.31.1.1.1.6"), 512).await.unwrap_or_default());
    let out64 = col(c.walk(&parse_oid("1.3.6.1.2.1.31.1.1.1.10"), 512).await.unwrap_or_default());
    let mut idx: Vec<u32> = descr.keys().copied().collect();
    idx.sort_unstable();
    for i in idx {
        let pick = |a: &HashMap<u32, Val>, b: &HashMap<u32, Val>| {
            a.get(&i)
                .and_then(num)
                .filter(|v| *v > 0)
                .or_else(|| b.get(&i).and_then(num))
                .unwrap_or(0)
        };
        r.ifaces.push(IfRow {
            name: names
                .get(&i)
                .and_then(text)
                .filter(|n| !n.is_empty())
                .or_else(|| descr.get(&i).and_then(text))
                .unwrap_or_else(|| format!("if{i}")),
            up: oper.get(&i).and_then(num) == Some(1),
            admin_down: admin.get(&i).and_then(num) == Some(2),
            rx: pick(&in64, &in32),
            tx: pick(&out64, &out32),
        });
    }
    r.arp = c.walk(&parse_oid("1.3.6.1.2.1.4.22.1.2"), 4096).await.map(|v| v.len()).unwrap_or(0);
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc_val(t: u8, b: &[u8]) -> Vec<u8> {
        tlv(t, b)
    }

    fn response(id: i32, oid: &[u32], val: Vec<u8>) -> Vec<u8> {
        let vb = tlv(T_SEQ, &[enc_oid(oid), val].concat());
        let pdu = tlv(T_RESPONSE, &[enc_int(id as i64), enc_int(0), enc_int(0), tlv(T_SEQ, &vb)].concat());
        tlv(T_SEQ, &[enc_int(1), tlv(T_OCT, b"public"), pdu].concat())
    }

    /// A tiny agent holding a sorted OID table; answers GET-NEXT like a real one (and refuses other communities).
    async fn agent(table: Vec<(&'static str, Vec<u8>)>, community: &'static str) -> SocketAddr {
        let mut t: Vec<(Vec<u32>, Vec<u8>)> = table.into_iter().map(|(o, v)| (parse_oid(o), v)).collect();
        t.sort_by(|a, b| a.0.cmp(&b.0));
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else { return };
                let (_, msg, _) = take(&buf[..n]).unwrap();
                let (_, _v, rest) = take(msg).unwrap();
                let (_, comm, rest) = take(rest).unwrap();
                if comm != community.as_bytes() {
                    continue; // real devices stay silent on a wrong community
                }
                let (_, pdu, _) = take(rest).unwrap();
                let (_, id, rest) = take(pdu).unwrap();
                let id = dec_int(id) as i32;
                let (_, _e, rest) = take(rest).unwrap();
                let (_, _i, rest) = take(rest).unwrap();
                let (_, vbs, _) = take(rest).unwrap();
                let (_, vb, _) = take(vbs).unwrap();
                let (_, oid, _) = take(vb).unwrap();
                let oid = dec_oid(oid);
                let reply = match t.iter().find(|(o, _)| *o > oid) {
                    Some((o, v)) => response(id, o, v.clone()),
                    None => response(id, &oid, vec![0x82, 0]),
                };
                let _ = sock.send_to(&reply, from).await;
            }
        });
        addr
    }

    fn s(v: &str) -> Vec<u8> {
        enc_val(T_OCT, v.as_bytes())
    }
    fn u(t: u8, n: u64) -> Vec<u8> {
        let mut b = n.to_be_bytes().to_vec();
        while b.len() > 1 && b[0] == 0 {
            b.remove(0);
        }
        if b[0] & 0x80 != 0 && t == 0x42 {
            b.insert(0, 0);
        }
        enc_val(t, &b)
    }

    #[test]
    fn oids_and_integers_round_trip() {
        let o = parse_oid("1.3.6.1.2.1.31.1.1.1.6.1000");
        let e = enc_oid(&o);
        assert_eq!(dec_oid(take(&e).unwrap().1), o);
        for i in [0i64, 1, 127, 128, 255, 65535, -1, -129, 2_000_000_000] {
            let e = enc_int(i);
            assert_eq!(dec_int(take(&e).unwrap().1), i, "{i}");
        }
    }

    #[tokio::test]
    async fn reads_a_switch_over_real_udp() {
        let table = vec![
            ("1.3.6.1.2.1.1.1.0", s("HP 1910 Switch Software")),
            ("1.3.6.1.2.1.1.3.0", u(0x43, 8_640_000)),
            ("1.3.6.1.2.1.1.5.0", s("sw-office")),
            ("1.3.6.1.2.1.2.2.1.2.1", s("GigabitEthernet1/0/1")),
            ("1.3.6.1.2.1.2.2.1.2.2", s("GigabitEthernet1/0/2")),
            ("1.3.6.1.2.1.2.2.1.7.1", enc_int(1)),
            ("1.3.6.1.2.1.2.2.1.7.2", enc_int(2)),
            ("1.3.6.1.2.1.2.2.1.8.1", enc_int(1)),
            ("1.3.6.1.2.1.2.2.1.8.2", enc_int(2)),
            ("1.3.6.1.2.1.2.2.1.10.1", u(0x41, 4_000_000_000)),
            ("1.3.6.1.2.1.2.2.1.10.2", u(0x41, 0)),
            ("1.3.6.1.2.1.2.2.1.16.1", u(0x41, 1_000)),
            ("1.3.6.1.2.1.2.2.1.16.2", u(0x41, 0)),
            ("1.3.6.1.2.1.31.1.1.1.1.1", s("Gi1/0/1")),
            ("1.3.6.1.2.1.31.1.1.1.6.1", u(0x46, 9_000_000_000)),
            ("1.3.6.1.2.1.31.1.1.1.10.1", u(0x46, 7_000_000_000)),
            ("1.3.6.1.2.1.4.22.1.2.1.192.168.1.5", s("abcdef")),
            ("1.3.6.1.2.1.4.22.1.2.1.192.168.1.6", s("abcdeg")),
        ];
        let addr = agent(table, "public").await;
        let r = read(addr, "public").await.unwrap();
        assert_eq!(r.name.as_deref(), Some("sw-office"));
        assert_eq!(r.descr.as_deref(), Some("HP 1910 Switch Software"));
        assert_eq!(r.uptime_secs, Some(86_400));
        assert_eq!(r.ifaces.len(), 2);
        let a = &r.ifaces[0];
        assert_eq!((a.name.as_str(), a.up, a.admin_down), ("Gi1/0/1", true, false));
        assert_eq!(
            (a.rx, a.tx),
            (9_000_000_000, 7_000_000_000),
            "64-bit counters win over wrapping 32-bit ones"
        );
        let b = &r.ifaces[1];
        assert_eq!((b.name.as_str(), b.up, b.admin_down), ("GigabitEthernet1/0/2", false, true));
        assert_eq!(r.arp, 2);
    }

    #[tokio::test]
    async fn a_silent_device_is_reported_plainly() {
        let addr = agent(vec![("1.3.6.1.2.1.1.1.0", s("x"))], "secret").await;
        let e = read(addr, "public").await.unwrap_err();
        assert!(e.contains("did not answer"), "{e}");
    }
}
