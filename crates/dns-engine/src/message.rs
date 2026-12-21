//! Helpers for building and inspecting DNS messages.
use hickory_proto::op::{Edns, Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Minimum UDP payload every resolver must accept (RFC 1035).
pub const MIN_UDP_PAYLOAD: u16 = 512;
/// Largest UDP payload we advertise / honour (DNS Flag Day 2020 recommendation).
pub const MAX_UDP_PAYLOAD: u16 = 1232;

/// Response skeleton mirroring the request's id, opcode, RD/CD flags, question and EDNS presence.
pub fn response_for(req: &Message, rcode: ResponseCode) -> Message {
    let mut m = Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
    m.metadata.recursion_desired = req.metadata.recursion_desired;
    m.metadata.recursion_available = true;
    m.metadata.checking_disabled = req.metadata.checking_disabled;
    m.metadata.response_code = rcode;
    for q in &req.queries {
        m.add_query(q.clone());
    }
    if let Some(e) = &req.edns {
        let mut edns = Edns::new();
        edns.set_max_payload(MAX_UDP_PAYLOAD);
        edns.set_dnssec_ok(e.flags().dnssec_ok);
        m.set_edns(edns);
    }
    m
}

pub fn error_for_id(id: u16, rcode: ResponseCode) -> Message {
    Message::error_msg(id, OpCode::Query, rcode)
}

/// Synthesised answer for a blocked name.
pub fn blocked_response(req: &Message, nxdomain: bool, ttl: u32) -> Message {
    if nxdomain {
        return response_for(req, ResponseCode::NXDomain);
    }
    let mut m = response_for(req, ResponseCode::NoError);
    if let Some(q) = req.queries.first() {
        let rdata = match q.query_type() {
            RecordType::A => Some(RData::A(A(Ipv4Addr::UNSPECIFIED))),
            RecordType::AAAA => Some(RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED))),
            _ => None, // NODATA for other types
        };
        if let Some(r) = rdata {
            m.add_answer(Record::from_rdata(q.name().clone(), ttl, r));
        }
    }
    m
}

/// Cacheable TTL of an upstream response, per RFC 2308 for negative answers. None = don't cache.
pub fn cacheable_ttl(m: &Message) -> Option<u32> {
    if m.metadata.truncation {
        return None;
    }
    match m.metadata.response_code {
        ResponseCode::NoError if !m.answers.is_empty() => m.answers.iter().map(|r| r.ttl).min(),
        ResponseCode::NoError | ResponseCode::NXDomain => m.authorities.iter().find_map(|r| match &r.data {
            RData::SOA(soa) => Some(r.ttl.min(soa.minimum)),
            _ => None,
        }),
        _ => None,
    }
}

/// Reduce every TTL in the message by `elapsed` seconds (used when serving from cache).
pub fn age_ttls(m: &mut Message, elapsed: u32) {
    let age = |rs: &mut Vec<Record>| {
        for r in rs.iter_mut() {
            let t = r.ttl.saturating_sub(elapsed);
            r.ttl = t;
        }
    };
    age(&mut m.answers);
    age(&mut m.authorities);
    age(&mut m.additionals);
}

/// Encode for UDP: if larger than the client's payload limit, return a truncated (TC) answer.
pub fn encode_udp(m: &Message, client_payload: u16) -> Option<Vec<u8>> {
    let limit = client_payload.clamp(MIN_UDP_PAYLOAD, MAX_UDP_PAYLOAD) as usize;
    let bytes = m.to_vec().ok()?;
    if bytes.len() <= limit {
        return Some(bytes);
    }
    let mut t = m.clone();
    t.answers.clear();
    t.authorities.clear();
    t.additionals.clear();
    t.metadata.truncation = true;
    t.to_vec().ok()
}

pub fn client_payload(req: &Message) -> u16 {
    req.edns.as_ref().map(|e| e.max_payload()).unwrap_or(MIN_UDP_PAYLOAD)
}
