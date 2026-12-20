//! DNS over HTTPS (RFC 8484) for your own devices, served on the web interface address at
//! `/dns-query`, plus the status and certificate routes the web interface uses to explain how to
//! point devices at it. Only private-network clients are answered: this is not an open resolver.
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use dns_engine::resolver::Resolver;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

const MAX_QUERY: usize = 4096;

/// Decodes base64url without padding (the `dns` parameter of GET requests).
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // leftover bits must be zero padding
    (acc == 0).then_some(out)
}

fn query_param<'a>(uri: &'a Uri, key: &str) -> Option<&'a str> {
    uri.query()?.split('&').find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
}

async fn dns_query(
    State(resolver): State<Arc<Resolver>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !crate::tls::is_private_client(peer.ip()) {
        return (StatusCode::FORBIDDEN, "private networks only").into_response();
    }
    let wire = match method {
        Method::GET => match query_param(&uri, "dns").and_then(b64url_decode) {
            Some(w) => w,
            None => return (StatusCode::BAD_REQUEST, "missing or invalid dns parameter").into_response(),
        },
        Method::POST => {
            if headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) != Some("application/dns-message") {
                return (StatusCode::UNSUPPORTED_MEDIA_TYPE, "content-type must be application/dns-message").into_response();
            }
            body.to_vec()
        }
        _ => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
    };
    if wire.len() < 12 || wire.len() > MAX_QUERY {
        return (StatusCode::BAD_REQUEST, "bad DNS message").into_response();
    }
    let Some((resp, _)) = resolver.handle_bytes_from(&wire, peer.ip()).await else {
        return (StatusCode::BAD_REQUEST, "bad DNS message").into_response();
    };
    let Ok(out) = resp.to_vec() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let ttl = resp.answers().iter().map(|a| a.ttl()).min().unwrap_or(0).min(3600);
    (
        [
            (header::CONTENT_TYPE, "application/dns-message".to_string()),
            (header::CACHE_CONTROL, format!("max-age={ttl}")),
        ],
        out,
    )
        .into_response()
}

/// `/dns-query`, open to private clients (no login: devices cannot log in).
pub fn public_routes(resolver: Arc<Resolver>) -> Router {
    Router::new()
        .route("/dns-query", get(dns_query).post(dns_query))
        .with_state(resolver)
}

/// Status and certificate download for the web interface (behind the normal login).
pub fn admin_routes(status: Value, cert: Option<PathBuf>, app: shared_api::AppState) -> Router {
    let status = Arc::new(status);
    let cert = Arc::new(cert);
    Router::new()
        .route(
            "/api/v1/encrypted-server",
            get({
                let s = status.clone();
                move || async move { Json((*s).clone()) }
            }),
        )
        .route(
            "/api/v1/encrypted-server/certificate",
            get({
                let c = cert.clone();
                move || async move {
                    match c.as_ref().as_ref().and_then(|p| std::fs::read(p).ok()) {
                        Some(pem) => (
                            [
                                (header::CONTENT_TYPE, "application/x-pem-file"),
                                (header::CONTENT_DISPOSITION, "attachment; filename=\"aerolith.crt\""),
                            ],
                            pem,
                        )
                            .into_response(),
                        None => (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "error": "no certificate (the web interface is not using HTTPS)" })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route("/api/v1/qr", axum::routing::post(qr))
        .route_layer(axum::middleware::from_fn_with_state(app, shared_api::auth::guard))
}

#[derive(serde::Deserialize)]
struct QrBody {
    text: String,
}

/// A QR code (SVG) for a short text, made here so nothing is sent to an outside service.
async fn qr(Json(b): Json<QrBody>) -> Response {
    if b.text.is_empty() || b.text.len() > 400 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "the text must be between 1 and 400 characters" })),
        )
            .into_response();
    }
    match qrcode::QrCode::new(b.text.as_bytes()) {
        Ok(c) => {
            let svg = c
                .render::<qrcode::render::svg::Color>()
                .min_dimensions(220, 220)
                .dark_color(qrcode::render::svg::Color("#0b1620"))
                .light_color(qrcode::render::svg::Color("#ffffff"))
                .build();
            Json(json!({ "svg": svg })).into_response()
        }
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "that text cannot be made into a QR code" })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_base64url() {
        // "www.example.com A" query from RFC 8484 section 4.1.1
        let q = "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB";
        let w = b64url_decode(q).unwrap();
        assert_eq!(w.len(), 33);
        assert_eq!(&w[..4], &[0, 0, 1, 0]);
        assert_eq!(b64url_decode("_-8").unwrap(), vec![0xff, 0xef]);
        assert!(b64url_decode("a+b").is_none());
        assert!(b64url_decode("A").is_none() || b64url_decode("A").unwrap().is_empty());
    }

    #[test]
    fn reads_the_dns_parameter() {
        let u: Uri = "/dns-query?x=1&dns=AAAB".parse().unwrap();
        assert_eq!(query_param(&u, "dns"), Some("AAAB"));
        assert_eq!(query_param(&u, "y"), None);
    }

    use aerolith_core::config::{ApiConfig, Config, TlsMode};
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use std::str::FromStr;

    fn blocked_resolver() -> Arc<Resolver> {
        let mut fb = filter_engine::FilterBuilder::new();
        fb.add_list("t", "ads.blocked.test\n");
        Arc::new(Resolver::new(&Config::default(), fb.build()))
    }

    fn wire(name: &str) -> Vec<u8> {
        let mut m = Message::new();
        m.set_id(0x1234)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        m.to_vec().unwrap()
    }

    #[tokio::test]
    async fn answers_dns_over_https_post_and_get() {
        let app = public_routes(blocked_resolver());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await });
        let c = reqwest::Client::new();
        let url = format!("http://{addr}/dns-query");
        let r = c
            .post(&url)
            .header("content-type", "application/dns-message")
            .body(wire("ads.blocked.test."))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["content-type"], "application/dns-message");
        let m = Message::from_vec(&r.bytes().await.unwrap()).unwrap();
        assert_eq!(m.id(), 0x1234);
        assert!(!m.answers().is_empty(), "a blocked name gets the block answer");
        // GET with the base64url query
        let q = wire("ads.blocked.test.");
        let enc: String = {
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            q.chunks(3)
                .flat_map(|c| {
                    let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
                    let k = c.len() + 1;
                    (0..k).map(move |i| T[((n >> (18 - 6 * i)) & 63) as usize] as char)
                })
                .collect()
        };
        let g = c.get(format!("{url}?dns={enc}")).send().await.unwrap();
        assert_eq!(g.status(), 200);
        assert_eq!(Message::from_vec(&g.bytes().await.unwrap()).unwrap().id(), 0x1234);
        // wrong content type / garbage
        assert_eq!(c.post(&url).body("x").send().await.unwrap().status(), 415);
        assert_eq!(c.get(format!("{url}?dns=!!")).send().await.unwrap().status(), 400);
        let tiny = c
            .post(&url)
            .header("content-type", "application/dns-message")
            .body("abc")
            .send()
            .await
            .unwrap();
        assert_eq!(tiny.status(), 400);
        let _ = ResponseCode::NoError;
    }

    #[tokio::test]
    async fn answers_dns_over_tls_with_the_web_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let api = ApiConfig {
            tls: TlsMode::SelfSigned,
            ..ApiConfig::default()
        };
        let files = crate::tls::prepare(&api, dir.path()).unwrap().unwrap();
        let conf = crate::tls::server_config(&files).unwrap();
        let dot = dns_engine::server::DotServer::start(
            blocked_resolver(),
            &["127.0.0.1:0".parse().unwrap()],
            conf,
            crate::tls::is_private_client,
        )
        .await
        .unwrap();
        // the client trusts exactly that certificate
        let mut roots = rustls::RootCertStore::empty();
        use rustls::pki_types::pem::PemObject;
        for c in rustls::pki_types::CertificateDer::pem_file_iter(&files.cert).unwrap() {
            roots.add(c.unwrap()).unwrap();
        }
        let cc = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(dot.addrs[0]).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cc))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let q = wire("ads.blocked.test.");
        let mut framed = (q.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&q);
        tls.write_all(&framed).await.unwrap();
        let mut lb = [0u8; 2];
        tls.read_exact(&mut lb).await.unwrap();
        let mut body = vec![0u8; u16::from_be_bytes(lb) as usize];
        tls.read_exact(&mut body).await.unwrap();
        let m = Message::from_vec(&body).unwrap();
        assert_eq!(m.id(), 0x1234);
        assert!(!m.answers().is_empty());
    }
}
