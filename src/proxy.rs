//! The daemon alone sends credentials to an owner-selected HTTPS endpoint.
//! The loopback CLI holds a separate, short-lived capability for one key and
//! makes ordinary daemon requests under the launching account's Unix UID.

use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::{Body, Bytes},
    header::{self, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use reqwest::{Client, Url};
use ring::{
    digest::{self, Digest, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    fmt::Write as _,
    io::{IsTerminal, Write as _},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, lookup_host},
    task::JoinSet,
    time::timeout,
};
use zeroize::Zeroizing;

const WIRE_BYTES: usize = 1 << 20;
const MAX_CLIENTS: usize = 4;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(15);
const JSON: &str = "application/json";
const INVALID: &str = "invalid_request";
const UPSTREAM: &str = "upstream";
const UNAVAILABLE: &str = "unavailable";

/// Check the stored spelling without network access. DNS is checked afresh on use.
pub(crate) fn validate_url(url: &str) -> bool {
    target(url).is_some()
}

/// Allow only the original DNS authority and path. URL parser repairs such as
/// dropping empty userinfo, rewriting backslashes or collapsing dot segments
/// could otherwise change the endpoint the owner reviewed.
fn target(raw: &str) -> Option<Url> {
    if raw.len() > 2048 || raw.contains(['?', '#', '\\']) || raw.chars().any(char::is_control) {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let url = Url::parse(raw).ok()?;
    let host = url.domain()?;
    if !scheme.eq_ignore_ascii_case("https")
        || !authority
            .strip_suffix(":443")
            .unwrap_or(authority)
            .eq_ignore_ascii_case(host)
        || (!path.is_empty() && path != url.path())
        || !public_name(host)
    {
        return None;
    }
    Some(url)
}

/// Require fully qualified DNS names outside local and special-use namespaces.
fn public_name(host: &str) -> bool {
    const SPECIAL: &[&str] = &[
        "localhost",
        "local",
        "localdomain",
        "internal",
        "lan",
        "home",
        "corp",
        "arpa",
        "onion",
        "alt",
        "invalid",
        "example",
        "test",
    ];
    let Some((_, suffix)) = host.rsplit_once('.') else {
        return false;
    };
    host.len() <= 253
        && !SPECIAL.contains(&suffix)
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Exclude special-use IPv4, including shared, benchmarking, protocol, anycast
/// and cloud platform addresses. Restrict IPv6 to global unicast 2000::/3,
/// excluding protocol assignments, documentation, 6to4 and AS112.
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_documentation()
                && !matches!(
                    v4.octets(),
                    [0 | 224.., ..]
                        | [100, 64..=127, ..]
                        | [168, 63, 129, 16]
                        | [192, 0, 0, _]
                        | [192, 31, 196, _]
                        | [192, 52, 193, _]
                        | [192, 88, 99, _]
                        | [192, 175, 48, _]
                        | [198, 18..=19, ..]
                )
        }
        IpAddr::V6(v6) => {
            matches!(v6.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v6.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..]
                        | [0x2002, ..]
                        | [0x2620, 0x4f, 0x8000, ..]
                        | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

/// Reject empty or mixed answers. A fresh client pins all connection attempts
/// to the approved set while keeping the DNS name for TLS and Host.
fn pinned_client(host: &str, addresses: &[SocketAddr]) -> Result<Client, &'static str> {
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|a| a.port() != 443 || !public_ip(a.ip()))
    {
        return Err(UPSTREAM);
    }
    Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .resolve_to_addrs(host, addresses)
        .build()
        .map_err(|_| UPSTREAM)
}

/// Only visible ASCII can cross this bearer boundary. HTTP whitespace
/// normalization could otherwise make a reflected credential evade detection.
fn protected_token(value: &str) -> bool {
    (1..=8192).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

/// Construct the complete outbound message from the owner-approved parameters
/// and one JSON payload. Reject invalid inputs before any network access.
fn outbound(
    url: &str,
    method: &str,
    value: &str,
    body: &Value,
) -> Result<reqwest::Request, &'static str> {
    let url = target(url).ok_or(INVALID)?;
    if !protected_token(value) {
        return Err(INVALID);
    }
    let mut request = match method {
        "GET" if body.is_null() => reqwest::Request::new(Method::GET, url),
        "POST" => {
            let bytes = serde_json::to_vec(body).map_err(|_| INVALID)?;
            if bytes.len() >= WIRE_BYTES {
                return Err(INVALID);
            }
            let mut post = reqwest::Request::new(Method::POST, url);
            post.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(JSON));
            *post.body_mut() = Some(bytes.into());
            post
        }
        _ => return Err(INVALID),
    };
    let bearer = Zeroizing::new(format!("Bearer {value}"));
    let mut auth = HeaderValue::from_str(&bearer).map_err(|_| INVALID)?;
    auth.set_sensitive(true);
    request.headers_mut().insert(header::AUTHORIZATION, auth);
    request
        .headers_mut()
        .insert(header::ACCEPT, HeaderValue::from_static(JSON));
    Ok(request)
}

/// Send one authorized request with a single deadline covering DNS through
/// response collection. An upstream failure can follow a completed remote write.
pub(crate) async fn forward(
    url: &str,
    method: &str,
    value: &str,
    body: &Value,
) -> Result<Value, &'static str> {
    forward_with(url, method, value, body, async |request| {
        // Absolute lookup avoids the host's DNS search suffixes.
        let host = request.url().domain().ok_or(INVALID)?;
        let addresses = lookup_host((format!("{host}.").as_str(), 443))
            .await
            .map_err(|_| UPSTREAM)?
            .collect::<Vec<_>>();
        let client = pinned_client(host, &addresses)?;
        client.execute(request).await.map_err(|_| UPSTREAM)
    })
    .await
}

/// Keep credential injection, deadline and response checks identical when
/// exercising the exchange with an in-memory transport.
async fn forward_with(
    url: &str,
    method: &str,
    value: &str,
    body: &Value,
    send: impl AsyncFnOnce(reqwest::Request) -> Result<reqwest::Response, &'static str>,
) -> Result<Value, &'static str> {
    let request = outbound(url, method, value, body)?;
    timeout(UPSTREAM_TIMEOUT, async {
        read_response(send(request).await?, value).await
    })
    .await
    .map_err(|_| UPSTREAM)?
}

/// Discard headers and reject redirects, incomplete JSON and oversized replies.
/// Check decoded JSON too, since an echo can use escapes or appear in an object
/// key. A malicious approved service can still encode or split a credential.
async fn read_response(
    mut response: reqwest::Response,
    value: &str,
) -> Result<Value, &'static str> {
    let status = response.status();
    if !(status.is_success() || status.is_client_error() || status.is_server_error())
        || response
            .content_length()
            .is_some_and(|len| len > WIRE_BYTES as u64)
    {
        return Err(UPSTREAM);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| UPSTREAM)? {
        if chunk.len() > WIRE_BYTES - bytes.len() {
            return Err(UPSTREAM);
        }
        bytes.extend_from_slice(&chunk);
    }
    // Catch a literal echo before duplicate keys or number parsing can hide it.
    let raw = std::str::from_utf8(&bytes).map_err(|_| UPSTREAM)?;
    if raw.contains(value) {
        return Err(UPSTREAM);
    }
    let body: Value = serde_json::from_str(raw).map_err(|_| UPSTREAM)?;
    let mut data = json!({"status":status.as_u16()});
    data["body"] = body;
    let encoded = Zeroizing::new(serde_json::to_string(&data).map_err(|_| UPSTREAM)?);
    if encoded.len() + b"{\"ok\":true,\"data\":}\n".len() > WIRE_BYTES
        || encoded.contains(value)
        || reflects(&data["body"], value)
    {
        return Err(UPSTREAM);
    }
    Ok(data)
}

/// Search decoded strings, including credentials containing quotes or backslashes.
fn reflects(body: &Value, value: &str) -> bool {
    match body {
        Value::String(s) => s.contains(value),
        Value::Array(items) => items.iter().any(|v| reflects(v, value)),
        Value::Object(fields) => fields
            .iter()
            .any(|(k, v)| k.contains(value) || reflects(v, value)),
        _ => false,
    }
}

/// One loopback listener grants exactly one operation on one name. Retain
/// only a digest so comparing guesses reveals no bearer prefix.
struct Endpoint {
    name: String,
    host: String,
    authorization: Digest,
}

/// Issue a fresh 256-bit capability only to interactive stderr. Never write it
/// to the protocol stream, a redirected log or a process argument.
fn announce(host: &str) -> Result<Digest, &'static str> {
    let mut terminal = std::io::stderr().lock();
    if !terminal.is_terminal() {
        return Err(UNAVAILABLE);
    }
    let mut random = Zeroizing::new([0_u8; 32]);
    SystemRandom::new()
        .fill(&mut *random)
        .map_err(|_| UNAVAILABLE)?;
    let mut auth = Zeroizing::new(String::with_capacity(71));
    auth.push_str("Bearer ");
    for byte in random.iter() {
        write!(&mut auth, "{byte:02x}").map_err(|_| UNAVAILABLE)?;
    }
    writeln!(terminal, "http://{host}/\nAuthorization: {}", auth.as_str())
        .map_err(|_| UNAVAILABLE)?;
    Ok(digest::digest(&SHA256, auth.as_bytes()))
}

/// Require a single unambiguous value for each security-sensitive header.
fn single(headers: &HeaderMap, name: header::HeaderName) -> Option<&[u8]> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    values.next().is_none().then_some(first.as_bytes())
}

impl Endpoint {
    /// Authenticate before consuming bytes. Keep the transport headers, URL
    /// and capability out of the daemon request, even for an authorized caller.
    async fn request<B: Body<Data = Bytes> + Unpin>(
        &self,
        request: Request<B>,
    ) -> Result<Value, &'static str> {
        let headers = request.headers();
        if headers.contains_key(header::ORIGIN)
            || headers.contains_key("sec-fetch-site")
            || single(headers, header::HOST) != Some(self.host.as_bytes())
            || !single(headers, header::AUTHORIZATION)
                .is_some_and(|v| digest::digest(&SHA256, v).as_ref() == self.authorization.as_ref())
        {
            return Err("forbidden");
        }
        let uri = request.uri();
        if request.method() != Method::POST
            || uri.scheme().is_some()
            || uri.authority().is_some()
            || uri.path() != "/"
            || uri.query().is_some()
            || headers.contains_key(header::CONTENT_ENCODING)
            || !single(headers, header::CONTENT_TYPE).is_some_and(|v| {
                v.eq_ignore_ascii_case(JSON.as_bytes())
                    || v.eq_ignore_ascii_case(b"application/json; charset=utf-8")
            })
        {
            return Err(INVALID);
        }
        let mut body = request.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let chunk = frame
                .map_err(|_| INVALID)?
                .into_data()
                .map_err(|_| INVALID)?;
            if chunk.len() > WIRE_BYTES - bytes.len() {
                return Err(INVALID);
            }
            bytes.extend_from_slice(&chunk);
        }
        let mut message = json!({"op":"request","name":self.name});
        message["body"] = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
        if serde_json::to_vec(&message).map_err(|_| INVALID)?.len() >= WIRE_BYTES {
            return Err(INVALID);
        }
        Ok(message)
    }
}

/// Convert only the daemon's status and body to HTTP. Invalid daemon data
/// fails closed without exposing it or any diagnostic text.
fn local_response(result: Result<Value, &'static str>) -> Response<Full<Bytes>> {
    let projected = result.and_then(|data| {
        let status = data
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .and_then(|n| StatusCode::from_u16(n).ok())
            .filter(|s| s.is_success() || s.is_client_error() || s.is_server_error())
            .ok_or(UNAVAILABLE)?;
        let body =
            serde_json::to_vec(data.get("body").ok_or(UNAVAILABLE)?).map_err(|_| UNAVAILABLE)?;
        Ok((status, body))
    });
    let (status, body) = projected.unwrap_or_else(|code| {
        let (status, error) = match code {
            INVALID => (StatusCode::BAD_REQUEST, INVALID),
            "forbidden" => (StatusCode::FORBIDDEN, "forbidden"),
            "not_found" => (StatusCode::NOT_FOUND, "not_found"),
            "conflict" => (StatusCode::CONFLICT, "conflict"),
            "expired" => (StatusCode::GONE, "expired"),
            UPSTREAM => (StatusCode::BAD_GATEWAY, UPSTREAM),
            _ => (StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE),
        };
        (
            status,
            json!({"ok":false,"error":error}).to_string().into_bytes(),
        )
    });
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(JSON));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Bind only IPv4 loopback (port zero selects a free port) and serve until
/// terminated. Each connection gets one request, a bounded lifetime and one
/// of a fixed number of slots. Closing a connection never retries a write.
pub(crate) async fn listen(name: &str, port: u16) -> Result<(), &'static str> {
    if name.len() > 64
        || !name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        || !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(INVALID);
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|_| UNAVAILABLE)?;
    let host = listener.local_addr().map_err(|_| UNAVAILABLE)?.to_string();
    let endpoint = Arc::new(Endpoint {
        authorization: announce(&host)?,
        host,
        name: name.to_owned(),
    });
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            completed = clients.join_next(), if !clients.is_empty() => {
                if let Some(Err(_)) = completed {
                    return Err(UNAVAILABLE);
                }
            }
            accepted = listener.accept(), if clients.len() < MAX_CLIENTS => {
                let (stream, peer) = accepted.map_err(|_| UNAVAILABLE)?;
                if !peer.ip().is_loopback() {
                    continue;
                }
                let endpoint = Arc::clone(&endpoint);
                clients.spawn(async move {
                    let service = service_fn(|request| async {
                        let result = match endpoint.request(request).await {
                            Ok(message) => crate::client::call(message).await,
                            Err(code) => Err(code),
                        };
                        Ok::<_, Infallible>(local_response(result))
                    });
                    let connection = http1::Builder::new()
                        .keep_alive(false)
                        .max_headers(32)
                        .max_buf_size(16 * 1024)
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(5))
                        .serve_connection(TokioIo::new(stream), service);
                    // A timed-out, malformed or disconnected peer loses only its slot.
                    let _ = timeout(Duration::from_secs(30), connection).await;
                });
            }
        }
    }
}

/// Exercise both HTTP boundaries with synthetic credentials and in-memory bodies.
#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://api.example.com/v1/messages";
    const HOST: &str = "127.0.0.1:12345";
    const AUTH: &str = "Bearer local-fixture";

    /// Exercise both address families, including transition and shared ranges.
    #[test]
    fn destination_classes() -> Result<(), std::net::AddrParseError> {
        assert!(public_name("api.example.com"));
        for name in [
            "localhost",
            "a.localhost",
            "a.local",
            "a.internal",
            "a.onion",
            "a.b.",
            "a..b",
        ] {
            assert!(!public_name(name), "{name}");
        }
        for address in ["8.8.8.8", "2606:4700:4700::1111"] {
            assert!(public_ip(address.parse()?));
        }
        for address in [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.1.2.3",
            "168.63.129.16",
            "169.254.169.254",
            "172.31.255.255",
            "192.0.0.9",
            "192.0.2.9",
            "192.88.99.1",
            "192.168.1.1",
            "198.19.1.1",
            "224.1.2.3",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "100::1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff:fff::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!public_ip(address.parse()?), "{address}");
        }
        Ok(())
    }

    /// Even a public first answer cannot authorize fallback to a private second one.
    #[test]
    fn pinning_requires_only_public_answers() -> Result<(), std::net::AddrParseError> {
        let host = "api.example.com";
        let good = "8.8.8.8:443".parse()?;
        assert_eq!(pinned_client(host, &[]).err(), Some(UPSTREAM));
        for bad in ["127.0.0.1:443", "[::1]:443", "8.8.8.8:8080"] {
            assert_eq!(
                pinned_client(host, &[good, bad.parse()?]).err(),
                Some(UPSTREAM)
            );
        }
        Ok(())
    }

    /// Check both obvious forbidden destinations and parser normalization tricks.
    #[test]
    fn only_exact_https_urls() {
        assert!(validate_url(URL));
        assert!(validate_url("https://api.example.com:443/a%20b"));
        assert!(validate_url(&format!(
            "{URL}{}",
            "a".repeat(2048 - URL.len())
        )));
        assert!(!validate_url(&format!(
            "{URL}{}",
            "a".repeat(2049 - URL.len())
        )));
        for url in [
            "http://example.com",
            "https://localhost/",
            "https://a.LOCALHOST",
            "https://example.com:8443",
            "https://user:pass@example.com",
            "https://@example.com",
            "https://example.com/?",
            "https://example.com/#fragment",
            "https://127.0.0.1",
            "https://8.8.8.8",
            "https://0x7f000001",
            "https://[::1]",
            "https://example.com/a/%2e%2e/b",
            "https://example.com\\@evil.com",
            "https://example.com/\n",
            "https:///example.com",
        ] {
            assert!(!validate_url(url), "{url}");
        }
    }

    /// Whitespace, non-ASCII and out-of-bounds credentials cannot be bearers.
    #[test]
    fn protected_token_limits() {
        assert!(protected_token("!~"));
        assert!(protected_token(&"a".repeat(8192)));
        assert!(!protected_token(&"a".repeat(8193)));
        for token in [
            "", " padded", "padded ", "a b", "a\r\nb", "a\x7f", "café", "\u{200b}",
        ] {
            assert!(!protected_token(token));
        }
    }

    /// An existing invalid record must fail before attempting any dispatch.
    #[tokio::test]
    async fn invalid_bearers_never_reach_transport() {
        let mut sent = false;
        for token in [" fixture", "fixture ", "fixture\t", "fixturé"] {
            let result = forward_with(URL, "POST", token, &Value::Null, async |_| {
                sent = true;
                Err(UPSTREAM)
            })
            .await;
            assert_eq!(result, Err(INVALID));
        }
        assert!(!sent);
    }

    /// Inspect injected credentials and a successful JSON round trip in memory.
    #[tokio::test]
    async fn fixed_method_and_sensitive_bearer() -> Result<(), &'static str> {
        let input = json!({"url":"ignored","op":"env"});
        let data = forward_with(URL, "POST", "fixture", &input, async |post| {
            assert_eq!(post.method(), Method::POST);
            assert_eq!(post.url().as_str(), URL);
            assert_eq!(post.headers()[header::CONTENT_TYPE], JSON);
            let auth = &post.headers()[header::AUTHORIZATION];
            assert!(auth.is_sensitive());
            assert_eq!(auth, "Bearer fixture");
            assert_eq!(
                post.body().and_then(reqwest::Body::as_bytes),
                Some(input.to_string().as_bytes())
            );
            Ok(Response::new(r#"{"answer":42}"#).into())
        })
        .await?;
        assert_eq!(data, json!({"status":200,"body":{"answer":42}}));
        let get = outbound(URL, "GET", "fixture", &Value::Null)?;
        assert_eq!(get.method(), Method::GET);
        assert!(get.body().is_none());
        for (method, value) in [("GET", "fixture"), ("PUT", "fixture"), ("POST", "a\r\nb")] {
            assert_eq!(outbound(URL, method, value, &input).err(), Some(INVALID));
        }
        Ok(())
    }

    /// Raw and escaped echoes in keys, strings and numbers are equally unsafe.
    #[tokio::test]
    async fn provider_echoes_and_malformed_replies_fail_closed() {
        for (raw, value) in [
            (r#"{"a":["Bearer fixture"]}"#, "fixture"),
            (r#"{"a":"fixture","a":false}"#, "fixture"),
            (r#"{"\u0066ixture":true}"#, "fixture"),
            (r#"{"a":"fi\"xture"}"#, "fi\"xture"),
            ("123456", "123456"),
            ("not json", "fixture"),
        ] {
            let result = forward_with(URL, "GET", value, &Value::Null, async |_| {
                Ok(Response::new(raw).into())
            })
            .await;
            assert_eq!(result, Err(UPSTREAM));
        }
        let mut redirect = Response::new("null");
        *redirect.status_mut() = StatusCode::TEMPORARY_REDIRECT;
        redirect.headers_mut().insert(
            header::LOCATION,
            HeaderValue::from_static("https://other.example.com"),
        );
        let result = forward_with(URL, "GET", "fixture", &Value::Null, async |_| {
            Ok(redirect.into())
        })
        .await;
        assert_eq!(result, Err(UPSTREAM));
    }

    /// Include envelope overhead and the newline in the byte budget.
    #[tokio::test]
    async fn response_limits() {
        let limit = WIRE_BYTES - br#"{"ok":true,"data":{"status":200,"body":""}}"#.len() - 1;
        for len in [limit - 1, limit, limit + 1, WIRE_BYTES] {
            let response = Response::new(format!("\"{}\"", "x".repeat(len)));
            assert_eq!(
                read_response(response.into(), "fixture").await.is_ok(),
                len <= limit
            );
        }
    }

    /// Build a loopback request in memory with a synthetic capability.
    fn local(body: impl Into<Bytes>) -> Request<Full<Bytes>> {
        let mut request = Request::new(Full::new(body.into()));
        *request.method_mut() = Method::POST;
        let headers = request.headers_mut();
        headers.insert(header::HOST, HeaderValue::from_static(HOST));
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static(AUTH));
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(JSON));
        request
    }

    /// Caller fields stay inside the body, even if they look like daemon fields.
    #[tokio::test]
    async fn loopback_only_submits_one_fixed_operation() {
        let endpoint = Endpoint {
            host: HOST.into(),
            name: "DEMO".into(),
            authorization: digest::digest(&SHA256, AUTH.as_bytes()),
        };
        let body = json!({"op":"env","name":"OTHER","url":"https://other.example.com/"});
        let mut request = local(body.to_string());
        request
            .headers_mut()
            .insert("x-ignored", HeaderValue::from_static("value"));
        assert_eq!(
            endpoint.request(request).await,
            Ok(json!({"op":"request","name":"DEMO","body":body}))
        );
        for (header, value) in [
            ("origin", "null"),
            ("sec-fetch-site", "cross-site"),
            ("host", "other.example.com"),
            ("authorization", "Bearer wrong"),
            ("content-type", "text/plain"),
        ] {
            let mut request = local("null");
            request
                .headers_mut()
                .insert(header, HeaderValue::from_static(value));
            assert!(endpoint.request(request).await.is_err());
        }
        let mut duplicate = local("null");
        duplicate
            .headers_mut()
            .append(header::AUTHORIZATION, HeaderValue::from_static(AUTH));
        assert_eq!(endpoint.request(duplicate).await, Err("forbidden"));
        let mut missing = local("null");
        missing.headers_mut().remove(header::AUTHORIZATION);
        assert_eq!(endpoint.request(missing).await, Err("forbidden"));
        let mut preflight = local("null");
        *preflight.method_mut() = Method::OPTIONS;
        assert_eq!(endpoint.request(preflight).await, Err(INVALID));
        for uri in ["/other", "/?url=other", "https://api.example.com/"] {
            let mut request = local("null");
            *request.uri_mut() = hyper::Uri::from_static(uri);
            assert_eq!(endpoint.request(request).await, Err(INVALID));
        }
        assert_eq!(endpoint.request(local("")).await, Err(INVALID));
        let big = format!("\"{}\"", "x".repeat(WIRE_BYTES - 2));
        assert_eq!(endpoint.request(local(big)).await, Err(INVALID));
    }

    /// HTTP errors retain their status and JSON body, never provider headers.
    #[tokio::test]
    async fn status_and_json_only() -> Result<(), &'static str> {
        let mut provider = Response::new(r#"{"reason":"denied"}"#);
        *provider.status_mut() = StatusCode::FORBIDDEN;
        provider
            .headers_mut()
            .insert(header::SET_COOKIE, HeaderValue::from_static("fixture"));
        let data = read_response(provider.into(), "fixture").await?;
        assert_eq!(data, json!({"status":403,"body":{"reason":"denied"}}));
        let reply = local_response(Ok(data));
        assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        assert!(!reply.headers().contains_key(header::SET_COOKIE));
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            reply
                .into_body()
                .collect()
                .await
                .map_err(|_| INVALID)?
                .to_bytes(),
            r#"{"reason":"denied"}"#
        );
        assert_eq!(
            local_response(Ok(json!({"status":200}))).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            local_response(Err(UPSTREAM)).status(),
            StatusCode::BAD_GATEWAY
        );
        Ok(())
    }
}
