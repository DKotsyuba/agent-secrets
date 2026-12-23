//! The proxy against a local TLS upstream. All values and hosts are fake.
#![allow(clippy::unwrap_used, reason = "Test assertions")]

use super::*;
use crate::{client::Endpoint, daemon::handle_connection, vault::Vault};
use std::{
    collections::VecDeque,
    fs::{File, Permissions},
    io::Write,
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::mpsc,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};
use tokio_tungstenite::tungstenite::protocol::frame::{
    FrameHeader, FrameSocket,
    coding::{Control, Data, OpCode},
};

pub(crate) const API: &str = "api.example.com";
const FILES: &str = "files.example.com";
/// A value that changes in every encoding.
const AWKWARD: &str = "p\"a\\s/s %+é😀&=end";
pub(crate) const PLAIN: &str = "plain-value-0123456789";

/// What arrived upstream. An interrupted request has no body.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub(crate) target: String,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Option<Vec<u8>>,
}

impl Seen {
    pub(crate) fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .map_or("", |v| std::str::from_utf8(v.as_bytes()).unwrap())
    }
}

type Respond = dyn Fn(&Seen) -> Response<Payload> + Send + Sync;

/// The service with one vault, and an upstream that every host resolves to.
pub(crate) struct Fixture {
    pub(crate) proxy: Arc<Proxy>,
    pub(crate) uid: u32,
    owner_uid: u32,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<Mutex<usize>>,
    session: Mutex<Value>,
    _dir: tempfile::TempDir,
}

/// Issue an upstream certificate below a test root.
fn upstream_tls(hosts: &[&str]) -> (RootCertStore, TlsAcceptor) {
    let mut params = certificate(30).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(root.der().clone()).unwrap();
    let hosts: Vec<_> = hosts.iter().map(|h| (*h).to_owned()).collect();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(hosts).unwrap();
    let leaf = leaf.signed_by(&key, &root).unwrap();
    #[expect(deprecated, reason = "The provider of the service")]
    let provider = tls_ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .unwrap();
    (roots, TlsAcceptor::from(Arc::new(config)))
}

/// A client that trusts only the given certificates.
pub(crate) fn trusting(pem: &[u8]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for root in CertificateDer::pem_slice_iter(pem) {
        roots.add(root.unwrap()).unwrap();
    }
    #[expect(deprecated, reason = "The provider of the service")]
    let provider = tls_ring::default_provider();
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

impl Fixture {
    /// Answer every request with `respond` after its body has arrived.
    pub(crate) async fn start(
        respond: impl Fn(&Seen) -> Response<Payload> + Send + Sync + 'static,
    ) -> Self {
        let respond: Arc<Respond> = Arc::new(respond);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        Self::serve(
            move |stream| {
                let (respond, log) = (Arc::clone(&respond), Arc::clone(&log));
                async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let (respond, log) = (Arc::clone(&respond), Arc::clone(&log));
                        async move {
                            let (parts, body) = req.into_parts();
                            let body = body.collect().await.ok();
                            let seen = Seen {
                                target: parts.uri.to_string(),
                                headers: parts.headers,
                                body: body.map(|b| b.to_bytes().to_vec()),
                            };
                            let response = respond(&seen);
                            locked(&log).push(seen);
                            Ok::<_, Infallible>(response)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                }
            },
            seen,
        )
        .await
    }

    /// Hand every accepted TLS connection to `session`.
    async fn serve<F: Future<Output = ()> + Send + 'static>(
        session: impl Fn(tokio_rustls::server::TlsStream<TcpStream>) -> F + Send + Sync + 'static,
        seen: Arc<Mutex<Vec<Seen>>>,
    ) -> Self {
        let (roots, tls) = upstream_tls(&[API, FILES]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connections = Arc::new(Mutex::new(0));
        let count = Arc::clone(&connections);
        let session = Arc::new(session);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                *locked(&count) += 1;
                let (tls, session) = (tls.clone(), Arc::clone(&session));
                tokio::spawn(async move {
                    if let Ok(stream) = tls.accept(stream).await {
                        session(stream).await;
                    }
                });
            }
        });
        Self::with_upstream(address, roots, seen, connections)
    }

    fn with_upstream(
        address: SocketAddr,
        roots: RootCertStore,
        seen: Arc<Mutex<Vec<Seen>>>,
        connections: Arc<Mutex<usize>>,
    ) -> Self {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let key = dir.path().join("key");
        let mut file = File::options();
        let mut file = file
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&key)
            .unwrap();
        file.write_all(&[17; 32]).unwrap();
        let vault = Vault::open(dir.path(), Some(&key)).unwrap();
        let mut proxy = Proxy::new(Arc::new(Mutex::new(vault)), roots).unwrap();
        proxy.address = Some(address);
        let uid = rustix::process::getuid().as_raw();
        Self {
            proxy: Arc::new(proxy),
            uid,
            // The peer of every test connection is an ordinary account.
            owner_uid: uid + 1,
            seen,
            connections,
            session: Mutex::default(),
            _dir: dir,
        }
    }

    /// An administrative request with owner authority.
    pub(crate) fn admin(&self, req: Value) -> Result<Value, Code> {
        let session = locked(&self.session).clone();
        let req = match session {
            Value::Null => req,
            session => json!({"op":"hub","session":session,"request":req}),
        };
        locked(&self.proxy.vault).apply(self.owner_uid, true, &req)
    }

    /// Convert the vault to passkey mode, in which it can be locked.
    fn activate(&self) {
        let reply = self.admin(json!({"op":"vault_activate","id":"01".repeat(32),
            "key":"02".repeat(32),"recovery":"03".repeat(32)}));
        *locked(&self.session) = reply.unwrap()["session"].clone();
    }

    fn lock(&self) {
        let req = json!({"op":"vault_lock","session":*locked(&self.session)});
        let mut vault = locked(&self.proxy.vault);
        vault.apply(self.owner_uid, true, &req).unwrap();
    }

    pub(crate) fn put(&self, name: &str, value: &str, domains: &[&str], body: bool) {
        self.admin(json!({
            "op":"put","name":name,"description":"","project":null,"mode":"trusted",
            "url":null,"method":null,"uids":[self.uid],"expires_at":null,"value":value,
            "domains":domains,"body":body
        }))
        .unwrap();
    }

    /// Change the destinations of a key at its current revision.
    fn domains(&self, name: &str, domains: &[&str], body: bool) {
        let revision = self.revision(name);
        self.admin(json!({
            "op":"domains","name":name,"revision":revision,"domains":domains,"body":body
        }))
        .unwrap();
    }

    fn revision(&self, name: &str) -> Value {
        let list = self.admin(json!({"op":"list"})).unwrap();
        let list = list.as_array().unwrap();
        list.iter().find(|k| k["name"] == name).unwrap()["revision"].clone()
    }

    /// Use records as name, domain, success and reason, newest first.
    fn uses(&self) -> Vec<(String, String, bool, String)> {
        let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        let audit = self.admin(json!({"op":"audit"})).unwrap();
        audit
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["op"] == "use")
            .map(|e| {
                (
                    text(&e["name"]),
                    text(&e["domain"]),
                    e["ok"] == true,
                    text(&e["reason"]),
                )
            })
            .collect()
    }

    pub(crate) fn seen(&self) -> Vec<Seen> {
        locked(&self.seen).clone()
    }

    fn connections(&self) -> usize {
        *locked(&self.connections)
    }

    /// Send one operation the way a client does and keep the connection.
    async fn operation(&self, req: Value) -> (UnixStream, Value) {
        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(handle_connection(
            server,
            Arc::clone(&self.proxy.vault),
            Arc::clone(&self.proxy),
            self.owner_uid,
            (),
        ));
        let mut client = BufReader::new(client);
        client
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        client.read_line(&mut line).await.unwrap();
        (client.into_inner(), serde_json::from_str(&line).unwrap())
    }

    /// Serve the operations on a private socket, as the service does.
    pub(crate) fn listen(&self) -> (tempfile::TempDir, Endpoint) {
        let base = std::env::var_os("AGENT_RUN_TEST_SOCKET_TMP");
        let dir = tempfile::Builder::new()
            .prefix("s")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(base.map_or_else(std::env::temp_dir, Into::into))
            .unwrap();
        let path = dir.path().join("s");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (proxy, owner_uid) = (Arc::clone(&self.proxy), self.owner_uid);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let vault = Arc::clone(&proxy.vault);
                let proxy = Arc::clone(&proxy);
                tokio::spawn(handle_connection(stream, vault, proxy, owner_uid, ()));
            }
        });
        let endpoint = Endpoint {
            path,
            server_uid: self.uid,
        };
        (dir, endpoint)
    }

    pub(crate) fn open_runs(&self) -> usize {
        locked(&self.proxy.runs).len()
    }

    pub(crate) async fn open(&self, names: &[&str]) -> Opened {
        let (lease, reply) = self.operation(json!({"op":"run","names":names})).await;
        assert_eq!(reply["ok"], true, "{reply}");
        Opened {
            _lease: lease,
            data: reply["data"].clone(),
        }
    }

    /// Relay a TLS connection that trusts only the certificate of the run.
    async fn relay(&self, run: &Opened, host: &str) -> tokio_rustls::client::TlsStream<UnixStream> {
        let req = json!({"op":"connect","run":run.data["run"],"host":host});
        let (stream, reply) = self.operation(req).await;
        assert_eq!(reply, json!({"ok":true,"data":{}}));
        trusting(run.data["ca"].as_str().unwrap().as_bytes())
            .connect(ServerName::try_from(host.to_owned()).unwrap(), stream)
            .await
            .unwrap()
    }

    async fn client(&self, run: &Opened, host: &str) -> Sender {
        let stream = self.relay(run, host).await;
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection.with_upgrades());
        sender
    }

    /// One request on its own connection.
    async fn fetch(&self, run: &Opened, host: &str, req: Request<Payload>) -> Reply {
        send(&mut self.client(run, host).await, req).await
    }
}

/// An open run, which ends when this is dropped.
pub(crate) struct Opened {
    _lease: UnixStream,
    data: Value,
}

impl Opened {
    fn marker(&self, key: usize) -> &str {
        self.data["keys"][key]["marker"].as_str().unwrap()
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .map_or("", |v| std::str::from_utf8(v.as_bytes()).unwrap())
    }

    /// The explanation of a refusal.
    fn refusal(&self, status: u16) -> String {
        assert_eq!(self.status, status, "{}", self.body);
        let body: Value = serde_json::from_str(&self.body).unwrap();
        assert_eq!(body["error"], "agent_secrets_refused");
        body["reason"].as_str().unwrap().to_owned()
    }
}

async fn send(sender: &mut Sender, req: Request<Payload>) -> Reply {
    let deadline = Duration::from_secs(20);
    sender.ready().await.unwrap();
    let response = timeout(deadline, sender.send_request(req))
        .await
        .unwrap()
        .unwrap();
    let (parts, body) = response.into_parts();
    let body = timeout(deadline, body.collect()).await.unwrap().unwrap();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8(body.to_bytes().to_vec()).unwrap(),
    }
}

/// A request with a host header, as every client sends it.
fn request(method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Request<Payload> {
    let mut req = Request::builder().method(method).uri(target);
    if !headers.iter().any(|(name, _)| *name == "host") {
        req = req.header("host", API);
    }
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let body = if body.is_empty() {
        empty()
    } else {
        full(Bytes::copy_from_slice(body))
    };
    req.body(body).unwrap()
}

/// Reply with the received request, so that every value comes back.
pub(crate) fn echo(seen: &Seen) -> Response<Payload> {
    let mut body = seen.target.clone().into_bytes();
    for value in seen.headers.values() {
        body.push(b'\n');
        body.extend_from_slice(value.as_bytes());
    }
    body.push(b'\n');
    body.extend_from_slice(seen.body.as_deref().unwrap_or_default());
    let mut response = Response::new(full(body.into()));
    for (name, value) in &seen.headers {
        if name == header::AUTHORIZATION || name.as_str().starts_with("x-") {
            response.headers_mut().insert(name, value.clone());
        }
    }
    response
}

/// The smallest complete path: the value arrives upstream and returns as its marker.
#[tokio::test]
async fn value_reaches_the_host_and_returns_as_the_marker() {
    let fixture = Fixture::start(echo).await;
    fixture.put("TOKEN", PLAIN, &[API], false);
    let run = fixture.open(&["TOKEN"]).await;
    let bearer = format!("Bearer {}", run.marker(0));
    let req = request("GET", "/v1", &[("authorization", &bearer)], b"");
    let reply = fixture.fetch(&run, API, req).await;
    assert_eq!(reply.status, 200);
    let seen = fixture.seen();
    assert_eq!(seen[0].header("authorization"), format!("Bearer {PLAIN}"));
    assert_eq!(seen[0].header("host"), API);
    assert_eq!(seen[0].header("accept-encoding"), "identity");
    assert_eq!(reply.header("authorization"), bearer);
    assert!(reply.body.contains(&bearer));
    assert!(!reply.body.contains(PLAIN));
    assert_eq!(
        fixture.uses(),
        [("TOKEN".into(), API.into(), true, String::new())]
    );
}

/// An exact Basic echo keeps the padding of the client even when the text sent to the
/// host needs none.
#[tokio::test]
async fn basic_echo_preserves_padding() {
    let fixture = Fixture::start(echo).await;
    fixture.put("TOKEN", "sample", &[API], false);
    let run = fixture.open(&["TOKEN"]).await;
    let sent = format!("Basic {}", BASE64.encode(format!("id:{}", run.marker(0))));
    assert!(sent.ends_with('='));
    let req = request("GET", "/", &[("authorization", &sent)], b"");
    let reply = fixture.fetch(&run, API, req).await;
    assert_eq!(reply.header("authorization"), sent);
}

/// Every place of a marker gets the value in its own encoding, and an echo in that
/// encoding or in any other comes back as the marker.
#[tokio::test]
async fn values_fit_every_place_and_echoes_are_masked() {
    let fixture = Fixture::start(echo).await;
    fixture.put("AWKWARD", AWKWARD, &[API], true);
    fixture.put("PLAIN", PLAIN, &[API, FILES], true);
    let run = fixture.open(&["AWKWARD", "PLAIN"]).await;
    let (awkward, plain) = (run.marker(0), run.marker(1));
    let mut client = fixture.client(&run, API).await;

    // Two keys in one request, in the query, the path and a custom header.
    let target = format!("/{plain}/x?key={awkward}&b=1");
    let custom = format!("{awkward},{plain}");
    let req = request("GET", &target, &[("x-api-key", &custom)], b"");
    let reply = send(&mut client, req).await;
    let seen = fixture.seen().remove(0);
    let percent = "p%22a%5Cs%2Fs%20%25%2B%C3%A9%F0%9F%98%80%26%3Dend";
    assert_eq!(seen.target, format!("/{PLAIN}/x?key={percent}&b=1"));
    assert_eq!(seen.header("x-api-key"), format!("{AWKWARD},{PLAIN}"));
    assert!(
        reply.body.starts_with(&format!("{target}\n")),
        "{}",
        reply.body
    );
    assert_eq!(reply.header("x-api-key"), custom);

    // Basic credentials are decoded and encoded again.
    let sent = BASE64.encode(format!("user:{awkward}"));
    let req = request(
        "GET",
        "/",
        &[("authorization", &format!("Basic {sent}"))],
        b"",
    );
    let reply = send(&mut client, req).await;
    let real = BASE64.encode(format!("user:{AWKWARD}"));
    let seen = fixture.seen().remove(1);
    assert_eq!(seen.header("authorization"), format!("Basic {real}"));
    assert_eq!(reply.header("authorization"), format!("Basic {sent}"));
    assert!(!reply.body.contains(real.trim_end_matches('=')));

    // Bodies follow their content type and get the new length.
    let json_value = serde_json::to_string(AWKWARD).unwrap();
    for (kind, body, expected) in [
        (
            "application/json; charset=utf-8",
            format!("{{\"k\":\"{awkward}\"}}"),
            format!("{{\"k\":{json_value}}}"),
        ),
        (
            "application/vnd.api+json",
            format!("[\"{awkward}\"]"),
            format!("[{json_value}]"),
        ),
        (
            "application/x-www-form-urlencoded",
            format!("a={awkward}&b={plain}"),
            format!("a={percent}&b={PLAIN}"),
        ),
        ("text/plain", awkward.to_owned(), AWKWARD.to_owned()),
    ] {
        let req = request("POST", "/", &[("content-type", kind)], body.as_bytes());
        let reply = send(&mut client, req).await;
        let seen = fixture.seen().pop().unwrap();
        assert_eq!(seen.body.as_deref(), Some(expected.as_bytes()));
        assert_eq!(seen.header("content-length"), expected.len().to_string());
        assert!(reply.body.ends_with(&body), "{}", reply.body);
    }
    // The second domain of one key works too, and all of it used one connection each.
    let req = request("GET", "/", &[("x-key", plain)], b"");
    assert_eq!(fixture.fetch(&run, FILES, req).await.status, 200);
    assert_eq!(fixture.seen().pop().unwrap().header("host"), FILES);
    assert_eq!(fixture.connections(), 2);
}

/// A refusal names the key and the cause, is recorded and leaves nothing upstream.
#[tokio::test]
async fn refusals_reach_no_host() {
    let fixture = Fixture::start(echo).await;
    fixture.put("API_KEY", PLAIN, &[API], false);
    fixture.put("FILES_KEY", "other-value", &[FILES], true);
    fixture.put("IDLE_KEY", "idle-value", &[], true);
    let run = fixture.open(&["API_KEY", "FILES_KEY", "IDLE_KEY"]).await;
    let other = fixture.open(&["API_KEY"]).await;

    // One refused key stops a request that also carries a permitted one.
    let both = format!("{} {}", run.marker(0), run.marker(1));
    let req = request("GET", "/", &[("x-key", &both)], b"");
    let reason = fixture.fetch(&run, API, req).await.refusal(403);
    assert!(
        reason.contains("FILES_KEY") && reason.contains(API),
        "{reason}"
    );
    assert!(!reason.contains("API_KEY ") && reason.contains("Only the owner"));
    let req = request("GET", "/", &[("x-key", run.marker(2))], b"");
    fixture.fetch(&run, API, req).await.refusal(403);

    // A host that lost its last key is not contacted any more.
    let connections = fixture.connections();
    fixture.domains("FILES_KEY", &[], true);
    let req = request("GET", "/", &[], b"");
    fixture.fetch(&run, FILES, req).await.refusal(403);
    let req = request("GET", "/", &[("x-key", run.marker(0))], b"");
    let reason = fixture.fetch(&run, FILES, req).await.refusal(403);
    assert!(reason.contains("API_KEY") && reason.contains(FILES));
    assert_eq!(fixture.connections(), connections);

    // A body needs its own permission, also when another key could use it.
    for kind in ["application/json", "application/octet-stream"] {
        let body = format!("{{\"k\":\"{}\"}}", run.marker(0));
        let req = request("POST", "/", &[("content-type", kind)], body.as_bytes());
        let reason = fixture.fetch(&run, API, req).await.refusal(403);
        assert!(
            reason.contains("API_KEY") && reason.contains("body"),
            "{reason}"
        );
    }
    assert!(fixture.seen().iter().all(|seen| seen.body.is_none()));

    let uses = fixture.uses();
    let refused = |name: &str, host: &str, reason: &str| {
        uses.contains(&(name.into(), host.into(), false, reason.into()))
    };
    assert!(refused("FILES_KEY", API, "domain_not_allowed"));
    assert!(refused("IDLE_KEY", API, "domain_not_allowed"));
    assert!(refused("API_KEY", FILES, "domain_not_allowed"));
    assert!(refused("API_KEY", API, "body_not_allowed"));
    assert!(uses.iter().all(|(_, _, ok, _)| !ok));

    // The marker of another run is ordinary text here.
    let req = request("GET", "/", &[("x-key", other.marker(0))], b"");
    let reply = fixture.fetch(&run, API, req).await;
    assert_eq!(reply.header("x-key"), other.marker(0));
    let seen = fixture.seen().pop().unwrap();
    assert_eq!(seen.header("x-key"), other.marker(0));
}

/// Nobody can fill the audit with invented names, which would push out real uses.
#[tokio::test]
async fn invented_names_leave_no_audit_rows() {
    let fixture = Fixture::start(echo).await;
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let req = request("GET", "/", &[("x-key", run.marker(0))], b"");
    assert_eq!(fixture.fetch(&run, API, req).await.status, 200);
    let rows = || fixture.admin(json!({"op":"audit"})).unwrap();
    let before = rows();
    for i in 0..20 {
        let host = format!("h{i}.example.net");
        let req = json!({"op":"connect","run":run.data["run"],"host":host});
        let (_, reply) = fixture.operation(req).await;
        assert_eq!(reply, json!({"ok":false,"error":"forbidden"}));
    }
    assert_eq!(rows(), before);
    // Refused runs share one row without the invented name.
    for i in 0..20 {
        let req = json!({"op":"run","names":[format!("INVENTED_{i}")]});
        assert_eq!(fixture.operation(req).await.1["ok"], false);
    }
    assert!(!rows().to_string().contains("INVENTED"));
}

/// One account has at most one job in the queue for the vault, however many requests
/// it sends, so that the owner does not wait behind them.
#[tokio::test]
async fn one_account_queues_one_vault_job() {
    let fixture = Fixture::start(echo).await;
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let mut clients = Vec::new();
    for _ in 0..8 {
        clients.push(fixture.client(&run, API).await);
    }
    let held = hold(&fixture.proxy.vault).await;
    let queued = || Arc::strong_count(&fixture.proxy.vault);
    let before = queued();
    let mut replies = JoinSet::new();
    for mut client in clients {
        let req = request("GET", "/", &[("x-key", run.marker(0))], b"");
        replies.spawn(async move { send(&mut client, req).await.status });
    }
    timeout(Duration::from_secs(5), async {
        while queued() == before {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    sleep(Duration::from_millis(300)).await;
    assert_eq!(queued(), before + 1);
    drop(held);
    while let Some(status) = replies.join_next().await {
        assert_eq!(status.unwrap(), 200);
    }
}

/// Keep the vault busy until the result is dropped.
async fn hold(vault: &SharedVault) -> std::sync::mpsc::Sender<()> {
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let (taken, ready) = oneshot::channel();
    let vault = Arc::clone(vault);
    std::thread::spawn(move || {
        let _vault = locked(&vault);
        let _ = taken.send(());
        let _ = wait.recv();
    });
    ready.await.unwrap();
    release
}

/// An upstream connection that closes after the decision ends the request. Nothing is
/// sent later on another connection, because the permission may be gone by then.
#[tokio::test]
async fn decided_request_never_waits_for_a_new_connection() {
    let (close, closing) = watch::channel(false);
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let log = Arc::clone(&seen);
    let session = move |mut stream: tokio_rustls::server::TlsStream<TcpStream>| {
        let (mut closing, log) = (closing.clone(), Arc::clone(&log));
        async move {
            let mut head = Vec::new();
            loop {
                tokio::select! {
                    byte = stream.read_u8() => match byte {
                        Ok(byte) => head.push(byte),
                        Err(_) => return,
                    },
                    _ = closing.wait_for(|close| *close) => return,
                }
                if head.ends_with(b"\r\n\r\n") {
                    head.clear();
                    let (target, headers) = (String::new(), HeaderMap::new());
                    locked(&log).push(Seen {
                        target,
                        headers,
                        body: None,
                    });
                    let reply = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                    stream.write_all(reply).await.unwrap();
                }
            }
        }
    };
    let fixture = Fixture::serve(session, seen).await;
    fixture.put("KEY", PLAIN, &[API], true);
    let run = fixture.open(&["KEY"]).await;
    let mut client = fixture.client(&run, API).await;
    let get = || request("GET", "/", &[("x-key", run.marker(0))], b"");
    assert_eq!(send(&mut client, get()).await.status, 200);

    let (body, payload) = feed();
    let mut req = request("POST", "/", &[("x-key", run.marker(0))], b"");
    *req.body_mut() = payload;
    let reply = tokio::spawn(async move { send(&mut client, req).await });
    body.send(Bytes::from("part")).await.unwrap();
    // The body is collected after the first look at the vault.
    timeout(Duration::from_secs(5), async {
        while fixture.proxy.buffers.available_permits() == MAX_BUFFERED.0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let held = hold(&fixture.proxy.vault).await;
    let queued = Arc::strong_count(&fixture.proxy.vault);
    drop(body);
    timeout(Duration::from_secs(5), async {
        while Arc::strong_count(&fixture.proxy.vault) == queued {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    // The decision is waiting. The connection it was going to use disappears.
    close.send(true).unwrap();
    sleep(Duration::from_millis(200)).await;
    drop(held);
    let reply = reply.await.unwrap();
    assert_eq!(reply.status, 502, "{}", reply.body);
    assert!(reply.body.contains("Try again"), "{}", reply.body);
    assert_eq!((fixture.seen().len(), fixture.connections()), (1, 1));
}

/// Every request on one connection is checked against the current vault.
#[tokio::test]
async fn authority_is_checked_for_every_request() {
    let fixture = Fixture::start(echo).await;
    fixture.activate();
    fixture.put("KEY", PLAIN, &[API], false);
    fixture.put("STAYS", "stays-value", &[API], false);
    let run = fixture.open(&["KEY", "STAYS"]).await;
    let mut client = fixture.client(&run, API).await;
    let authorized = || request("GET", "/", &[("x-key", run.marker(0))], b"");
    assert_eq!(send(&mut client, authorized()).await.status, 200);

    fixture.domains("KEY", &[FILES], false);
    let reason = send(&mut client, authorized()).await.refusal(403);
    assert!(reason.contains("not allowed for"), "{reason}");
    fixture.domains("KEY", &[API], false);
    assert_eq!(send(&mut client, authorized()).await.status, 200);

    let grant = |uids: Value| {
        let revision = fixture.revision("KEY");
        fixture
            .admin(json!({"op":"grant","name":"KEY","revision":revision,"uids":uids}))
            .unwrap();
    };
    grant(json!([]));
    let reason = send(&mut client, authorized()).await.refusal(403);
    assert!(reason.contains("KEY is revoked or not granted"), "{reason}");
    grant(json!([fixture.uid]));
    let rotate = json!({"op":"rotate","name":"KEY","revision":fixture.revision("KEY"),
        "value":"rotated-value"});
    fixture.admin(rotate).unwrap();
    assert_eq!(send(&mut client, authorized()).await.status, 200);
    assert_eq!(
        fixture.seen().pop().unwrap().header("x-key"),
        "rotated-value"
    );

    let revoke = json!({"op":"revoke","name":"KEY","revision":fixture.revision("KEY")});
    fixture.admin(revoke).unwrap();
    send(&mut client, authorized()).await.refusal(403);
    assert_eq!(fixture.seen().len(), 3);

    // A locked vault stops every request, with and without a marker.
    fixture.lock();
    for req in [authorized(), request("GET", "/", &[], b"")] {
        let reply = send(&mut client, req).await;
        assert_eq!(reply.status, 503);
        assert!(reply.body.contains("agent_secrets_unavailable"));
    }
    let (_stream, reply) = fixture
        .operation(json!({"op":"run","names":["STAYS"]}))
        .await;
    assert_eq!(reply["error"], "unavailable");
    assert_eq!(fixture.seen().len(), 3);
}

/// A run belongs to one UID and one open connection.
#[tokio::test]
async fn run_ids_are_bound_to_peer_and_lifetime() {
    let fixture = Fixture::start(echo).await;
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let connect = json!({"op":"connect","run":run.data["run"],"host":API});
    let mut client = fixture.client(&run, API).await;
    assert_eq!(
        send(&mut client, request("GET", "/", &[], b""))
            .await
            .status,
        200
    );

    // Another account with the same run ID learns only that it is refused.
    let (peer, server) = UnixStream::pair().unwrap();
    let foreign = Arc::clone(&fixture.proxy);
    foreign.relay(server, fixture.uid + 7, &connect).await;
    let mut line = String::new();
    BufReader::new(peer).read_line(&mut line).await.unwrap();
    assert_eq!(line, "{\"ok\":false,\"error\":\"forbidden\"}\n");
    // A key of another account cannot open a run.
    let (peer, server) = UnixStream::pair().unwrap();
    let req = json!({"op":"run","names":["KEY"]});
    fixture
        .proxy
        .run(server, fixture.uid + 7, false, &req)
        .await;
    let mut line = String::new();
    BufReader::new(peer).read_line(&mut line).await.unwrap();
    assert_eq!(line, "{\"ok\":false,\"error\":\"forbidden\"}\n");

    // The end of the run cuts open connections and refuses new ones.
    drop(run);
    let closed = async {
        while client.ready().await.is_ok() {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(Duration::from_secs(5), closed).await.unwrap();
    let (_stream, reply) = fixture.operation(connect).await;
    assert_eq!(reply["error"], "forbidden");
    assert!(locked(&fixture.proxy.runs).is_empty());
}

/// The CONNECT host decides the destination, whatever the request claims.
#[tokio::test]
async fn request_cannot_name_another_host() {
    let fixture = Fixture::start(echo).await;
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let mut client = fixture.client(&run, API).await;
    let spoofed = [("host", "evil.example"), ("x-key", run.marker(0))];
    send(&mut client, request("GET", "/", &spoofed, b"")).await;
    assert_eq!(fixture.seen()[0].header("host"), API);
    let absolute = format!("https://{API}:443/path");
    send(&mut client, request("GET", &absolute, &[], b"")).await;
    assert_eq!(fixture.seen()[1].target, "/path");
    for target in [
        "https://evil.example/",
        "http://api.example.com/",
        "https://user@api.example.com/",
        "https://api.example.com:444/",
    ] {
        send(&mut client, request("GET", target, &[], b""))
            .await
            .refusal(400);
    }
    // Headers of one connection and offers that would hide a value stay behind.
    let headers = [
        ("connection", "x-private, keep-alive"),
        ("x-private", "1"),
        ("proxy-authorization", "Basic eA=="),
        ("te", "trailers"),
        ("accept-encoding", "gzip"),
        ("range", "bytes=3-"),
        ("upgrade", "h2c"),
    ];
    send(&mut client, request("GET", "/", &headers, b"")).await;
    let seen = fixture.seen().pop().unwrap();
    let mut names: Vec<_> = seen.headers.keys().map(HeaderName::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["accept-encoding", "host"]);
    assert_eq!(seen.header("accept-encoding"), "identity");
}

/// A value that is no header value and requests beyond the limits are refused.
#[tokio::test]
async fn unfit_values_and_large_bodies_are_refused() {
    let fixture = Fixture::start(echo).await;
    fixture.put("SPACED", " padded ", &[API], true);
    let run = fixture.open(&["SPACED"]).await;
    let req = request("GET", "/", &[("x-key", run.marker(0))], b"");
    let reason = fixture.fetch(&run, API, req).await.refusal(403);
    assert!(
        reason.contains("SPACED") && reason.contains("header"),
        "{reason}"
    );
    assert_eq!(fixture.uses()[0].3, "not_a_header_value");
    // Inside a longer header the same value is legal.
    let inner = format!("a{}b", run.marker(0));
    let req = request("GET", "/", &[("x-key", &inner)], b"");
    fixture.fetch(&run, API, req).await;
    assert_eq!(fixture.seen()[0].header("x-key"), "a padded b");

    let large = vec![b'x'; MAX_BODY + 1];
    let req = request("POST", "/", &[("expect", "100-continue")], &large);
    fixture.fetch(&run, API, req).await.refusal(413);
    // The service is full although this account holds nothing.
    let mut rest = Vec::new();
    for (uid, size) in [(1, MAX_BUFFERED.1), (2, MAX_BUFFERED.1 - 1)] {
        let mut held = None;
        let account = fixture.proxy.account(uid);
        assert!(
            !fixture
                .proxy
                .reserve(&account, &mut held, MAX_BUFFERED.1 + 1)
        );
        assert!(fixture.proxy.reserve(&account, &mut held, size));
        rest.push(held);
    }
    let reply = fixture
        .fetch(&run, API, request("POST", "/", &[], b"xx"))
        .await;
    assert_eq!(reply.status, 503);
    drop(rest);
    // The limit also holds for the size after replacement.
    fixture.put("LONG", &"v".repeat(8000), &[API], true);
    let run = fixture.open(&["LONG"]).await;
    let many = run.marker(0).repeat(1100);
    let req = request("POST", "/", &[], many.as_bytes());
    let reason = fixture.fetch(&run, API, req).await.refusal(413);
    assert!(reason.contains("LONG"), "{reason}");
    assert_eq!(fixture.seen().len(), 1);
}

/// Unfinished uploads of one account take at most its share of the buffers, and give
/// it back when they stop arriving.
#[tokio::test]
async fn unfinished_uploads_leave_buffers_for_others() {
    let fixture = Fixture::start(echo).await;
    fixture.put("KEY", PLAIN, &[API], true);
    let run = fixture.open(&["KEY"]).await;
    let account = fixture.proxy.account(fixture.uid);
    // Leave one byte, so that small uploads can show the limit.
    let mut most = None;
    let size = MAX_BUFFERED.1 - 1;
    assert!(fixture.proxy.reserve(&account, &mut most, size));

    let mut client = fixture.client(&run, API).await;
    let (body, payload) = feed();
    let mut req = request("POST", "/", &[], b"");
    *req.body_mut() = payload;
    let stalled = tokio::spawn(async move { send(&mut client, req).await });
    body.send(Bytes::from("x")).await.unwrap();
    timeout(Duration::from_secs(5), async {
        while account.buffers.available_permits() > 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let small = || request("POST", "/", &[], b"x");
    assert_eq!(fixture.fetch(&run, API, small()).await.status, 503);
    assert_eq!(fixture.proxy.buffers.available_permits(), MAX_BUFFERED.1);
    let mut other = None;
    let neighbour = fixture.proxy.account(fixture.uid + 7);
    assert!(
        fixture
            .proxy
            .reserve(&neighbour, &mut other, MAX_BUFFERED.1)
    );

    // The sender is still there, but the request ends and frees its byte.
    let stalled = timeout(3 * PAUSE, stalled).await.unwrap().unwrap();
    assert!(stalled.refusal(408).contains("stopped arriving"));
    drop(body);
    drop(other);
    assert_eq!(account.buffers.available_permits(), 1);
    assert_eq!(fixture.fetch(&run, API, small()).await.status, 200);
}

/// A body fed by the test, one frame for each message.
struct Feed(mpsc::Receiver<Bytes>);

impl Body for Feed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.0
            .poll_recv(cx)
            .map(|data| data.map(|d| Ok(Frame::data(d))))
    }
}

fn feed() -> (mpsc::Sender<Bytes>, Payload) {
    let (send, receive) = mpsc::channel(1);
    (send, Feed(receive).boxed_unsync())
}

/// An unpermitted marker split over chunks ends an upload that had already begun.
#[tokio::test]
async fn split_marker_aborts_a_streamed_body() {
    let fixture = Fixture::start(echo).await;
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let marker = run.marker(0).to_owned();
    for split in [1, 12, 51] {
        let mut client = fixture.client(&run, API).await;
        let (body, payload) = feed();
        let mut req = request("POST", "/", &[("x-key", &marker)], b"");
        *req.body_mut() = payload;
        let reply = tokio::spawn(async move { send(&mut client, req).await });
        body.send(Bytes::from("start ")).await.unwrap();
        // A lookalike prefix is forwarded once it cannot become a marker.
        body.send(Bytes::from("AGENTSECRETS")).await.unwrap();
        body.send(Bytes::from(" ")).await.unwrap();
        body.send(Bytes::copy_from_slice(&marker.as_bytes()[..split]))
            .await
            .unwrap();
        body.send(Bytes::copy_from_slice(&marker.as_bytes()[split..]))
            .await
            .unwrap();
        drop(body);
        let reason = timeout(Duration::from_secs(10), reply)
            .await
            .unwrap()
            .unwrap();
        assert!(reason.refusal(403).contains("KEY"));
        assert_eq!(fixture.uses()[0].3, "body_not_allowed");
    }
    let seen = fixture.seen();
    assert_eq!(seen.len(), 3);
    assert!(seen.iter().all(|seen| seen.body.is_none()), "{seen:?}");

    // The same upload without a marker arrives complete.
    let mut client = fixture.client(&run, API).await;
    let (body, payload) = feed();
    let mut req = request("POST", "/", &[], b"");
    *req.body_mut() = payload;
    let reply = tokio::spawn(async move { send(&mut client, req).await });
    for part in ["start AGENTSEC", "RETS", " end AGENT"] {
        body.send(Bytes::from(part)).await.unwrap();
    }
    drop(body);
    assert_eq!(reply.await.unwrap().status, 200);
    let body = fixture.seen().pop().unwrap().body.unwrap();
    assert_eq!(body, b"start AGENTSECRETS end AGENT");
}

/// A host that takes an upload and hangs up causes an explained error.
#[tokio::test]
async fn upstream_may_close_after_an_upload() {
    let close = |mut stream: tokio_rustls::server::TlsStream<TcpStream>| async move {
        let mut seen = Vec::new();
        while !seen.ends_with(b"0\r\n\r\n") {
            seen.push(stream.read_u8().await.unwrap());
        }
        sleep(Duration::from_millis(200)).await;
    };
    let fixture = Fixture::serve(close, Arc::default()).await;
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let mut client = fixture.client(&run, API).await;
    let (body, payload) = feed();
    let mut req = request("POST", "/", &[], b"");
    *req.body_mut() = payload;
    let reply = tokio::spawn(async move { send(&mut client, req).await });
    body.send(Bytes::from("part")).await.unwrap();
    drop(body);
    let reply = reply.await.unwrap();
    assert_eq!(reply.status, 502);
    assert!(reply.body.contains("did not complete"), "{}", reply.body);
}

/// Events arrive at once, and a value split over chunks is still masked.
#[tokio::test]
async fn responses_stream_and_mask_split_values() {
    let (events, payload) = feed();
    let payload = Mutex::new(Some(payload));
    let fixture =
        Fixture::start(move |_| Response::new(locked(&payload).take().unwrap_or_else(empty))).await;
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let mut client = fixture.client(&run, API).await;
    let req = request("GET", "/", &[], b"");
    let mut response = client.send_request(req).await.unwrap().into_body();
    let mut read = async || {
        let frame = timeout(Duration::from_secs(5), response.frame())
            .await
            .unwrap()?;
        Some(frame.unwrap().into_data().unwrap())
    };
    events.send(Bytes::from("data: one\n\n")).await.unwrap();
    assert_eq!(read().await.unwrap(), "data: one\n\n");
    // Not used by this request, but a key of the run. An unfinished line is held
    // whether or not it resembles a value, so its arrival tells nothing.
    for split in 1..PLAIN.len() {
        for start in [&PLAIN[..split], &"?".repeat(split)] {
            let start = Bytes::from(format!("data: {start}"));
            events.send(start.clone()).await.unwrap();
            let early = timeout(Duration::from_millis(10), read()).await;
            assert!(early.is_err(), "{early:?}");
            let rest = Bytes::from(format!("{}\n\n", &PLAIN[split..]));
            events.send(rest).await.unwrap();
            let expected = if start.ends_with(b"?") {
                format!("data: {}{}\n\n", "?".repeat(split), &PLAIN[split..])
            } else {
                format!("data: {}\n\n", run.marker(0))
            };
            assert_eq!(read().await.unwrap(), expected);
        }
    }
    events
        .send(Bytes::from(PLAIN[..5].to_owned()))
        .await
        .unwrap();
    drop(events);
    assert_eq!(read().await.unwrap(), PLAIN[..5]);
    assert!(read().await.is_none());
}

/// A host that fails within a line gets the held text dropped, whatever it is.
#[tokio::test]
async fn failing_host_reveals_nothing_about_held_text() {
    for tail in [&PLAIN[..9], "?????????", PLAIN] {
        let session = move |mut stream: tokio_rustls::server::TlsStream<TcpStream>| async move {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            let reply = format!("HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\nline\n{tail}");
            stream.write_all(reply.as_bytes()).await.unwrap();
            let _ = stream.shutdown().await;
        };
        let fixture = Fixture::serve(session, Arc::default()).await;
        fixture.put("KEY", PLAIN, &[API], false);
        let run = fixture.open(&["KEY"]).await;
        let mut client = fixture.client(&run, API).await;
        let req = request("GET", "/", &[], b"");
        let mut body = client.send_request(req).await.unwrap().into_body();
        let mut arrived = Vec::new();
        let failed = loop {
            match timeout(Duration::from_secs(5), body.frame()).await.unwrap() {
                Some(Ok(frame)) => arrived.extend_from_slice(&frame.into_data().unwrap()),
                Some(Err(_)) => break true,
                None => break false,
            }
        };
        assert!(failed);
        assert_eq!(arrived, b"line\n", "{tail}");
    }
}

/// A response that cannot be read is withheld, and a value used by a request stays
/// masked although the key is revoked before the answer.
#[tokio::test]
async fn unreadable_and_late_responses_expose_nothing() {
    let fixture = Fixture::start(|seen| {
        let mut response = echo(seen);
        if seen.target == "/gzip" {
            let gzip = HeaderValue::from_static("gzip");
            response
                .headers_mut()
                .insert(header::CONTENT_ENCODING, gzip);
        }
        response
    })
    .await;
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let req = request("GET", "/gzip", &[("x-key", run.marker(0))], b"");
    let reply = fixture.fetch(&run, API, req).await;
    assert_eq!(reply.status, 502);
    assert!(reply.body.contains("encoded response"), "{}", reply.body);

    let (events, payload) = feed();
    let payload = Mutex::new(Some(payload));
    let fixture =
        Fixture::start(move |_| Response::new(locked(&payload).take().unwrap_or_else(empty))).await;
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let mut client = fixture.client(&run, API).await;
    let req = request("GET", "/", &[("x-key", run.marker(0))], b"");
    let response = client.send_request(req).await.unwrap();
    let revoke = json!({"op":"revoke","name":"KEY","revision":fixture.revision("KEY")});
    fixture.admin(revoke).unwrap();
    events.send(Bytes::from(PLAIN)).await.unwrap();
    drop(events);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, run.marker(0));
}

/// A certificate for another host ends in an error before a request is sent.
#[tokio::test]
async fn upstream_certificate_must_match() {
    let fixture = Fixture::start(echo).await;
    let host = "unknown.example.com";
    fixture.put("KEY", PLAIN, &[host], false);
    let run = fixture.open(&["KEY"]).await;
    let req = request("GET", "/", &[("x-key", run.marker(0))], b"");
    let reply = fixture.fetch(&run, host, req).await;
    assert_eq!(reply.status, 502);
    assert!(reply.body.contains("No verified connection"));
    assert!(fixture.seen().is_empty() && fixture.uses().is_empty());
}

/// A wildcard covers hosts one label below its name, at the run and at each request.
#[tokio::test]
async fn wildcard_covers_one_level_of_hosts() {
    let fixture = Fixture::start(echo).await;
    fixture.put("KEY", PLAIN, &["*.example.com"], false);
    let run = fixture.open(&["KEY"]).await;
    let authorized = || request("GET", "/", &[("x-key", run.marker(0))], b"");
    for host in [API, FILES] {
        let reply = fixture.fetch(&run, host, authorized()).await;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.header("x-key"), run.marker(0));
        assert_eq!(fixture.seen().pop().unwrap().header("x-key"), PLAIN);
    }
    // The audit names the actual host.
    let hosts: Vec<_> = fixture.uses().into_iter().map(|u| u.1).collect();
    assert!(hosts.contains(&API.to_owned()) && hosts.contains(&FILES.to_owned()));

    for host in ["example.com", "a.api.example.com", "api.example.net"] {
        let req = json!({"op":"connect","run":run.data["run"],"host":host});
        let (_, reply) = fixture.operation(req).await;
        assert_eq!(reply["error"], "forbidden", "{host}");
    }
    let req = json!({"op":"connect","run":run.data["run"],"host":"*.example.com"});
    assert_eq!(fixture.operation(req).await.1["error"], "invalid_request");

    // A narrower list applies to the next request of the same run.
    fixture.domains("KEY", &[FILES], false);
    fixture.fetch(&run, API, authorized()).await.refusal(403);
    assert_eq!(fixture.seen().len(), 2);
}

/// Full proxy bounds refuse new runs and relays but not ordinary operations.
#[tokio::test]
async fn ordinary_operations_survive_the_proxy_limits() {
    let fixture = Fixture::start(echo).await;
    fixture.put("KEY", PLAIN, &[API], false);
    let mut runs = Vec::new();
    for _ in 0..MAX_RUNS.1 {
        runs.push(fixture.open(&["KEY"]).await);
    }
    let run = json!({"op":"run","names":["KEY"]});
    assert_eq!(
        fixture.operation(run.clone()).await.1["error"],
        "unavailable"
    );
    let relays: Vec<_> = (0..MAX_RELAYS.1)
        .map(|_| fixture.proxy.relay_slots.take(fixture.uid).unwrap())
        .collect();
    let connect = json!({"op":"connect","run":runs[0].data["run"],"host":API});
    assert_eq!(fixture.operation(connect).await.1["error"], "unavailable");
    let list = fixture.operation(json!({"op":"list"})).await.1;
    assert_eq!(list["data"][0]["name"], "KEY");
    // Another account has its own share.
    assert!(fixture.proxy.relay_slots.take(fixture.uid + 1).is_some());
    drop(relays);
    let req = request("GET", "/", &[], b"");
    assert_eq!(fixture.fetch(&runs[0], API, req).await.status, 200);
    runs.clear();
    timeout(Duration::from_secs(5), async {
        while fixture.operation(run.clone()).await.1["ok"] != true {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

/// Raw frames on one side of a WebSocket, independent of the code under test.
struct Peer {
    io: TokioIo<hyper::upgrade::Upgraded>,
    frames: FrameSocket<VecDeque<u8>>,
    /// The client side masks its frames.
    client: bool,
}

impl Peer {
    fn new(io: hyper::upgrade::Upgraded, client: bool) -> Self {
        Self {
            io: TokioIo::new(io),
            frames: FrameSocket::new(VecDeque::new()),
            client,
        }
    }

    async fn send(&mut self, opcode: OpCode, last: bool, payload: &[u8]) {
        let mask = self.client.then_some([1, 2, 3, 4]);
        let header = FrameHeader {
            is_final: last,
            opcode,
            mask,
            ..FrameHeader::default()
        };
        let mut frame = Vec::new();
        header.format(payload.len() as u64, &mut frame).unwrap();
        let mask = mask.unwrap_or_default();
        frame.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
        self.io.write_all(&frame).await.unwrap();
        self.io.flush().await.unwrap();
    }

    /// The next frame, or nothing after the end of the connection.
    async fn next(&mut self) -> Option<(OpCode, Vec<u8>)> {
        let mut buffer = vec![0; 65536];
        loop {
            if let Some(frame) = self.frames.read(None).unwrap() {
                let header = frame.header();
                assert!(header.is_final && !header.rsv1);
                assert_eq!(header.mask.is_some(), !self.client);
                let mask = header.mask.unwrap_or_default();
                let payload = frame.payload().iter().zip(mask.iter().cycle());
                return Some((header.opcode, payload.map(|(b, m)| b ^ m).collect()));
            }
            let read = timeout(Duration::from_secs(20), self.io.read(&mut buffer));
            match read.await.unwrap() {
                Ok(n) if n > 0 => self.frames.get_mut().extend(&buffer[..n]),
                _ => return None,
            }
        }
    }

    async fn text(&mut self) -> String {
        let (opcode, payload) = self.next().await.unwrap();
        assert_eq!(opcode, TEXT);
        String::from_utf8(payload).unwrap()
    }

    async fn closed(&mut self) -> (u16, String) {
        let (opcode, payload) = self.next().await.unwrap();
        assert_eq!(opcode, CLOSE);
        let (code, reason) = payload.split_first_chunk().unwrap();
        (
            u16::from_be_bytes(*code),
            String::from_utf8(reason.to_vec()).unwrap(),
        )
    }
}

const TEXT: OpCode = OpCode::Data(Data::Text);
const BINARY: OpCode = OpCode::Data(Data::Binary);
const MORE: OpCode = OpCode::Data(Data::Continue);
const PING: OpCode = OpCode::Control(Control::Ping);
const PONG: OpCode = OpCode::Control(Control::Pong);
const CLOSE: OpCode = OpCode::Control(Control::Close);
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

impl Fixture {
    /// An upstream that accepts WebSockets and hands them to the test.
    async fn websocket(
        extra: Option<(&'static str, &'static str)>,
    ) -> (Self, mpsc::UnboundedReceiver<Peer>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let (send, peers) = mpsc::unbounded_channel();
        let session = move |stream| {
            let (log, send) = (Arc::clone(&log), send.clone());
            async move {
                let service = service_fn(move |mut req: Request<Incoming>| {
                    let send = send.clone();
                    let upgrade = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(io) = upgrade.await {
                            let _ = send.send(Peer::new(io, false));
                        }
                    });
                    let headers = req.headers().clone();
                    let mut response = Response::builder()
                        .status(101)
                        .header("connection", "Upgrade")
                        .header("upgrade", "websocket")
                        .header("sec-websocket-accept", ACCEPT);
                    if let Some(protocol) = headers.get("sec-websocket-protocol") {
                        response = response.header("sec-websocket-protocol", protocol);
                    }
                    if let Some((name, value)) = extra {
                        response
                            .headers_mut()
                            .unwrap()
                            .insert(name, value.parse().unwrap());
                    }
                    locked(&log).push(Seen {
                        target: req.uri().to_string(),
                        headers,
                        body: None,
                    });
                    async move { response.body(empty()) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades()
                    .await;
            }
        };
        (Self::serve(session, seen).await, peers)
    }

    /// Send a handshake and return the response with the open client side.
    async fn handshake(
        &self,
        run: &Opened,
        target: &str,
        headers: &[(&str, &str)],
    ) -> (Response<Incoming>, Option<Peer>) {
        let mut all = vec![
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", KEY),
        ];
        all.extend_from_slice(headers);
        let mut client = self.client(run, API).await;
        let req = request("GET", target, &all, b"");
        let mut response = client.send_request(req).await.unwrap();
        let peer = if response.status() == 101 {
            let io = hyper::upgrade::on(&mut response).await.unwrap();
            Some(Peer::new(io, true))
        } else {
            None
        };
        (response, peer)
    }
}

/// Handshake, messages, fragments, control frames and a rotated value.
#[tokio::test]
async fn websocket_replaces_and_masks_messages() {
    let (fixture, mut peers) = Fixture::websocket(None).await;
    fixture.put("KEY", PLAIN, &[API], true);
    fixture.put("AWKWARD", AWKWARD, &[API], true);
    let run = fixture.open(&["KEY", "AWKWARD"]).await;
    let (marker, awkward) = (run.marker(0), run.marker(1));
    let protocol = format!("realtime, key.{marker}");
    let headers = [
        ("sec-websocket-protocol", protocol.as_str()),
        ("sec-websocket-extensions", "permessage-deflate"),
    ];
    let target = format!("/live?k={marker}");
    let (response, client) = fixture.handshake(&run, &target, &headers).await;
    let mut client = client.unwrap();
    assert_eq!(response.headers()["sec-websocket-protocol"], protocol);
    assert_eq!(response.headers()["sec-websocket-accept"], ACCEPT);
    let mut server = peers.recv().await.unwrap();
    let seen = fixture.seen().remove(0);
    assert_eq!(seen.target, format!("/live?k={PLAIN}"));
    assert_eq!(
        seen.header("sec-websocket-protocol"),
        format!("realtime, key.{PLAIN}")
    );
    assert!(!seen.headers.contains_key("sec-websocket-extensions"));

    // JSON is escaped, other text is not, and binary messages follow the same rules.
    let json = format!("{{\"auth\":\"{awkward}\"}}");
    client.send(TEXT, true, json.as_bytes()).await;
    let expected = format!("{{\"auth\":{}}}", serde_json::to_string(AWKWARD).unwrap());
    assert_eq!(server.text().await, expected);
    server.send(TEXT, true, expected.as_bytes()).await;
    assert_eq!(client.text().await, json);
    client
        .send(BINARY, true, format!("\0{awkward}").as_bytes())
        .await;
    let binary = server.next().await.unwrap();
    assert_eq!(binary, (BINARY, format!("\0{AWKWARD}").into_bytes()));
    server.send(BINARY, true, &binary.1).await;
    let echoed = client.next().await.unwrap();
    assert_eq!(echoed, (BINARY, format!("\0{awkward}").into_bytes()));

    // Fragments cannot hide a match, and control frames pass between them.
    let (a, b) = marker.split_at(20);
    client.send(TEXT, false, format!("x {a}").as_bytes()).await;
    client.send(PING, true, b"p").await;
    client.send(MORE, false, b"").await;
    client.send(MORE, true, b.as_bytes()).await;
    assert_eq!(server.next().await.unwrap(), (PING, b"p".to_vec()));
    assert_eq!(server.text().await, format!("x {PLAIN}"));
    let (a, b) = PLAIN.split_at(7);
    server.send(TEXT, false, a.as_bytes()).await;
    server
        .send(PONG, true, format!("p {PLAIN}").as_bytes())
        .await;
    server.send(MORE, true, b.as_bytes()).await;
    assert_eq!(
        client.next().await.unwrap(),
        (PONG, format!("p {marker}").into_bytes())
    );
    assert_eq!(client.text().await, marker);

    // A value rotated while the session is open is used and masked from then on.
    let rotate = json!({"op":"rotate","name":"KEY","revision":fixture.revision("KEY"),
        "value":"rotated-value"});
    fixture.admin(rotate).unwrap();
    client.send(TEXT, true, marker.as_bytes()).await;
    assert_eq!(server.text().await, "rotated-value");
    server
        .send(TEXT, true, format!("rotated-value {PLAIN}").as_bytes())
        .await;
    assert_eq!(client.text().await, format!("{marker} {marker}"));

    // Close codes pass in both directions, with a masked reason.
    let reason = [&4001_u16.to_be_bytes()[..], PLAIN.as_bytes()].concat();
    server.send(CLOSE, true, &reason).await;
    assert_eq!(client.closed().await, (4001, marker.to_owned()));
    client.send(CLOSE, true, &4001_u16.to_be_bytes()).await;
    assert_eq!(server.closed().await, (4001, String::new()));
    assert!(client.next().await.is_none() && server.next().await.is_none());
}

/// A message is a decision of its own. A refusal closes both sides with 1008.
#[tokio::test]
async fn websocket_refuses_messages_without_permission() {
    let (fixture, mut peers) = Fixture::websocket(None).await;
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let marker = run.marker(0);
    // The key may open the session but not appear in a message, even in fragments.
    let bearer = format!("Bearer {marker}");
    let headers = [("authorization", bearer.as_str())];
    let (_, client) = fixture.handshake(&run, "/", &headers).await;
    let (mut client, mut server) = (client.unwrap(), peers.recv().await.unwrap());
    client.send(TEXT, true, b"hello").await;
    assert_eq!(server.text().await, "hello");
    client.send(TEXT, false, &marker.as_bytes()[..30]).await;
    client.send(MORE, true, &marker.as_bytes()[30..]).await;
    let (code, reason) = client.closed().await;
    assert_eq!(code, 1008);
    assert!(
        reason.contains("KEY") && !reason.contains(PLAIN),
        "{reason}"
    );
    assert_eq!(server.closed().await.0, 1008);
    assert_eq!(fixture.uses()[0].3, "body_not_allowed");

    // The permission is read again for every message.
    fixture.domains("KEY", &[API], true);
    let (_, client) = fixture.handshake(&run, "/", &[]).await;
    let (mut client, mut server) = (client.unwrap(), peers.recv().await.unwrap());
    client.send(TEXT, true, marker.as_bytes()).await;
    assert_eq!(server.text().await, PLAIN);
    fixture.domains("KEY", &[FILES], true);
    client.send(TEXT, true, marker.as_bytes()).await;
    assert_eq!(client.closed().await.0, 1008);
    assert_eq!(server.closed().await.0, 1008);
}

/// Open sessions end with the vault, with the run and at the message limit.
#[tokio::test]
async fn websocket_ends_with_lock_run_and_limit() {
    let (fixture, mut peers) = Fixture::websocket(None).await;
    fixture.activate();
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let (_, client) = fixture.handshake(&run, "/", &[]).await;
    let (mut client, mut server) = (client.unwrap(), peers.recv().await.unwrap());
    let half = vec![b'x'; 9 * 1024 * 1024];
    let writer = tokio::spawn(async move {
        server.send(TEXT, false, &half).await;
        server.send(MORE, true, &half).await;
        server
    });
    assert_eq!(client.closed().await.0, 1009);
    drop(writer);

    let (_, client) = fixture.handshake(&run, "/", &[]).await;
    let (mut client, _server) = (client.unwrap(), peers.recv().await.unwrap());
    drop(run);
    assert!(client.next().await.is_none());

    // An unfinished message cannot keep its share of the buffers.
    let run = fixture.open(&["KEY"]).await;
    let (_, client) = fixture.handshake(&run, "/", &[]).await;
    let (mut client, _server) = (client.unwrap(), peers.recv().await.unwrap());
    client.send(TEXT, false, b"start").await;
    let (code, reason) = timeout(3 * PAUSE, client.closed()).await.unwrap();
    assert_eq!((code, &*reason), (1008, "a message stopped arriving"));

    let (_, client) = fixture.handshake(&run, "/", &[]).await;
    let (mut client, mut server) = (client.unwrap(), peers.recv().await.unwrap());
    // An idle session without one stays open.
    sleep(PAUSE + Duration::from_millis(300)).await;
    fixture.lock();
    assert_eq!(client.closed().await.0, 1008);
    assert_eq!(server.closed().await.0, 1008);
}

/// An upstream cannot switch on compression, and a refused handshake stays HTTP.
#[tokio::test]
async fn websocket_handshake_is_checked() {
    let extension = ("sec-websocket-extensions", "permessage-deflate");
    let (fixture, _peers) = Fixture::websocket(Some(extension)).await;
    fixture.put("KEY", PLAIN, &[API], false);
    let run = fixture.open(&["KEY"]).await;
    let (response, _) = fixture.handshake(&run, "/", &[]).await;
    assert_eq!(response.status(), 502);
    let wrong = ("sec-websocket-accept", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    let (fixture, _peers) = Fixture::websocket(Some(wrong)).await;
    fixture.put("KEY", PLAIN, &[API], false);
    fixture.put("OTHER", "other-value", &[FILES], false);
    let run = fixture.open(&["KEY", "OTHER"]).await;
    let (response, _) = fixture.handshake(&run, "/", &[]).await;
    assert_eq!(response.status(), 502);
    let target = format!("/?k={}", run.marker(1));
    let (response, _) = fixture.handshake(&run, &target, &[]).await;
    assert_eq!(response.status(), 403);
}
