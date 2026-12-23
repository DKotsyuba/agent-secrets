//! The marker proxy inside the service. It is the only place where a value leaves
//! the vault, and only into a verified TLS connection to a host its key allows.
//!
//! A run lives as long as the socket connection that opened it. Relayed connections
//! name the run, speak TLS with a certificate for the requested host and are parsed
//! by hyper on both sides. Every request is a new decision against the vault.

mod text;
mod websocket;

use crate::{
    daemon::{Code, SharedVault, reply, with_vault},
    vault::{Refusal, RunKey, Vault},
};
use base64::{
    Engine,
    alphabet::STANDARD as ALPHABET,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use http_body_util::{BodyExt, Empty, Full, combinators::UnsyncBoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
    body::{Body, Bytes, Frame, Incoming},
    client::conn::http1::SendRequest,
    header::{self, HeaderName, HeaderValue},
    http::{request, uri::PathAndQuery},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    convert::Infallible,
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use text::{Encoding, Masker, Progress, Secrets, find, mask, replace, unfinished};
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UnixStream},
    sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch},
    task::JoinSet,
    time::{Instant, Sleep, sleep, timeout},
};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        crypto::{CryptoProvider, ring as tls_ring},
        pki_types::{PrivateKeyDer, ServerName},
    },
};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use zeroize::Zeroizing;

/// Open runs, in total and for one UID.
const MAX_RUNS: (usize, usize) = (128, 64);
/// Relayed connections, in total and for one UID.
const MAX_RELAYS: (usize, usize) = (256, 128);
const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 8 * 1024 * 1024;
/// Received bytes of buffered bodies and messages, in total and for one UID.
const MAX_BUFFERED: (usize, usize) = (128 * 1024 * 1024, 64 * 1024 * 1024);
/// Longest pause within an upload or message that is being buffered.
const PAUSE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });
const SETUP: Duration = Duration::from_secs(30);
/// Longest silence of an upstream response body.
const QUIET: Duration = Duration::from_secs(20 * 60);
/// Longest wait for a response to begin, including the upload.
const ANSWER: Duration = Duration::from_secs(60 * 60);
/// How long an idle client connection stays open between requests.
const KEEP_ALIVE: Duration = Duration::from_secs(5 * 60);
/// How long a refused upload is read so that the client sees the reply.
const DRAIN: Duration = Duration::from_secs(5);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

const BASE64: GeneralPurpose = GeneralPurpose::new(
    &ALPHABET,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type Payload = UnsyncBoxBody<Bytes, BoxError>;
type Sender = SendRequest<Payload>;
type Values = Vec<Option<Zeroizing<String>>>;

/// These critical sections cannot leave inconsistent data behind.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 256 bits from the operating system.
fn random() -> Result<[u8; 32], Code> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "unavailable")?;
    Ok(bytes)
}

/// Run a vault job once the previous one of the same account has left the vault. The
/// owner and other accounts therefore wait for at most one job of each account.
async fn in_turn<T: Send + 'static>(
    vault: &SharedVault,
    account: &Account,
    job: impl FnOnce(&mut Vault) -> Result<T, Code> + Send + 'static,
) -> Result<T, Code> {
    let turn = Arc::clone(&account.turn).acquire_owned().await;
    let turn = turn.map_err(|_| "unavailable")?;
    // The job keeps its turn even if the request is dropped meanwhile.
    let (result, _turn) =
        with_vault(Arc::clone(vault), move |vault| Ok((job(vault), turn))).await?;
    result
}

/// Counts long-lived connections per UID against a total and a per-UID bound.
struct Slots {
    limit: (usize, usize),
    used: Mutex<HashMap<u32, usize>>,
}

/// Returns its slot when dropped.
struct Slot<'a>(&'a Slots, u32);

impl Slots {
    fn new(limit: (usize, usize)) -> Self {
        Self {
            limit,
            used: Mutex::default(),
        }
    }

    fn take(&self, uid: u32) -> Option<Slot<'_>> {
        let mut used = locked(&self.used);
        if used.values().sum::<usize>() >= self.limit.0
            || used.get(&uid).is_some_and(|n| *n >= self.limit.1)
        {
            return None;
        }
        *used.entry(uid).or_default() += 1;
        Some(Slot(self, uid))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut used = locked(&self.0.used);
        if let Some(count) = used.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                used.remove(&self.1);
            }
        }
    }
}

/// What all runs of one UID share, so that no account can crowd out the others.
struct Account {
    /// The single place of this UID in the queue for the vault.
    turn: Arc<Semaphore>,
    /// One permit for each byte that may still be buffered.
    buffers: Arc<Semaphore>,
}

/// Buffered bytes that count for an account and for the service until dropped.
struct Reserved {
    own: OwnedSemaphorePermit,
    all: OwnedSemaphorePermit,
}

/// One open run. Names and markers share their index.
struct Run {
    uid: u32,
    account: Arc<Account>,
    owner: bool,
    names: Vec<String>,
    markers: Vec<String>,
    /// Hosts that any key allowed when the run opened. Others cannot be named, so
    /// that invented hosts leave no trace in the audit.
    hosts: HashSet<String>,
    closed: watch::Sender<bool>,
}

/// Ends the run when its connection ends in any way.
struct Lease<'a> {
    proxy: &'a Proxy,
    id: String,
    run: Arc<Run>,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        locked(&self.proxy.runs).remove(&self.id);
        self.run.closed.send_replace(true);
    }
}

/// The in-memory certificate authority and everything shared between runs.
pub(crate) struct Proxy {
    vault: SharedVault,
    locks: watch::Receiver<()>,
    authority: CertifiedIssuer<'static, KeyPair>,
    crypto: Arc<CryptoProvider>,
    upstream: TlsConnector,
    runs: Mutex<HashMap<String, Arc<Run>>>,
    run_slots: Slots,
    relay_slots: Slots,
    accounts: Mutex<HashMap<u32, Arc<Account>>>,
    buffers: Arc<Semaphore>,
    /// Tests replace the address of every host, never the certificate check.
    #[cfg(test)]
    address: Option<std::net::SocketAddr>,
}

/// Certificate fields shared by the authority and its leaves.
fn certificate(days: u32) -> Result<CertificateParams, Code> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "unavailable")?;
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let mut params = CertificateParams::default();
    params.not_before = epoch + now.saturating_sub(DAY);
    params.not_after = epoch + now + DAY * days;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "Agent Secrets proxy");
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

impl Proxy {
    /// Create the authority and load the system roots before the socket is published.
    pub(crate) fn start(vault: SharedVault) -> Result<Arc<Self>, Code> {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        Ok(Arc::new(Self::new(vault, roots)?))
    }

    fn new(vault: SharedVault, roots: RootCertStore) -> Result<Self, Code> {
        let mut params = certificate(3650)?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().map_err(|_| "unavailable")?;
        let authority = CertifiedIssuer::self_signed(params, key).map_err(|_| "unavailable")?;
        #[expect(deprecated, reason = "Ring is the provider of this product family")]
        let crypto = Arc::new(tls_ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(Arc::clone(&crypto))
            .with_safe_default_protocol_versions()
            .map_err(|_| "unavailable")?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let locks = vault.lock().map_err(|_| "unavailable")?.locks();
        Ok(Self {
            vault,
            locks,
            authority,
            crypto,
            upstream: TlsConnector::from(Arc::new(config)),
            runs: Mutex::default(),
            run_slots: Slots::new(MAX_RUNS),
            relay_slots: Slots::new(MAX_RELAYS),
            accounts: Mutex::default(),
            buffers: Arc::new(Semaphore::new(MAX_BUFFERED.0)),
            #[cfg(test)]
            address: None,
        })
    }

    /// Open a run and hold it until the peer closes the connection.
    pub(crate) async fn run(&self, mut stream: UnixStream, uid: u32, owner: bool, req: &Value) {
        let Some(_slot) = self.run_slots.take(uid) else {
            let _ = reply(&mut stream, Err("unavailable")).await;
            return;
        };
        let names = req["names"].as_array().into_iter().flatten();
        let names = names
            .filter_map(|n| n.as_str().map(str::to_owned))
            .collect();
        match self.admit(uid, owner, names).await {
            Ok((_lease, data)) => {
                if reply(&mut stream, Ok(&data)).await.is_ok() {
                    // The peer never speaks again. Anything it sends ends the run.
                    let _ = stream.read(&mut [0]).await;
                }
            }
            Err(code) => {
                let _ = reply(&mut stream, Err(code)).await;
            }
        }
    }

    fn account(&self, uid: u32) -> Arc<Account> {
        let mut accounts = locked(&self.accounts);
        let account = accounts.entry(uid).or_insert_with(|| {
            Arc::new(Account {
                turn: Arc::new(Semaphore::new(1)),
                buffers: Arc::new(Semaphore::new(MAX_BUFFERED.1)),
            })
        });
        Arc::clone(account)
    }

    /// Check the keys and register the run with fresh markers.
    async fn admit(
        &self,
        uid: u32,
        owner: bool,
        names: Vec<String>,
    ) -> Result<(Lease<'_>, Value), Code> {
        let account = self.account(uid);
        let (names, domains) = in_turn(&self.vault, &account, move |vault| {
            let domains = vault.admit(uid, owner, &names)?;
            Ok((names, domains))
        })
        .await?;
        let mut markers = Vec::with_capacity(names.len());
        for _ in &names {
            markers.push(text::marker(&random()?));
        }
        let hosts = domains.iter().flatten().cloned().collect();
        let id: String = random()?.iter().map(|b| format!("{b:02x}")).collect();
        let keys: Vec<_> = names
            .iter()
            .zip(&markers)
            .zip(domains)
            .map(|((name, marker), domains)| json!({"name":name,"marker":marker,"domains":domains}))
            .collect();
        let data = json!({"run":id,"ca":self.authority.pem(),"keys":keys});
        let run = Arc::new(Run {
            uid,
            account,
            owner,
            names,
            markers,
            hosts,
            closed: watch::Sender::new(false),
        });
        locked(&self.runs).insert(id.clone(), Arc::clone(&run));
        let lease = Lease {
            proxy: self,
            id,
            run,
        };
        Ok((lease, data))
    }

    /// Serve one client connection to a host until it or its run ends.
    pub(crate) async fn relay(self: Arc<Self>, mut stream: UnixStream, uid: u32, req: &Value) {
        let run = req["run"].as_str().unwrap_or_default();
        let run = locked(&self.runs).get(run).cloned();
        let host = req["host"].as_str().unwrap_or_default().to_owned();
        let Some(run) = run.filter(|run| run.uid == uid && run.hosts.contains(&host)) else {
            let _ = reply(&mut stream, Err("forbidden")).await;
            return;
        };
        let proxy = Arc::clone(&self);
        let Some(_slot) = proxy.relay_slots.take(uid) else {
            let _ = reply(&mut stream, Err("unavailable")).await;
            return;
        };
        let mut closed = run.closed.subscribe();
        let relay = Arc::new(Relay {
            proxy: self,
            run,
            host,
            sender: tokio::sync::Mutex::default(),
            tasks: Mutex::default(),
            session: Mutex::default(),
        });
        tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => {}
            _ = relay.serve(stream) => {}
        }
    }

    /// Issue a certificate for exactly one host.
    fn acceptor(&self, host: &str) -> Result<TlsAcceptor, BoxError> {
        let mut params = certificate(30)?;
        params.subject_alt_names = CertificateParams::new([host.to_owned()])?.subject_alt_names;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate()?;
        let leaf = params.signed_by(&key, &self.authority)?;
        let mut config = ServerConfig::builder_with_provider(Arc::clone(&self.crypto))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone(), self.authority.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der())?,
            )?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    /// Account for received bytes until `held` is dropped. False means that the
    /// account or the service is busy.
    fn reserve(&self, account: &Account, held: &mut Option<Reserved>, size: usize) -> bool {
        let take = |permits: &Arc<Semaphore>| {
            let size = u32::try_from(size).ok()?;
            Arc::clone(permits).try_acquire_many_owned(size).ok()
        };
        let (Some(own), Some(all)) = (take(&account.buffers), take(&self.buffers)) else {
            return false;
        };
        match held {
            Some(held) => {
                held.own.merge(own);
                held.all.merge(all);
            }
            None => *held = Some(Reserved { own, all }),
        }
        true
    }

    async fn dial(&self, host: &str) -> io::Result<TcpStream> {
        #[cfg(test)]
        if let Some(address) = self.address {
            return TcpStream::connect(address).await;
        }
        TcpStream::connect((host, 443)).await
    }
}

/// An error reply that the proxy writes itself. It never contains a value.
#[derive(Debug)]
struct Failure {
    status: StatusCode,
    error: &'static str,
    reason: String,
}

impl Failure {
    fn refused(status: StatusCode, reason: impl Into<String>) -> Self {
        Self {
            status,
            error: "agent_secrets_refused",
            reason: reason.into(),
        }
    }

    fn unavailable(status: StatusCode, reason: impl Into<String>) -> Self {
        Self {
            status,
            error: "agent_secrets_unavailable",
            reason: reason.into(),
        }
    }

    /// Explain a recorded refusal in words an agent can act on.
    fn from_refusal(Refusal { name, reason }: &Refusal, host: &str) -> Self {
        let owner = "Only the owner can change this.";
        let (status, text) = match *reason {
            "domain_not_allowed" => (
                StatusCode::FORBIDDEN,
                format!("Key {name} is not allowed for {host}. {owner}"),
            ),
            "body_not_allowed" => (
                StatusCode::FORBIDDEN,
                format!(
                    "Key {name} is not allowed in a request body or WebSocket message to {host}. {owner}"
                ),
            ),
            "expired" => (
                StatusCode::FORBIDDEN,
                format!("Key {name} has expired. {owner}"),
            ),
            "not_a_header_value" => (
                StatusCode::FORBIDDEN,
                format!("The value of key {name} cannot be sent unchanged in an HTTP header."),
            ),
            "too_large" => (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("The request is too large with the value of key {name}."),
            ),
            _ => (
                StatusCode::FORBIDDEN,
                format!("Key {name} is revoked or not granted to this account. {owner}"),
            ),
        };
        Self::refused(status, text)
    }

    fn into_response(self) -> Response<Payload> {
        let body = json!({"error":self.error,"reason":self.reason}).to_string();
        let mut response = Response::new(full(body.into()));
        *response.status_mut() = self.status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response
    }
}

fn full(bytes: Bytes) -> Payload {
    Full::new(bytes).map_err(|e| match e {}).boxed_unsync()
}

fn empty() -> Payload {
    Empty::new().map_err(|e| match e {}).boxed_unsync()
}

/// One client connection to one host.
struct Relay {
    proxy: Arc<Proxy>,
    run: Arc<Run>,
    host: String,
    /// The upstream connection between two requests.
    sender: tokio::sync::Mutex<Option<Sender>>,
    /// Upstream connection drivers, which end with the relay.
    tasks: Mutex<JoinSet<()>>,
    /// Set by an accepted handshake and continued after the HTTP connection ends.
    session: Mutex<Option<websocket::Session>>,
}

/// The body of a request and whether the client is sending it.
struct Upload {
    body: Option<Incoming>,
    started: bool,
}

impl Relay {
    /// Terminate TLS and serve requests, then a WebSocket session if one was accepted.
    async fn serve(self: &Arc<Self>, mut stream: UnixStream) -> Result<(), BoxError> {
        let acceptor = self.proxy.acceptor(&self.host)?;
        reply(&mut stream, Ok(&json!({}))).await?;
        let stream = timeout(SETUP, acceptor.accept(stream)).await??;
        let service = service_fn(|req| {
            let relay = Arc::clone(self);
            async move { Ok::<_, Infallible>(relay.respond(req).await) }
        });
        hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(KEEP_ALIVE)
            .max_buf_size(MAX_HEAD)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await?;
        let session = locked(&self.session).take();
        if let Some(session) = session {
            session.run(self).await;
        }
        Ok(())
    }

    /// Answer one request. A refused upload is read for a moment, because a client
    /// that is still sending would otherwise lose the explanation.
    async fn respond(&self, mut req: Request<Incoming>) -> Response<Payload> {
        // Reading asks a waiting client to start, so leave an untouched body alone.
        let started = !req.headers().contains_key(header::EXPECT);
        let upgrade = is_websocket(&req).then(|| hyper::upgrade::on(&mut req));
        let (parts, body) = req.into_parts();
        let mut upload = Upload {
            body: Some(body),
            started,
        };
        match self.forward(parts, &mut upload, upgrade).await {
            Ok(response) => response,
            Err(failure) => {
                // A client that stopped sending gets its answer at once.
                let sending = upload.started && failure.status != StatusCode::REQUEST_TIMEOUT;
                if let Some(mut body) = upload.body.filter(|_| sending) {
                    let rest = async { while let Some(Ok(_)) = body.frame().await {} };
                    let _ = timeout(DRAIN, rest).await;
                }
                failure.into_response()
            }
        }
    }

    /// Decide, record and send one request.
    async fn forward(
        &self,
        parts: request::Parts,
        upload: &mut Upload,
        upgrade: Option<hyper::upgrade::OnUpgrade>,
    ) -> Result<Response<Payload>, Failure> {
        let target = self.target(&parts.method, &parts.uri)?;
        // Subscribe first, so that a lock after the decision ends the session.
        let mut locks = self.proxy.locks.clone();
        locks.mark_unchanged();
        let keys = self.inspect().await?;
        let here = |key: &RunKey| key.domains.contains(&self.host);

        let mut headers = parts.headers;
        strip(&mut headers);
        let length = headers.remove(header::CONTENT_LENGTH);
        for name in [
            header::HOST,
            header::EXPECT,
            header::ACCEPT_ENCODING,
            // A part of an echoed value could not be recognized.
            header::RANGE,
            header::IF_RANGE,
            header::SEC_WEBSOCKET_EXTENSIONS,
        ] {
            headers.remove(name);
        }
        let host = HeaderValue::from_str(&self.host);
        headers.insert(header::HOST, host.map_err(|_| broken())?);
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        if upgrade.is_some() {
            offer_upgrade(&mut headers);
        }

        let has_body = upload
            .body
            .as_ref()
            .is_some_and(|body| !body.is_end_stream());
        if has_body && upgrade.is_some() {
            return Err(Failure::refused(
                StatusCode::BAD_REQUEST,
                "A WebSocket handshake cannot have a body.",
            ));
        }
        let buffered = has_body && keys.iter().any(|key| here(key) && key.body);
        let mut reserved = None;
        let content = match upload.body.as_mut() {
            Some(body) if buffered => {
                upload.started = true;
                Some(self.collect(body, &mut reserved).await?)
            }
            _ => None,
        };
        let draft = Draft {
            run: Arc::clone(&self.run),
            target,
            headers,
            content,
        };

        let used = draft.used();
        let listed = keys.iter().any(here);
        if used.is_empty() && !listed {
            return Err(Failure::refused(
                StatusCode::FORBIDDEN,
                format!(
                    "No key of this run is allowed for {} any more. Only the owner can change this.",
                    self.host
                ),
            ));
        }
        // Connect before the decision. Nothing may delay the request after it.
        let sender = if listed {
            Some(self.sender().await?)
        } else {
            None
        };
        let built = if used.is_empty() {
            draft
                .build(Vec::new())
                .map_err(|refusal| self.explain(&refusal))?
        } else {
            self.release(used, move |values| draft.build(values))
                .await?
        };
        let Some(mut sender) = sender else {
            return Err(Failure::unavailable(
                StatusCode::BAD_GATEWAY,
                "The permissions of a key changed during the request. Try again.",
            ));
        };

        // Mask the values sent, their Basic credentials and every other key of the run.
        let current = keys.into_iter().map(|key| key.value).collect::<Vec<_>>();
        let secrets = [built.values, current].into_iter().flat_map(|values| {
            let markers = self.run.markers.iter().cloned();
            values
                .into_iter()
                .zip(markers)
                .filter_map(|(value, marker)| Some((value?, marker)))
        });
        let secrets = Arc::new(Secrets::new(built.credentials.into_iter().chain(secrets)));

        let mut headers = built.headers;
        let mut refused = None;
        let payload = if let Some(content) = built.content {
            headers.insert(header::CONTENT_LENGTH, content.len().into());
            full(content)
        } else if let Some(incoming) = upload.body.take_if(|_| has_body) {
            match length {
                Some(length) => headers.insert(header::CONTENT_LENGTH, length),
                None => headers.insert(
                    header::TRANSFER_ENCODING,
                    HeaderValue::from_static("chunked"),
                ),
            };
            let (scan, outcome) = self.scan(incoming);
            refused = Some(outcome);
            scan.boxed_unsync()
        } else {
            if let Some(length) = length {
                headers.insert(header::CONTENT_LENGTH, length);
            }
            empty()
        };
        let accept = headers
            .get(header::SEC_WEBSOCKET_KEY)
            .and_then(|key| derive_accept_key(key.as_bytes()).parse().ok());
        let mut request = Request::new(payload);
        *request.method_mut() = parts.method.clone();
        *request.uri_mut() = Uri::from(built.target);
        *request.headers_mut() = headers;

        let response = self.send(&mut sender, request);
        let response = if let Some(mut refused) = refused {
            let (response, refusal) = tokio::select! {
                biased;
                Ok(refusal) = &mut refused => (None, Some(refusal)),
                response = response => (Some(response), None),
            };
            // A refused body ends the exchange before its refusal is recorded.
            let refusal = match &response {
                Some(Err(_)) if !refused.is_terminated() => {
                    timeout(SETUP, refused).await.ok().and_then(Result::ok)
                }
                _ => refusal,
            };
            if let Some((failure, rest)) = refusal {
                *upload = Upload {
                    body: Some(rest),
                    started: true,
                };
                return Err(failure);
            }
            response.ok_or_else(broken)??
        } else {
            response.await?
        };
        *self.sender.lock().await = Some(sender);
        self.answer(&parts.method, response, secrets, accept, upgrade, locks)
            .await
    }

    /// Accept only the origin form or an absolute form that names this host.
    fn target(&self, method: &Method, uri: &Uri) -> Result<String, Failure> {
        if method == Method::CONNECT {
            return Err(Failure::refused(
                StatusCode::METHOD_NOT_ALLOWED,
                "CONNECT is not possible inside a proxied connection.",
            ));
        }
        if let Some(authority) = uri.authority() {
            let name = authority.as_str();
            let name = name.strip_suffix(":443").unwrap_or(name);
            if uri.scheme_str() != Some("https") || !name.eq_ignore_ascii_case(&self.host) {
                return Err(Failure::refused(
                    StatusCode::BAD_REQUEST,
                    format!("The request target names another host than {}.", self.host),
                ));
            }
        }
        Ok(uri
            .path_and_query()
            .map_or("/", PathAndQuery::as_str)
            .to_owned())
    }

    async fn inspect(&self) -> Result<Vec<RunKey>, Failure> {
        let run = Arc::clone(&self.run);
        in_turn(&self.proxy.vault, &self.run.account, move |vault| {
            vault.inspect(run.uid, run.owner, &run.names)
        })
        .await
        .map_err(|_| locked_out())
    }

    fn explain(&self, refusal: &Refusal) -> Failure {
        Failure::from_refusal(refusal, &self.host)
    }

    /// Let the vault decide and record the use of keys, then build with their values.
    async fn release<T: Send + 'static>(
        &self,
        used: BTreeMap<usize, bool>,
        build: impl FnOnce(Values) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Failure> {
        let run = Arc::clone(&self.run);
        let host = self.host.clone();
        in_turn(&self.proxy.vault, &self.run.account, move |vault| {
            let keys: Vec<_> = used
                .iter()
                .map(|(&key, &in_body)| (run.names[key].as_str(), in_body))
                .collect();
            vault.release(run.uid, run.owner, &host, &keys, |released| {
                let mut values = vec![None; run.names.len()];
                for (&key, value) in used.keys().zip(released) {
                    values[key] = Some(value);
                }
                build(values)
            })
        })
        .await
        .map_err(|_| locked_out())?
        .map_err(|refusal| self.explain(&refusal))
    }

    /// Buffer a body that may contain a permitted marker.
    async fn collect(
        &self,
        body: &mut Incoming,
        reserved: &mut Option<Reserved>,
    ) -> Result<Vec<u8>, Failure> {
        let mut content = Vec::new();
        loop {
            let Ok(frame) = timeout(PAUSE, body.frame()).await else {
                return Err(Failure::refused(
                    StatusCode::REQUEST_TIMEOUT,
                    "The request body stopped arriving.",
                ));
            };
            let Some(frame) = frame else {
                return Ok(content);
            };
            let frame = frame.map_err(|_| {
                Failure::refused(StatusCode::BAD_REQUEST, "The request body is incomplete.")
            })?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if content.len() + data.len() > MAX_BODY {
                return Err(Failure::refused(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Request bodies to this host are limited to 8 MiB, because a key of this run is allowed in them.",
                ));
            }
            if !self.reserve(reserved, data.len()) {
                return Err(Failure::unavailable(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Too many large requests are in progress. Try again later.",
                ));
            }
            content.extend_from_slice(&data);
        }
    }

    fn reserve(&self, held: &mut Option<Reserved>, size: usize) -> bool {
        self.proxy.reserve(&self.run.account, held, size)
    }

    /// Watch a streamed body. The refusal is recorded even if the response has
    /// already begun, in which case ending the upstream request ends the response.
    fn scan(&self, incoming: Incoming) -> (Scan, oneshot::Receiver<(Failure, Incoming)>) {
        let (found, detected) = oneshot::channel();
        let (send, outcome) = oneshot::channel();
        let run = Arc::clone(&self.run);
        let vault = Arc::clone(&self.proxy.vault);
        let host = self.host.clone();
        tokio::spawn(async move {
            let Ok((key, rest)): Result<(usize, Incoming), _> = detected.await else {
                return;
            };
            let refusal = Refusal {
                name: run.names[key].clone(),
                reason: "body_not_allowed",
            };
            let failure = Failure::from_refusal(&refusal, &host);
            let account = Arc::clone(&run.account);
            let refuse = move |vault: &mut Vault| vault.refuse(run.uid, &host, &refusal);
            let _ = in_turn(&vault, &account, refuse).await;
            let _ = send.send((failure, rest));
        });
        let scan = Scan {
            incoming: Some(incoming),
            run: Arc::clone(&self.run),
            held: Vec::new(),
            found: Some(found),
        };
        (scan, outcome)
    }

    /// Reuse the idle upstream connection or open a new one.
    async fn sender(&self) -> Result<Sender, Failure> {
        let idle = self.sender.lock().await.take();
        if let Some(mut sender) = idle
            && timeout(Duration::from_secs(1), sender.ready())
                .await
                .is_ok_and(|ready| ready.is_ok())
        {
            return Ok(sender);
        }
        self.connect().await
    }

    async fn connect(&self) -> Result<Sender, Failure> {
        let connect = async {
            let stream = self.proxy.dial(&self.host).await?;
            stream.set_nodelay(true)?;
            let name = ServerName::try_from(self.host.clone())?;
            let stream = self.proxy.upstream.connect(name, stream).await?;
            let (sender, connection) = hyper::client::conn::http1::Builder::new()
                .max_buf_size(4 * MAX_HEAD)
                .handshake(TokioIo::new(stream))
                .await?;
            Ok::<_, BoxError>((sender, connection))
        };
        let (sender, connection) = timeout(SETUP, connect)
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or_else(|| {
                Failure::unavailable(
                    StatusCode::BAD_GATEWAY,
                    format!("No verified connection to {} was possible.", self.host),
                )
            })?;
        let mut tasks = locked(&self.tasks);
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            let _ = connection.with_upgrades().await;
        });
        Ok(sender)
    }

    /// Send the request now or not at all. A new connection could take a while, and the
    /// vault may lock or the key change in that time.
    async fn send(
        &self,
        sender: &mut Sender,
        request: Request<Payload>,
    ) -> Result<Response<Incoming>, Failure> {
        let unsent = match timeout(ANSWER, sender.try_send_request(request)).await {
            Ok(Ok(response)) => return Ok(response),
            Ok(Err(mut error)) => error.take_message().is_some(),
            Err(_) => false,
        };
        let reason = if unsent {
            "closed the connection before the request was sent. Try again."
        } else {
            "did not complete the request."
        };
        Err(Failure::unavailable(
            StatusCode::BAD_GATEWAY,
            format!("{} {reason}", self.host),
        ))
    }

    /// Turn the upstream response into a masked one.
    async fn answer(
        &self,
        method: &Method,
        mut upstream: Response<Incoming>,
        secrets: Arc<Secrets>,
        accept: Option<HeaderValue>,
        upgrade: Option<hyper::upgrade::OnUpgrade>,
        locks: watch::Receiver<()>,
    ) -> Result<Response<Payload>, Failure> {
        let status = upstream.status();
        let switched = status == StatusCode::SWITCHING_PROTOCOLS;
        let unexpected = |what: &str| {
            Failure::unavailable(
                StatusCode::BAD_GATEWAY,
                format!("{} sent {what}, which cannot be checked.", self.host),
            )
        };
        let other = |name: HeaderName, expected: &'static str| {
            let mut values = upstream.headers().get_all(name).into_iter();
            values.any(|v| {
                !v.as_bytes()
                    .trim_ascii()
                    .eq_ignore_ascii_case(expected.as_bytes())
            })
        };
        if other(header::CONTENT_ENCODING, "identity")
            || other(header::TRANSFER_ENCODING, "chunked")
        {
            return Err(unexpected("an encoded response"));
        }
        if switched
            && (upgrade.is_none()
                || upstream
                    .headers()
                    .contains_key(header::SEC_WEBSOCKET_EXTENSIONS)
                || upstream.headers().get(header::SEC_WEBSOCKET_ACCEPT) != accept.as_ref())
        {
            return Err(unexpected("an unexpected upgrade"));
        }
        let on_upstream = switched.then(|| hyper::upgrade::on(&mut upstream));
        let (parts, incoming) = upstream.into_parts();
        let mut headers = parts.headers;
        strip(&mut headers);
        let keeps_length = method == Method::HEAD || status == StatusCode::NOT_MODIFIED;
        if !keeps_length {
            headers.remove(header::CONTENT_LENGTH);
        }
        for value in headers.values_mut() {
            let masked = mask(&secrets, value.as_bytes());
            if masked != value.as_bytes() {
                *value = HeaderValue::from_bytes(&masked).map_err(|_| broken())?;
            }
        }
        let payload = if let (Some(client), Some(upstream)) = (upgrade, on_upstream) {
            offer_upgrade(&mut headers);
            *locked(&self.session) =
                Some(websocket::Session::new(client, upstream, secrets, locks));
            empty()
        } else if incoming.is_end_stream() {
            empty()
        } else {
            Masked {
                incoming,
                masker: Some(Masker::new(secrets)),
                ended: false,
                paused: false,
                quiet: Box::pin(sleep(QUIET)),
            }
            .boxed_unsync()
        };
        // A new response also drops the reason phrase, which could echo a value.
        let mut response = Response::new(payload);
        *response.status_mut() = status;
        *response.headers_mut() = headers;
        Ok(response)
    }
}

fn locked_out() -> Failure {
    Failure::unavailable(
        StatusCode::SERVICE_UNAVAILABLE,
        "The vault is locked or unavailable. The owner can unlock it.",
    )
}

fn broken() -> Failure {
    Failure::unavailable(
        StatusCode::BAD_GATEWAY,
        "The message could not be processed safely.",
    )
}

/// The parts of a request that can carry a marker.
struct Draft {
    run: Arc<Run>,
    target: String,
    headers: HeaderMap,
    content: Option<Vec<u8>>,
}

/// A request with values in place of its markers.
struct Built {
    target: PathAndQuery,
    headers: HeaderMap,
    content: Option<Bytes>,
    values: Values,
    /// Encoded Basic credentials as sent, each with the text the client sent.
    credentials: Vec<(Zeroizing<String>, String)>,
}

impl Draft {
    /// Which keys occur, and whether they occur in the body.
    fn used(&self) -> BTreeMap<usize, bool> {
        let mut used = BTreeMap::new();
        let mut note = |text: &[u8], in_body: bool| {
            for hit in find(text, &self.run.markers) {
                *used.entry(hit.key).or_default() |= in_body;
            }
        };
        note(self.target.as_bytes(), false);
        for (name, value) in &self.headers {
            note(value.as_bytes(), false);
            if let Some((_, decoded)) = basic(name, value) {
                note(&decoded, false);
            }
        }
        if let Some(content) = &self.content {
            note(content, true);
        }
        used
    }

    /// Replace the markers in one text or name the key that does not fit.
    fn fill(
        &self,
        text: &[u8],
        values: &Values,
        encoding: Encoding,
        limit: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, Refusal> {
        let hits = find(text, &self.run.markers);
        let Some(first) = hits.first() else {
            return Ok(None);
        };
        replace(text, &hits, values, encoding, limit)
            .map(Some)
            .ok_or_else(|| self.refusal(first.key, "too_large"))
    }

    fn refusal(&self, key: usize, reason: &'static str) -> Refusal {
        Refusal {
            name: self.run.names[key].clone(),
            reason,
        }
    }

    fn build(mut self, values: Values) -> Result<Built, Refusal> {
        let mut credentials = Vec::new();
        let mut headers = self.headers.clone();
        for (name, value) in &mut headers {
            let original = value.clone();
            let raw = self.fill(original.as_bytes(), &values, Encoding::Raw, MAX_HEAD)?;
            let filled = if let Some(filled) = raw {
                filled
            } else if let Some((token, decoded)) = basic(name, &original)
                && let Some(filled) = self.fill(&decoded, &values, Encoding::Raw, MAX_HEAD)?
            {
                let sent = Zeroizing::new(BASE64.encode(&*filled));
                let mut line = Zeroizing::new(Vec::with_capacity(6 + sent.len()));
                line.extend_from_slice(b"Basic ");
                line.extend_from_slice(sent.as_bytes());
                // The first entry of a text wins, so an exact echo keeps its padding.
                let bare = Zeroizing::new(sent.trim_end_matches('=').to_owned());
                credentials.push((sent, token.to_owned()));
                credentials.push((bare, token.trim_end_matches('=').to_owned()));
                line
            } else {
                continue;
            };
            // Surrounding whitespace is not part of a header value.
            let trimmed = filled.trim_ascii().len() != filled.len();
            let filled = HeaderValue::from_maybe_shared(Bytes::from_owner(filled));
            match filled {
                Ok(mut filled) if !trimmed => {
                    filled.set_sensitive(true);
                    *value = filled;
                }
                _ => {
                    let hits = find(original.as_bytes(), &self.run.markers);
                    let key = hits.first().map_or(0, |hit| hit.key);
                    return Err(self.refusal(key, "not_a_header_value"));
                }
            }
        }
        let target = match self.fill(
            self.target.as_bytes(),
            &values,
            Encoding::Percent,
            MAX_HEAD - 2,
        )? {
            Some(filled) => PathAndQuery::from_maybe_shared(Bytes::from_owner(filled)),
            None => PathAndQuery::try_from(self.target.as_str()),
        }
        .map_err(|_| self.refusal(0, "too_large"))?;
        let content = match self.content.take() {
            Some(content) => {
                let encoding = body_encoding(&self.headers);
                Some(match self.fill(&content, &values, encoding, MAX_BODY)? {
                    Some(filled) => Bytes::from_owner(filled),
                    None => Bytes::from(content),
                })
            }
            None => None,
        };
        Ok(Built {
            target,
            headers,
            content,
            values,
            credentials,
        })
    }
}

/// Decode Basic credentials, keeping the encoded text.
fn basic<'a>(name: &HeaderName, value: &'a HeaderValue) -> Option<(&'a str, Vec<u8>)> {
    if name != header::AUTHORIZATION {
        return None;
    }
    let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
    let token = token.trim();
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    Some((token, BASE64.decode(token).ok()?))
}

/// How a value has to be written in a body of this type.
fn body_encoding(headers: &HeaderMap) -> Encoding {
    let kind = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if kind == "application/json" || kind.ends_with("+json") {
        Encoding::Json
    } else if kind == "application/x-www-form-urlencoded" {
        Encoding::Percent
    } else {
        Encoding::Raw
    }
}

/// Whether a comma-separated header contains a token.
fn has_token(headers: &HeaderMap, name: HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .into_iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|item| item.trim().eq_ignore_ascii_case(token))
}

fn is_websocket(req: &Request<Incoming>) -> bool {
    req.method() == Method::GET
        && req.version() == Version::HTTP_11
        && has_token(req.headers(), header::CONNECTION, "upgrade")
        && has_token(req.headers(), header::UPGRADE, "websocket")
}

fn offer_upgrade(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

/// Remove every header that describes a single connection.
fn strip(headers: &mut HeaderMap) {
    let named: Vec<_> = headers
        .get_all(header::CONNECTION)
        .into_iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse::<HeaderName>().ok())
        .collect();
    for name in named.into_iter().chain([
        header::CONNECTION,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
    ]) {
        headers.remove(name);
    }
}

/// A request body that ends with an error before a complete marker leaves.
struct Scan {
    incoming: Option<Incoming>,
    run: Arc<Run>,
    held: Vec<u8>,
    found: Option<oneshot::Sender<(usize, Incoming)>>,
}

impl Body for Scan {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        loop {
            let Some(incoming) = &mut this.incoming else {
                return Poll::Ready(None);
            };
            match std::task::ready!(Pin::new(incoming).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    // Trailers are dropped.
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    let mut text = std::mem::take(&mut this.held);
                    text.extend_from_slice(&data);
                    if let Some(hit) = find(&text, &this.run.markers).first() {
                        if let (Some(found), Some(rest)) = (this.found.take(), this.incoming.take())
                        {
                            let _ = found.send((hit.key, rest));
                        }
                        return Poll::Ready(Some(Err("marker in body".into())));
                    }
                    let held = unfinished(&text, &this.run.markers);
                    this.held = text.split_off(text.len() - held);
                    if !text.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(text.into()))));
                    }
                }
                Some(Err(error)) => {
                    this.incoming = None;
                    return Poll::Ready(Some(Err(error.into())));
                }
                None => {
                    this.incoming = None;
                    if !this.held.is_empty() {
                        let held = std::mem::take(&mut this.held);
                        return Poll::Ready(Some(Ok(Frame::data(held.into()))));
                    }
                }
            }
        }
    }
}

/// A response body without values. If the host fails, the held rest is dropped.
struct Masked {
    incoming: Incoming,
    /// Absent after the end of the body.
    masker: Option<Masker>,
    /// No more input will follow.
    ended: bool,
    /// Work is left, but other tasks run first.
    paused: bool,
    quiet: Pin<Box<Sleep>>,
}

impl Body for Masked {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if std::mem::take(&mut this.paused) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        loop {
            let Some(masker) = &mut this.masker else {
                return Poll::Ready(None);
            };
            let mut output = Vec::new();
            this.paused = masker.step(&mut output, usize::MAX) == Progress::More;
            if !output.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(output.into()))));
            }
            if std::mem::take(&mut this.paused) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if this.ended {
                this.masker = None;
                continue;
            }
            let Poll::Ready(frame) = Pin::new(&mut this.incoming).poll_frame(cx) else {
                std::task::ready!(this.quiet.as_mut().poll(cx));
                this.masker = None;
                return Poll::Ready(Some(Err("upstream is silent".into())));
            };
            this.quiet.as_mut().reset(Instant::now() + QUIET);
            match frame {
                Some(Ok(frame)) => {
                    // Trailers are dropped.
                    if let Some(data) = frame.data_ref() {
                        masker.feed(data);
                    }
                }
                Some(Err(error)) => {
                    this.masker = None;
                    return Poll::Ready(Some(Err(error.into())));
                }
                None => {
                    masker.end();
                    this.ended = true;
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
