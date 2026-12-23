//! The CLI runner: a private local CONNECT proxy and one supervised child whose
//! environment holds markers. It never sees a value. The connection that opened the
//! run stays with this process, so that the run ends when the process does.

use crate::{
    client::{Endpoint, request},
    vault,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{self, HeaderValue},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use ring::rand::{SecureRandom, SystemRandom};
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    convert::Infallible,
    env,
    ffi::OsString,
    future::Future,
    io::{self, IsTerminal, Write},
    os::unix::process::ExitStatusExt,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tempfile::NamedTempFile;
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream, UnixStream},
    process::{Child, Command},
    signal::unix::{Signal as SignalStream, SignalKind, signal},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::{AbortHandle, JoinSet},
    time::{Instant, sleep, sleep_until, timeout},
};

const STOP_LIMIT: Duration = Duration::from_secs(1);
/// Tunnels of the child at one time.
const MAX_CONNECTIONS: usize = 256;
/// Connections that have not shown the token. Every local account can open them.
const MAX_STRANGERS: usize = 64;
/// Time for the head of a request.
const HEAD_LIMIT: Duration = Duration::from_secs(5);
const CONNECT_LIMIT: Duration = Duration::from_secs(30);
const USER: &str = "agent-secrets";
/// Variables that hold the runner's proxy URL.
const PROXY_VARS: [&str; 4] = ["HTTPS_PROXY", "https_proxy", "WSS_PROXY", "wss_proxy"];
/// Variables that point to the certificate bundle.
const BUNDLE_VARS: [&str; 5] = [
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
];

/// Names that reach the loader, change command lookup or belong to the runner.
fn reserved(name: &str) -> bool {
    name == "PATH"
        || name == "NO_PROXY"
        || name == "NODE_USE_ENV_PROXY"
        || name.starts_with("LD_")
        || PROXY_VARS.contains(&name)
        || BUNDLE_VARS.contains(&name)
}

/// Open a run for the keys and supervise one command until it ends.
pub(crate) async fn run(
    endpoint: Endpoint,
    names: &[String],
    argv: &[OsString],
) -> Result<ExitCode, &'static str> {
    let (program, args) = argv.split_first().ok_or("invalid_request")?;
    let runner = Runner::open(endpoint, names).await?;
    let mut command = Command::new(program);
    command.args(args);
    runner.supervise(command).await.map_err(|_| "unavailable")
}

/// Everything that lives as long as the child.
struct Runner {
    listener: TcpListener,
    gate: Arc<Gate>,
    env: Vec<(String, OsString)>,
    /// Closing this connection ends the run in the service.
    _lease: UnixStream,
    _bundle: NamedTempFile,
}

/// Decides about each connection of the child.
struct Gate {
    endpoint: Endpoint,
    run: String,
    /// Hosts that the service handles, fixed when the run opens.
    hosts: Vec<String>,
    /// The only valid user and token.
    credentials: String,
    /// One permit for each tunnel that may still be opened.
    slots: Arc<Semaphore>,
}

impl Runner {
    /// Open the run, then prepare the listener, the bundle and the environment.
    async fn open(endpoint: Endpoint, names: &[String]) -> Result<Self, &'static str> {
        if names.iter().any(|name| reserved(name)) {
            return Err("invalid_request");
        }
        let mut unique: Vec<&String> = Vec::new();
        for name in names {
            if !unique.contains(&name) {
                unique.push(name);
            }
        }
        let (lease, data) = request(&endpoint, json!({"op":"run","names":unique})).await?;
        let mut env = Vec::new();
        let mut hosts = Vec::new();
        for key in data["keys"].as_array().ok_or("unavailable")? {
            let name = key["name"].as_str().ok_or("unavailable")?;
            let marker = key["marker"].as_str().ok_or("unavailable")?;
            env.push((name.to_owned(), marker.into()));
            let domains = key["domains"].as_array().ok_or("unavailable")?;
            hosts.extend(domains.iter().filter_map(|d| d.as_str().map(str::to_owned)));
        }
        if !unique.into_iter().eq(env.iter().map(|(name, _)| name)) {
            return Err("unavailable");
        }

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "unavailable")?;
        let port = listener.local_addr().map_err(|_| "unavailable")?.port();
        let mut token = [0; 32];
        SystemRandom::new()
            .fill(&mut token)
            .map_err(|_| "unavailable")?;
        let token: String = token.iter().map(|b| format!("{b:02x}")).collect();
        let bundle =
            bundle(data["ca"].as_str().ok_or("unavailable")?).map_err(|_| "unavailable")?;

        let credentials = format!("{USER}:{token}");
        let url = format!("http://{credentials}@127.0.0.1:{port}");
        env.extend(PROXY_VARS.map(|name| (name.to_owned(), url.clone().into())));
        env.extend(BUNDLE_VARS.map(|name| (name.to_owned(), bundle.path().into())));
        env.push(("NODE_USE_ENV_PROXY".to_owned(), "1".into()));
        env.extend(no_proxy(env::var_os("NO_PROXY"), env::var_os("no_proxy")));
        Ok(Self {
            listener,
            gate: Arc::new(Gate {
                endpoint,
                run: data["run"].as_str().ok_or("unavailable")?.to_owned(),
                hosts,
                credentials,
                slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            }),
            env,
            _lease: lease,
            _bundle: bundle,
        })
    }

    /// Run the command with inherited standard streams, serving its connections.
    async fn supervise(&self, mut command: Command) -> io::Result<ExitCode> {
        let changes = signal(SignalKind::child())?;
        let mut interrupts = Interrupts::new()?;
        let isolated = !io::stdin().is_terminal()
            && !io::stdout().is_terminal()
            && !io::stderr().is_terminal();
        if isolated {
            command.process_group(0);
        }
        command
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .kill_on_drop(true);
        let child = command.spawn()?;
        tokio::select! {
            code = supervise(child, isolated, changes, interrupts.recv(isolated)) => code,
            () = self.serve() => Ok(ExitCode::FAILURE),
        }
    }

    /// Accept connections until dropped. Strangers cannot take the place of the child:
    /// a new connection replaces the oldest one that has not shown the token.
    async fn serve(&self) {
        let mut connections = JoinSet::new();
        let mut strangers: VecDeque<(AbortHandle, Arc<AtomicBool>)> = VecDeque::new();
        loop {
            let Ok((stream, _)) = self.listener.accept().await else {
                // Out of descriptors, for example. The child may free some.
                sleep(Duration::from_millis(100)).await;
                continue;
            };
            while connections.try_join_next().is_some() {}
            strangers.retain(|(task, known)| !task.is_finished() && !known.load(Ordering::Relaxed));
            if strangers.len() >= MAX_STRANGERS
                && let Some((oldest, known)) = strangers.pop_front()
                && !known.swap(true, Ordering::Relaxed)
            {
                oldest.abort();
            }
            let known = Arc::new(AtomicBool::new(false));
            let served = Arc::clone(&self.gate).serve(stream, Arc::clone(&known));
            strangers.push_back((connections.spawn(served), known));
        }
    }
}

/// Write the system roots and the certificate of the service to a private file.
fn bundle(ca: &str) -> io::Result<NamedTempFile> {
    let mut file = tempfile::Builder::new()
        .prefix("agent-secrets-")
        .suffix(".pem")
        .tempfile()?;
    let mut text = String::new();
    for root in rustls_native_certs::load_native_certs().certs {
        text.push_str("-----BEGIN CERTIFICATE-----\n");
        // 48 bytes fill one line of 64 characters.
        for line in root.chunks(48) {
            text.push_str(&STANDARD.encode(line));
            text.push('\n');
        }
        text.push_str("-----END CERTIFICATE-----\n");
    }
    text.push_str(ca);
    file.write_all(text.as_bytes())?;
    Ok(file)
}

/// Append the loopback names to both spellings. A missing one takes over the other,
/// because programs differ in which one they read.
fn no_proxy(upper: Option<OsString>, lower: Option<OsString>) -> [(String, OsString); 2] {
    let extend = |own: &Option<OsString>, other: &Option<OsString>| {
        let mut list = own.as_ref().or(other.as_ref()).cloned().unwrap_or_default();
        if !list.is_empty() {
            list.push(",");
        }
        list.push("localhost,127.0.0.1,::1");
        list
    };
    [
        ("NO_PROXY".to_owned(), extend(&upper, &lower)),
        ("no_proxy".to_owned(), extend(&lower, &upper)),
    ]
}

/// Both kinds of connection a tunnel can lead to.
enum Tunnel {
    Service(UnixStream),
    Direct(TcpStream),
}

impl Gate {
    /// Serve one connection. `known` is set once it has shown the token.
    async fn serve(self: Arc<Self>, stream: TcpStream, known: Arc<AtomicBool>) {
        let _ = stream.set_nodelay(true);
        let tunnel = Arc::new(std::sync::Mutex::new(None));
        let service = service_fn(|mut req: Request<Incoming>| {
            let (gate, tunnel) = (Arc::clone(&self), Arc::clone(&tunnel));
            let known = Arc::clone(&known);
            async move {
                let response = match gate.connect(&req, &known).await {
                    Ok(target) => {
                        let upgrade = hyper::upgrade::on(&mut req);
                        if let Ok(mut tunnel) = tunnel.lock() {
                            *tunnel = Some((upgrade, target));
                        }
                        Response::new(Full::default())
                    }
                    Err(refusal) => refusal,
                };
                Ok::<_, Infallible>(response)
            }
        });
        let served = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEAD_LIMIT)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await;
        let tunnel = tunnel.lock().ok().and_then(|mut tunnel| tunnel.take());
        let (Ok(()), Some((upgrade, (target, _slot)))) = (served, tunnel) else {
            return;
        };
        let Ok(client) = upgrade.await else {
            return;
        };
        let mut client = TokioIo::new(client);
        let _ = match target {
            Tunnel::Service(mut stream) => copy_bidirectional(&mut client, &mut stream).await,
            Tunnel::Direct(mut stream) => copy_bidirectional(&mut client, &mut stream).await,
        };
    }

    /// Whether the request carries the credentials of this run. The comparison
    /// takes the same time for every wrong guess.
    fn authorized(&self, req: &Request<Incoming>) -> bool {
        req.headers()
            .get(header::PROXY_AUTHORIZATION)
            .and_then(|value| value.to_str().ok()?.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
            .and_then(|(_, token)| STANDARD.decode(token.trim()).ok())
            .is_some_and(|given| {
                let wanted = self.credentials.as_bytes();
                let pairs = given.iter().zip(wanted);
                given.len() == wanted.len() && pairs.fold(0, |all, (a, b)| all | (a ^ b)) == 0
            })
    }

    /// Authenticate before anything else, then connect to the service for its hosts
    /// and directly for all others. The permit lasts as long as the tunnel.
    async fn connect(
        &self,
        req: &Request<Incoming>,
        known: &AtomicBool,
    ) -> Result<(Tunnel, Option<OwnedSemaphorePermit>), Response<Full<Bytes>>> {
        if !self.authorized(req) {
            let mut response = explain(
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                "This proxy belongs to one agent-secrets run.",
            );
            response.headers_mut().insert(
                header::PROXY_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"agent-secrets\""),
            );
            return Err(response);
        }
        known.store(true, Ordering::Relaxed);
        if req.method() != Method::CONNECT {
            return Err(explain(
                StatusCode::METHOD_NOT_ALLOWED,
                "This proxy accepts only CONNECT, which HTTPS clients use. Keys never travel over plain HTTP.",
            ));
        }
        let (Some(host), Some(port)) = (req.uri().host(), req.uri().port_u16()) else {
            return Err(explain(
                StatusCode::BAD_REQUEST,
                "CONNECT needs a host and a port.",
            ));
        };
        let host = host.to_ascii_lowercase();
        // The semaphore is never closed.
        let slot = Arc::clone(&self.slots).acquire_owned().await.ok();
        let tunnel = if port == 443 && vault::allows(&self.hosts, &host) {
            let connect = json!({"op":"connect","run":self.run,"host":host});
            match request(&self.endpoint, connect).await {
                Ok((stream, Value::Object(_))) => Some(Tunnel::Service(stream)),
                _ => None,
            }
        } else {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let connect = TcpStream::connect((host, port));
            match timeout(CONNECT_LIMIT, connect).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    Some(Tunnel::Direct(stream))
                }
                _ => None,
            }
        };
        tunnel.map(|tunnel| (tunnel, slot)).ok_or_else(|| {
            explain(
                StatusCode::BAD_GATEWAY,
                "The connection to this host failed or was refused.",
            )
        })
    }
}

fn explain(status: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::from(format!("{text}\n")));
    *response.status_mut() = status;
    response
}

/// An isolated process group is safe to signal only while its leader remains unreaped.
struct ProcessGroup(Option<Pid>);

impl ProcessGroup {
    /// Release ownership of the group after a normal exit.
    fn leave_running(&mut self) {
        self.0 = None;
    }

    /// Kill remaining members before allowing the leader to be reaped.
    fn stop(&mut self) {
        if let Some(pid) = self.0.take() {
            let _ = kill_process_group(pid, Signal::KILL);
        }
    }

    /// Forward cancellation to the group, or just the direct child in terminal mode.
    fn forward(&self, pid: Pid, sig: Signal) {
        let _ = if self.0.is_some() {
            kill_process_group(pid, sig)
        } else {
            kill_process(pid, sig)
        };
    }
}

impl Drop for ProcessGroup {
    /// Stop the isolated group even if supervision is cancelled before cleanup.
    fn drop(&mut self) {
        self.stop();
    }
}

/// Observe exit without reaping, so group cleanup still owns the group ID.
async fn exited(pid: Pid, changes: &mut SignalStream) -> io::Result<()> {
    loop {
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        match rustix::process::waitid(WaitId::Pid(pid), options) {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
        changes.recv().await.ok_or(io::ErrorKind::Other)?;
    }
}

/// Subscribe before spawning so cancellation cannot strand an already-started child.
struct Interrupts {
    hup: SignalStream,
    int: SignalStream,
    quit: SignalStream,
    term: SignalStream,
}

impl Interrupts {
    /// Register the signals supported by the CLI cancellation path.
    fn new() -> io::Result<Self> {
        Ok(Self {
            hup: signal(SignalKind::hangup())?,
            int: signal(SignalKind::interrupt())?,
            quit: signal(SignalKind::quit())?,
            term: signal(SignalKind::terminate())?,
        })
    }

    /// Wait for a signal to forward. A terminal sends its own INT and QUIT to the child
    /// too, which may handle them and go on, so the runner only survives those.
    async fn recv(&mut self, isolated: bool) -> Signal {
        tokio::select! {
            _ = self.hup.recv() => Signal::HUP,
            _ = self.int.recv(), if isolated => Signal::INT,
            _ = self.quit.recv(), if isolated => Signal::QUIT,
            _ = self.term.recv() => Signal::TERM,
        }
    }
}

/// Translate a child or forwarded signal using the shell convention.
fn exit_code(code: i32) -> ExitCode {
    u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from)
}

/// Keep the leader waitable until cleanup decisions are complete. After a forwarded
/// signal the child has a moment to finish before it is killed.
async fn supervise(
    mut child: Child,
    isolated: bool,
    mut changes: SignalStream,
    interrupt: impl Future<Output = Signal>,
) -> io::Result<ExitCode> {
    let pid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .and_then(Pid::from_raw)
        .ok_or(io::ErrorKind::Other)?;
    let mut group = ProcessGroup(isolated.then_some(pid));

    let outcome: io::Result<ExitCode> = async {
        let mut interrupt = std::pin::pin!(interrupt);
        let mut grace = std::pin::pin!(sleep_until(Instant::now()));
        let mut cancelled = None;
        loop {
            tokio::select! {
                biased;
                sig = &mut interrupt, if cancelled.is_none() => {
                    group.forward(pid, sig);
                    cancelled = Some(exit_code(128 + sig.as_raw()));
                    grace.as_mut().reset(Instant::now() + STOP_LIMIT);
                }
                () = &mut grace, if cancelled.is_some() => break,
                // Other members of a cancelled group keep their grace period.
                status = exited(pid, &mut changes), if cancelled.is_none() || !isolated => {
                    status?;
                    break;
                }
            }
        }
        if let Some(code) = cancelled {
            return Ok(code);
        }
        group.leave_running();
        let status = child.wait().await?;
        Ok(exit_code(
            status
                .code()
                .or_else(|| status.signal().map(|sig| 128 + sig))
                .unwrap_or(1),
        ))
    }
    .await;
    group.stop();
    if child.id().is_some() {
        let _ = child.start_kill();
        let _ = timeout(STOP_LIMIT, child.wait()).await;
    }
    // Report a supervision failure by status alone once the child has started.
    Ok(outcome.unwrap_or(ExitCode::FAILURE))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "Test assertions")]
mod tests {
    use super::*;
    use crate::proxy::tests::{API, Fixture, PLAIN, echo, trusting};
    use rustix::fs::OFlags;
    use std::{fs, path::Path};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    fn value<'a>(runner: &'a Runner, name: &str) -> &'a str {
        let (_, value) = runner.env.iter().find(|(key, _)| key == name).unwrap();
        value.to_str().unwrap()
    }

    /// Send raw bytes to the listener and return everything until it closes.
    async fn raw(runner: &Runner, head: &str) -> String {
        let address = runner.listener.local_addr().unwrap();
        let mut stream = TcpStream::connect(address).await.unwrap();
        let head = format!("{head}connection: close\r\n\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        let mut reply = String::new();
        timeout(Duration::from_secs(10), stream.read_to_string(&mut reply))
            .await
            .unwrap()
            .unwrap();
        // The date is the only part that may differ.
        let lines = reply
            .split("\r\n")
            .filter(|line| !line.starts_with("date:"));
        lines.collect::<Vec<_>>().join("\n")
    }

    /// The Basic credentials that a client derives from the proxy URL.
    fn credentials(runner: &Runner) -> String {
        let url = value(runner, "HTTPS_PROXY");
        let (login, _) = url
            .strip_prefix("http://")
            .unwrap()
            .split_once('@')
            .unwrap();
        STANDARD.encode(login)
    }

    /// Open a tunnel through the listener.
    async fn tunnel(runner: &Runner, target: &str) -> TcpStream {
        let address = runner.listener.local_addr().unwrap();
        let mut stream = TcpStream::connect(address).await.unwrap();
        let login = credentials(runner);
        let head = format!(
            "CONNECT {target} HTTP/1.1\r\nhost: {target}\r\nproxy-authorization: Basic {login}\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        while !reply.ends_with(b"\r\n\r\n") {
            reply.push(stream.read_u8().await.unwrap());
        }
        assert!(reply.starts_with(b"HTTP/1.1 200 "));
        stream
    }

    /// The child sees markers and settings, never a value or a foreign descriptor, and
    /// the run ends with the runner.
    #[tokio::test]
    async fn child_environment_holds_markers_only() {
        // A CI runner can pass its own descriptors to every process. They are not ours.
        let inherited: Vec<u32> = fs::read_dir("/proc/self/fdinfo")
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.unwrap();
                let info = fs::read_to_string(entry.path()).ok()?;
                let flags = info.lines().find_map(|l| l.strip_prefix("flags:"))?;
                let flags = u32::from_str_radix(flags.trim(), 8).unwrap();
                let close_on_exec = flags & OFlags::CLOEXEC.bits() != 0;
                (!close_on_exec).then(|| entry.file_name().to_str().unwrap().parse().unwrap())
            })
            .collect();
        let fixture = Fixture::start(echo).await;
        fixture.put("KEY", PLAIN, &[API], false);
        let (dir, endpoint) = fixture.listen();
        let refused = Runner::open(endpoint.clone(), &["OTHER".to_owned()]).await;
        assert_eq!(refused.err(), Some("forbidden"));
        let names = ["KEY".to_owned(), "KEY".to_owned()];
        let runner = Runner::open(endpoint, &names).await.unwrap();
        assert_eq!(fixture.open_runs(), 1);

        let mut command =
            shell("env > env; ls /proc/$$/fd > fds; cat \"$SSL_CERT_FILE\" > pem; exit 42");
        command.current_dir(dir.path());
        let code = runner.supervise(command).await.unwrap();
        assert_eq!(code, ExitCode::from(42));
        let read = |name: &str| fs::read_to_string(dir.path().join(name)).unwrap();
        let env = read("env");
        assert!(!env.contains(PLAIN));
        let has = |line: &str| env.lines().any(|l| l == line);
        assert!(has(&format!("KEY={}", value(&runner, "KEY"))));
        assert!(value(&runner, "KEY").starts_with("AGENTSECRETS"));
        for name in PROXY_VARS.iter().chain(&BUNDLE_VARS) {
            assert!(has(&format!("{name}={}", value(&runner, name))), "{name}");
        }
        assert!(has("NODE_USE_ENV_PROXY=1"));
        assert!(
            !env.lines()
                .any(|l| l.contains("127.0.0.1") && l.starts_with("HTTP_PROXY="))
        );
        assert!(
            env.lines()
                .filter(|l| l.ends_with("localhost,127.0.0.1,::1"))
                .count()
                == 2
        );
        let bundle = Path::new(value(&runner, "SSL_CERT_FILE")).to_owned();
        assert_eq!(read("pem"), fs::read_to_string(&bundle).unwrap());
        assert!(CertificateDer::pem_slice_iter(read("pem").as_bytes()).all(|c| c.is_ok()));
        // Only the standard streams and the script-local ones of the shell.
        let fds = read("fds");
        assert!(
            fds.lines()
                .map(|fd| fd.parse().unwrap())
                .all(|fd: u32| fd < 3 || fd == 10 || inherited.contains(&fd)),
            "{fds}"
        );

        drop(runner);
        assert!(!bundle.exists());
        timeout(Duration::from_secs(5), async {
            while fixture.open_runs() > 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    /// Existing exceptions survive in both spellings.
    #[test]
    fn no_proxy_keeps_entries() {
        let local = "localhost,127.0.0.1,::1";
        let values = |upper: Option<&str>, lower: Option<&str>| {
            no_proxy(upper.map(Into::into), lower.map(Into::into))
                .map(|(_, value)| value.into_string().unwrap())
        };
        assert_eq!(values(None, None), [local, local]);
        assert_eq!(
            values(Some("a"), None),
            [format!("a,{local}"), format!("a,{local}")]
        );
        assert_eq!(
            values(Some("a"), Some("b,c")),
            [format!("a,{local}"), format!("b,c,{local}")]
        );
    }

    /// A caller without the token gets the same answer whatever it asks for.
    #[tokio::test]
    async fn listener_belongs_to_one_run() {
        let fixture = Fixture::start(echo).await;
        fixture.put("KEY", PLAIN, &[API], false);
        let (_dir, endpoint) = fixture.listen();
        let runner = Runner::open(endpoint, &["KEY".to_owned()]).await.unwrap();
        let login = credentials(&runner);
        let requests = async {
            let wrong = STANDARD.encode(format!("{USER}:{}", "0".repeat(64)));
            let mut replies = Vec::new();
            for head in [
                format!("CONNECT {API}:443 HTTP/1.1\r\n"),
                "GET http://example.com/ HTTP/1.1\r\nhost: example.com\r\n".to_owned(),
                "CONNECT bad HTTP/1.1\r\n".to_owned(),
                format!("CONNECT {API}:443 HTTP/1.1\r\nproxy-authorization: Basic {wrong}\r\n"),
                format!("CONNECT {API}:443 HTTP/1.1\r\nproxy-authorization: Bearer {login}\r\n"),
            ] {
                replies.push(raw(&runner, &head).await);
            }
            assert!(replies[0].starts_with("HTTP/1.1 407 "), "{}", replies[0]);
            assert!(replies[0].contains("proxy-authenticate: Basic"));
            assert!(
                replies.iter().all(|reply| *reply == replies[0]),
                "{replies:?}"
            );
            let plain = format!(
                "GET http://example.com/ HTTP/1.1\r\nhost: example.com\r\nproxy-authorization: basic {login}\r\n"
            );
            let plain = raw(&runner, &plain).await;
            assert!(plain.starts_with("HTTP/1.1 405 ") && plain.contains("only CONNECT"));
        };
        tokio::select! {
            () = runner.serve() => {}
            () = requests => {}
        }
        assert!(fixture.seen().is_empty());
    }

    /// Idle connections without the token do not keep the child out.
    #[tokio::test]
    async fn idle_strangers_do_not_block_the_run() {
        let fixture = Fixture::start(echo).await;
        fixture.put("KEY", PLAIN, &[API], false);
        let (_dir, endpoint) = fixture.listen();
        let runner = Runner::open(endpoint, &["KEY".to_owned()]).await.unwrap();
        let address = runner.listener.local_addr().unwrap();
        let target = format!("{API}:443");
        let attempt = async {
            // A tunnel of the child is not a stranger and survives them.
            let mut early = tunnel(&runner, &target).await;
            let mut idle = Vec::new();
            for _ in 0..MAX_CONNECTIONS {
                idle.push(TcpStream::connect(address).await.unwrap());
            }
            let served = timeout(HEAD_LIMIT / 2, tunnel(&runner, &target)).await;
            assert!(served.is_ok(), "the child waits for strangers");
            let mut byte = [0];
            // The oldest stranger had to leave, the last one leaves after the limit.
            assert_eq!(idle[0].read(&mut byte).await.unwrap_or(0), 0);
            let last = idle.last_mut().unwrap();
            let end = timeout(2 * HEAD_LIMIT, last.read(&mut byte)).await;
            assert!(end.is_ok(), "the last stranger is still open");
            let open = timeout(Duration::from_millis(50), early.read(&mut byte)).await;
            assert!(open.is_err(), "the early tunnel is still open");
        };
        tokio::select! {
            () = runner.serve() => panic!("listener stopped"),
            () = attempt => {}
        }
    }

    /// A listed host is reached through the service, any other host directly.
    #[tokio::test]
    async fn listed_hosts_use_the_service_and_others_do_not() {
        for allowed in [API, "*.example.com"] {
            listed_host(allowed).await;
        }
    }

    /// Reach a host covered by `allowed` through the service and another directly.
    async fn listed_host(allowed: &str) {
        let fixture = Fixture::start(echo).await;
        fixture.put("KEY", PLAIN, &[allowed], false);
        let (_dir, endpoint) = fixture.listen();
        let runner = Runner::open(endpoint, &["KEY".to_owned()]).await.unwrap();
        let marker = value(&runner, "KEY").to_owned();
        let exchange = async {
            let stream = tunnel(&runner, &format!("{}:443", API.to_uppercase())).await;
            let bundle = fs::read(value(&runner, "SSL_CERT_FILE")).unwrap();
            let mut stream = trusting(&bundle)
                .connect(ServerName::try_from(API).unwrap(), stream)
                .await
                .unwrap();
            let head = format!(
                "GET / HTTP/1.1\r\nhost: {API}\r\nx-key: {marker}\r\nconnection: close\r\n\r\n"
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            let mut reply = String::new();
            let _ = stream.read_to_string(&mut reply).await;
            assert!(reply.contains(&marker) && !reply.contains(PLAIN), "{reply}");
            assert_eq!(fixture.seen()[0].header("x-key"), PLAIN);

            let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = other.local_addr().unwrap().port();
            let mut stream = tunnel(&runner, &format!("127.0.0.1:{port}")).await;
            let (mut peer, _) = other.accept().await.unwrap();
            stream.write_all(marker.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut arrived = String::new();
            peer.read_to_string(&mut arrived).await.unwrap();
            assert_eq!(arrived, marker);
        };
        tokio::select! {
            () = runner.serve() => panic!("listener stopped"),
            result = timeout(Duration::from_secs(20), exchange) => result.unwrap(),
        }
    }

    /// Supervise one isolated command with an optional signal after its start.
    async fn supervised(mut command: Command, sig: Option<Signal>) -> ExitCode {
        let changes = signal(SignalKind::child()).unwrap();
        let child = command.process_group(0).kill_on_drop(true).spawn().unwrap();
        let interrupt = async {
            match sig {
                Some(sig) => {
                    sleep(Duration::from_millis(300)).await;
                    sig
                }
                None => std::future::pending().await,
            }
        };
        let supervision = supervise(child, true, changes, interrupt);
        timeout(Duration::from_secs(5), supervision)
            .await
            .unwrap()
            .unwrap()
    }

    /// Exit codes follow the shell. A cancelled group has a second to finish.
    #[tokio::test]
    async fn exit_codes_and_signals() {
        assert_eq!(supervised(shell("exit 42"), None).await, ExitCode::from(42));
        assert_eq!(
            supervised(shell("kill -TERM $$"), None).await,
            ExitCode::from(143)
        );
        let dir = tempfile::tempdir().unwrap();
        let mut command = shell(
            "(trap 'sleep 0.2; : > cleaned; exit' TERM; while :; do sleep 0.02; done) & \
             (trap '' TERM; sleep 2; : > survived) & exec sleep 30",
        );
        command.current_dir(dir.path());
        assert_eq!(
            supervised(command, Some(Signal::TERM)).await,
            ExitCode::from(143)
        );
        assert!(dir.path().join("cleaned").exists());
        sleep(Duration::from_millis(1200)).await;
        assert!(!dir.path().join("survived").exists());
    }

    /// A background helper keeps working after a normal exit.
    #[tokio::test]
    async fn leaves_background_helper_after_normal_exit() {
        let dir = tempfile::tempdir().unwrap();
        let mut command = shell("(sleep 0.3; : > done) & exit 42");
        command.current_dir(dir.path());
        assert_eq!(supervised(command, None).await, ExitCode::from(42));
        timeout(Duration::from_secs(5), async {
            while !dir.path().join("done").exists() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
}
