//! Linux Unix-socket transport and kernel UID authentication for the vault.

use std::{
    fmt, fs,
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::SocketAddr,
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor},
};
use serde_json::{Map, Value};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    time::timeout,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    proxy::Proxy,
    vault::{Vault, destinations, hub_request, trusted_put, valid_code, valid_domain, valid_hex},
};

const MAX_LINE: usize = 1024 * 1024;
const MAX_CONNECTIONS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REVISION: u64 = (1 << 53) - 1;
/// Keys of one run.
const MAX_NAMES: usize = 32;

pub(crate) type Code = &'static str;
pub(crate) type SharedVault = Arc<Mutex<Vault>>;

/// Pin the private state before publishing the socket. Only legacy vaults
/// require a key file. Limit the number of simultaneous clients in all modes.
/// Open runs and proxied connections give up their slot and have their own bounds.
pub(crate) async fn serve(
    socket: &Path,
    state_dir: &Path,
    key_file: Option<&Path>,
    owner_uid: u32,
) -> Result<(), Code> {
    let service_uid = rustix::process::geteuid().as_raw();
    SocketAddr::from_pathname(socket).map_err(|_| "unavailable")?;
    let socket_name = socket.file_name().ok_or("unavailable")?;
    let socket_dir = resolve_dir(parent_dir(socket), service_uid)?;
    let socket = socket_dir.join(socket_name);
    SocketAddr::from_pathname(&socket).map_err(|_| "unavailable")?;
    let socket_metadata = fs::metadata(&socket_dir).map_err(|_| "unavailable")?;
    if socket_metadata.uid() != service_uid || socket_metadata.mode() & 0o022 != 0 {
        return Err("unavailable");
    }
    let state_dir = state_path(state_dir, service_uid)?;
    if state_dir == socket_dir {
        return Err("unavailable");
    }
    let vault = Arc::new(Mutex::new(Vault::open(&state_dir, key_file)?));
    let proxy = Proxy::start(Arc::clone(&vault))?;
    let listener = bind_socket(&socket_dir, &socket, service_uid).await?;

    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let permit = Arc::clone(&slots)
            .acquire_owned()
            .await
            .map_err(|_| "unavailable")?;
        let (stream, _) = listener.accept().await.map_err(|_| "unavailable")?;
        let vault = Arc::clone(&vault);
        let proxy = Arc::clone(&proxy);
        tokio::spawn(handle_connection(stream, vault, proxy, owner_uid, permit));
    }
}

/// Resolves a relative filename against the current directory when it has no parent.
fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Checks the canonical path from the root down for directory substitution by other UIDs.
/// A sticky ancestor protects its next component through that component's verified owner.
fn resolve_dir(path: &Path, service_uid: u32) -> Result<PathBuf, Code> {
    let path = path.canonicalize().map_err(|_| "unavailable")?;
    let mut ancestors: Vec<_> = path.ancestors().collect();
    while let Some(ancestor) = ancestors.pop() {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| "unavailable")?;
        if !meta.is_dir()
            || (meta.uid() != 0 && meta.uid() != service_uid)
            || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
        {
            return Err("unavailable");
        }
    }
    Ok(path)
}

/// Validate ancestors without following or creating the final component.
/// Vault::open pins and checks that directory and syncs its parent on creation.
fn state_path(path: &Path, service_uid: u32) -> Result<PathBuf, Code> {
    let name = path.file_name().ok_or("unavailable")?;
    Ok(resolve_dir(parent_dir(path), service_uid)?.join(name))
}

/// Serializes startup in this directory and publishes a pre-permissioned socket atomically.
async fn bind_socket(dir: &Path, socket: &Path, service_uid: u32) -> Result<UnixListener, Code> {
    let dir = fs::File::open(dir).map_err(|_| "unavailable")?;
    fs2::FileExt::try_lock_exclusive(&dir).map_err(|_| "unavailable")?;

    match fs::symlink_metadata(socket) {
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == service_uid => {
            match timeout(IO_TIMEOUT, UnixStream::connect(socket)).await {
                Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                _ => return Err("unavailable"),
            }
            let current = fs::symlink_metadata(socket).map_err(|_| "unavailable")?;
            if (current.dev(), current.ino()) != (meta.dev(), meta.ino()) {
                return Err("unavailable");
            }
            fs::remove_file(socket).map_err(|_| "unavailable")?;
        }
        Ok(_) => return Err("unavailable"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("unavailable"),
    }

    // Bind under a private directory so the initial umask cannot grant connection access.
    let staging = tempfile::Builder::new()
        .prefix(".s")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent_dir(socket))
        .map_err(|_| "unavailable")?;
    // The fd path keeps the bind address short even when the real directory is deeply nested.
    let staging_dir = fs::File::open(staging.path()).map_err(|_| "unavailable")?;
    let staged = PathBuf::from(format!("/proc/self/fd/{}/s", staging_dir.as_raw_fd()));
    let listener = UnixListener::bind(&staged).map_err(|_| "unavailable")?;
    let staged = staging.path().join("s");
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o660)).map_err(|_| "unavailable")?;
    fs::hard_link(staged, socket).map_err(|_| "unavailable")?;
    Ok(listener)
}

/// Handles one connection using only the kernel peer UID for attribution. Runs and
/// relayed connections continue in the proxy and release the ordinary slot first.
pub(crate) async fn handle_connection(
    mut stream: UnixStream,
    vault: SharedVault,
    proxy: Arc<Proxy>,
    owner_uid: u32,
    permit: impl Send,
) {
    let reply = match stream.peer_cred() {
        Ok(cred) => {
            let (uid, owner) = (cred.uid(), cred.uid() == owner_uid);
            match timeout(IO_TIMEOUT, read_request(&mut stream)).await {
                Ok(Ok(req)) if req["op"] == "run" => {
                    drop(permit);
                    return proxy.run(stream, uid, owner, &req).await;
                }
                Ok(Ok(req)) if req["op"] == "connect" => {
                    drop(permit);
                    return proxy.relay(stream, uid, &req).await;
                }
                Ok(Ok(req)) => dispatch(vault, uid, owner, req).await,
                Ok(Err(code)) => error_reply(code),
                Err(_) => error_reply("invalid_request"),
            }
        }
        Err(_) => error_reply("unavailable"),
    };
    let _ = timeout(IO_TIMEOUT, stream.write_all(&reply)).await;
}

/// Send one bounded reply on a connection that continues in the proxy.
pub(crate) async fn reply(stream: &mut UnixStream, result: Result<&Value, Code>) -> io::Result<()> {
    let reply = match result {
        Ok(data) => success_reply(data).unwrap_or_else(|| error_reply("unavailable")),
        Err(code) => error_reply(code),
    };
    timeout(IO_TIMEOUT, stream.write_all(&reply)).await?
}

/// Read a bounded frame directly into wipeable storage. Include the newline
/// in the byte budget and avoid a second buffered copy of credentials.
async fn read_request(reader: impl AsyncRead + Unpin) -> Result<Value, Code> {
    let mut reader = reader.take(MAX_LINE as u64);
    let mut bytes = Zeroizing::new(Vec::with_capacity(16 * 1024));
    loop {
        let start = bytes.len();
        if reader
            .read_buf(&mut *bytes)
            .await
            .map_err(|_| "invalid_request")?
            == 0
        {
            return Err("invalid_request");
        }
        if let Some(end) = bytes[start..].iter().position(|b| *b == b'\n') {
            bytes.truncate(start + end);
            break;
        }
    }
    let line = std::str::from_utf8(&bytes).map_err(|_| "invalid_request")?;
    let RequestObject(fields) = serde_json::from_str(line).map_err(|_| "invalid_request")?;
    let mut req = Value::Object(fields);
    if let Err(code) = validate_request(&req) {
        clear_sensitive(&mut req);
        return Err(code);
    }
    Ok(req)
}

/// Clear owned proofs and credentials, including IDs rejected for aliasing a secret.
fn clear_sensitive(value: &mut Value) {
    for field in [
        "code", "ticket", "id", "key", "recovery", "session", "value",
    ] {
        if let Some(Value::String(secret)) = value.get_mut(field) {
            secret.zeroize();
        }
    }
    if let Some(inner) = value.get_mut("request") {
        clear_sensitive(inner);
    }
}

/// Require unique operation fields in both the outer and wrapped objects.
struct RequestObject(Map<String, Value>);

impl<'de> Deserialize<'de> for RequestObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// Reject duplicate keys before filling optional put fields.
        struct UniqueFields;

        impl<'de> Visitor<'de> for UniqueFields {
            type Value = RequestObject;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a request object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut fields = Map::new();
                while let Some(key) = access.next_key::<String>()? {
                    if fields.contains_key(&key) {
                        return Err(de::Error::custom("duplicate request field"));
                    }
                    let value = if key == "request" {
                        Value::Object(access.next_value::<RequestObject>()?.0)
                    } else {
                        access.next_value()?
                    };
                    fields.insert(key, value);
                }
                // The old wire shape required two nulls and had no destination
                // policy. Keep one shape for validation and dispatch, including
                // inside the Hub wrapper.
                if fields.get("op").and_then(Value::as_str) == Some("put") {
                    fields.entry("url").or_insert(Value::Null);
                    fields.entry("method").or_insert(Value::Null);
                    fields
                        .entry("domains")
                        .or_insert_with(|| Value::Array(Vec::new()));
                    fields.entry("body").or_insert(Value::Bool(false));
                }
                Ok(RequestObject(fields))
            }
        }

        deserializer.deserialize_map(UniqueFields)
    }
}

/// Checks the allowed wire fields and their types before dispatching to the vault.
fn validate_request(req: &Value) -> Result<(), Code> {
    let fields = req.as_object().ok_or("invalid_request")?;
    let expected: &[&str] = match req["op"].as_str() {
        Some("list" | "audit" | "vault_status" | "vault_init") => &[],
        Some("hub") => &["session", "request"],
        Some("vault_pair") => &["code"],
        Some("vault_setup") => &["ticket", "id", "key", "recovery"],
        Some("vault_unlock") => &["key"],
        Some("vault_activate") => &["id", "key", "recovery"],
        Some("vault_keys" | "vault_logout" | "vault_lock") => &["session"],
        Some("vault_add") => &["session", "id", "key"],
        Some("vault_remove") => &["session", "id"],
        Some("vault_recovery") => &["session", "recovery"],
        Some("run") => &["names"],
        Some("connect") => &["run", "host"],
        Some("rotate") => &["name", "revision", "value"],
        Some("grant") => &["name", "revision", "uids"],
        Some("domains") => &["name", "revision", "domains", "body"],
        Some("revoke") => &["name", "revision"],
        Some("put") => &[
            "name",
            "description",
            "project",
            "mode",
            "url",
            "method",
            "uids",
            "expires_at",
            "value",
            "domains",
            "body",
        ],
        _ => return Err("invalid_request"),
    };
    if fields.len() != expected.len() + 1 || expected.iter().any(|key| !fields.contains_key(*key)) {
        return Err("invalid_request");
    }
    if fields.contains_key("code") && !req["code"].as_str().is_some_and(valid_code) {
        return Err("invalid_request");
    }
    for name in ["session", "ticket", "id", "key", "recovery"] {
        if let Some(value) = fields.get(name) {
            if name == "session" && req["op"] == "hub" && value.is_null() {
                continue;
            }
            if !value.as_str().is_some_and(valid_hex) {
                return Err("invalid_request");
            }
        }
    }
    if req["op"] == "hub" {
        return validate_request(hub_request(req)?);
    }
    if fields.contains_key("name") && !req["name"].as_str().is_some_and(valid_name) {
        return Err("invalid_request");
    }
    if fields.contains_key("revision")
        && !req["revision"]
            .as_u64()
            .is_some_and(|rev| rev <= MAX_REVISION)
    {
        return Err("invalid_request");
    }
    if fields.contains_key("value")
        && !req["value"]
            .as_str()
            .is_some_and(|value| value.len() <= 8192 && !value.chars().any(char::is_control))
    {
        return Err("invalid_request");
    }
    if fields.contains_key("uids") && !valid_uids(&req["uids"]) {
        return Err("invalid_request");
    }
    if fields.contains_key("names") && !valid_names(&req["names"]) {
        return Err("invalid_request");
    }
    if req["op"] == "connect"
        && !(req["run"].as_str().is_some_and(valid_hex)
            && req["host"].as_str().is_some_and(valid_domain))
    {
        return Err("invalid_request");
    }
    if fields.contains_key("domains") {
        destinations(req)?;
    }
    if req["op"] == "put" {
        validate_put(req)?;
    }
    Ok(())
}

/// Accepts the global uppercase ASCII key format, with a 64-byte maximum.
fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes.next().is_some_and(|byte| byte.is_ascii_uppercase())
        && bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Accepts a bounded list of distinct key names.
fn valid_names(value: &Value) -> bool {
    value.as_array().is_some_and(|names| {
        (1..=MAX_NAMES).contains(&names.len())
            && names.iter().enumerate().all(|(i, name)| {
                name.as_str().is_some_and(valid_name) && !names[..i].contains(name)
            })
    })
}

/// Accepts at most 64 Linux UIDs represented as unsigned JSON integers.
fn valid_uids(value: &Value) -> bool {
    value.as_array().is_some_and(|uids| {
        uids.len() <= 64
            && uids
                .iter()
                .all(|uid| uid.as_u64().is_some_and(|uid| u32::try_from(uid).is_ok()))
    })
}

/// Accept trusted creates only. Legacy endpoint fields must be null.
fn validate_put(req: &Value) -> Result<(), Code> {
    let valid_project = req["project"].is_null()
        || req["project"].as_str().is_some_and(|slug| {
            (1..=64).contains(&slug.len())
                && slug
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        });
    let valid_expiry = req["expires_at"].is_null() || req["expires_at"].as_u64().is_some();
    if trusted_put(req)
        && valid_project
        && valid_expiry
        && req["description"]
            .as_str()
            .is_some_and(|description| description.len() <= 512)
    {
        Ok(())
    } else {
        Err("invalid_request")
    }
}

/// Runs one local vault transaction on the blocking pool with the vault mutex held.
pub(crate) async fn with_vault<T: Send + 'static>(
    vault: SharedVault,
    operation: impl FnOnce(&mut Vault) -> Result<T, Code> + Send + 'static,
) -> Result<T, Code> {
    tokio::task::spawn_blocking(move || {
        let mut vault = vault.lock().map_err(|_| "unavailable")?;
        operation(&mut vault)
    })
    .await
    .map_err(|_| "unavailable")?
}

/// Dispatches validated requests and returns a bounded wire reply without diagnostic details.
async fn dispatch(vault: SharedVault, uid: u32, owner: bool, mut req: Value) -> Zeroizing<Vec<u8>> {
    let result = with_vault(vault, move |vault| {
        let result = vault.apply(uid, owner, &req);
        clear_sensitive(&mut req);
        let mut data = result?;
        let reply = success_reply(&data).ok_or("unavailable");
        clear_sensitive(&mut data);
        reply
    })
    .await;
    match result {
        Ok(reply) => reply,
        Err(code) => error_reply(code),
    }
}

/// Holds one serialized reply and leaves room for the line terminator.
struct ReplyBuffer(Zeroizing<Vec<u8>>);

impl Write for ReplyBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > MAX_LINE - 1 - self.0.len() {
            return Err(io::Error::other("reply exceeds wire limit"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Encodes a success envelope and stops serialization at the wire limit.
fn success_reply(data: &Value) -> Option<Zeroizing<Vec<u8>>> {
    /// Success payload with the operation's data in its original JSON shape.
    #[derive(Serialize)]
    struct Success<'a> {
        ok: bool,
        data: &'a Value,
    }

    let mut buffer = ReplyBuffer(Zeroizing::new(Vec::with_capacity(128)));
    serde_json::to_writer(&mut buffer, &Success { ok: true, data }).ok()?;
    buffer.0.push(b'\n');
    Some(buffer.0)
}

/// Encodes a wire error from the fixed public vocabulary.
fn error_reply(code: Code) -> Zeroizing<Vec<u8>> {
    let code = match code {
        "invalid_request" | "forbidden" | "not_found" | "conflict" | "expired" => code,
        _ => "unavailable",
    };
    Zeroizing::new(format!("{{\"ok\":false,\"error\":\"{code}\"}}\n").into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Exercise the strict operation grammar, including the retired request operation.
    #[tokio::test]
    async fn rejects_invalid_request_fields() -> Result<(), Code> {
        for input in [
            &b"{\"op\":\"list\",\"uid\":0}\n"[..],
            b"{\"op\":\"list\",\"op\":\"audit\"}\n",
            b"{\"op\":\"env\",\"name\":\"KEY\"}\n",
            b"{\"op\":\"run\",\"names\":[]}\n",
            b"{\"op\":\"run\",\"names\":[\"bad\"]}\n",
            b"{\"op\":\"run\",\"names\":[\"KEY\",\"KEY\"]}\n",
            b"{\"op\":\"connect\",\"run\":\"00\",\"host\":\"a.example\"}\n",
            b"{\"op\":\"hub\",\"session\":null,\"request\":{\"op\":\"run\",\"names\":[\"KEY\"]}}\n",
            b"{\"op\":\"request\",\"name\":\"KEY\",\"body\":null}\n",
            b"{\"op\":\"grant\",\"name\":\"KEY\",\"revision\":1,\"uids\":[4294967296]}\n",
            b"{\"op\":\"grant\",\"name\":\"KEY\",\"revision\":9007199254740992,\"uids\":[]}\n",
            b"{\"op\":\"domains\",\"name\":\"KEY\",\"revision\":1,\"domains\":[]}\n",
            b"{\"op\":\"domains\",\"name\":\"KEY\",\"revision\":1,\"domains\":[\"A.example\"],\"body\":true}\n",
            b"{\"op\":\"domains\",\"name\":\"KEY\",\"revision\":1,\"domains\":[],\"body\":null}\n",
            b"{\"op\":\"use\",\"name\":\"KEY\",\"domain\":\"a.example\"}\n",
            b"{\"op\":\"hub\",\"request\":{\"op\":\"list\"}}\n",
            b"{\"op\":\"hub\",\"session\":null,\"request\":{\"op\":\"list\",\"op\":\"audit\"}}\n",
            b"{\"op\":\"hub\",\"session\":null,\"request\":{\"op\":\"connect\",\"run\":\"00\",\"host\":\"a.example\"}}\n",
            b"{\"op\":\"hub\",\"session\":null,\"request\":{\"op\":\"list\",\"uid\":1}}\n",
            b"{\"op\":\"hub\",\"session\":null,\"request\":{\"op\":\"vault_status\"}}\n",
            b"{\"op\":\"vault_status\",\"session\":null}\n",
            b"{\"op\":\"vault_unlock\",\"key\":\"deadbeef\"}\n",
            b"{\"op\":\"vault_keys\",\"session\":null}\n",
        ] {
            assert_eq!(read_request(input).await, Err("invalid_request"));
        }
        for invalid in [
            "A".repeat(64),
            "0".repeat(63),
            "0".repeat(65),
            "é".repeat(32),
        ] {
            assert_eq!(
                validate_request(&json!({"op":"vault_lock","session":invalid})),
                Err("invalid_request")
            );
        }

        let grant = read_request(
            &b"{\"op\":\"grant\",\"name\":\"KEY\",\"revision\":1,\"uids\":[42]}\n"[..],
        )
        .await?;
        assert_eq!(grant["uids"], json!([42]));
        let policy = json!({"op":"domains","name":"KEY","revision":1,
            "domains":["a.example"],"body":true});
        for request in [
            policy.clone(),
            json!({"op":"hub","session":null,"request":policy}),
        ] {
            let frame = format!("{request}\n");
            assert_eq!(read_request(frame.as_bytes()).await?, request);
        }
        Ok(())
    }

    /// Check new and compatible put frames at both strict wire boundaries.
    #[tokio::test]
    async fn puts_allow_only_trusted_and_fill_optional_fields() -> Result<(), Code> {
        let put = json!({"op":"put","name":"KEY","description":"","project":null,
            "mode":"trusted","uids":[],"expires_at":null,"value":"test-only"});
        let mut compatible = put.clone();
        compatible["url"] = Value::Null;
        compatible["method"] = Value::Null;
        let mut complete = compatible.clone();
        complete["domains"] = json!([]);
        complete["body"] = json!(false);
        for wrapped in [false, true] {
            let frame = |req: &Value| {
                if wrapped {
                    format!("{}\n", json!({"op":"hub","session":null,"request":req}))
                } else {
                    format!("{req}\n")
                }
            };
            for req in [&put, &compatible, &complete] {
                let parsed = read_request(frame(req).as_bytes()).await?;
                let inner = if wrapped {
                    hub_request(&parsed)?
                } else {
                    &parsed
                };
                assert_eq!(inner, &complete);
            }
            for (key, value) in [
                ("url", json!("https://example.invalid")),
                ("method", json!("POST")),
                ("mode", json!("protected")),
                ("mode", Value::Null),
                ("unknown", Value::Null),
                ("domains", Value::Null),
                ("domains", json!(["a.example", "a.example"])),
                ("body", Value::Null),
            ] {
                let mut bad = put.clone();
                bad[key] = value;
                assert_eq!(
                    read_request(frame(&bad).as_bytes()).await,
                    Err("invalid_request")
                );
            }
            let mut missing = put.clone();
            missing
                .as_object_mut()
                .ok_or("invalid_request")?
                .remove("mode");
            assert_eq!(
                read_request(frame(&missing).as_bytes()).await,
                Err("invalid_request")
            );
        }
        Ok(())
    }

    /// Includes the terminator in the byte budget in both directions.
    #[tokio::test]
    async fn enforces_wire_limit() -> Result<(), Code> {
        let mut frame = b"{\"op\":\"list\"}".to_vec();
        frame.resize(MAX_LINE - 1, b' ');
        frame.push(b'\n');
        assert_eq!(read_request(frame.as_slice()).await?, json!({"op": "list"}));
        frame.insert(MAX_LINE - 1, b' ');
        assert_eq!(read_request(frame.as_slice()).await, Err("invalid_request"));
        assert_eq!(
            read_request(&b"{\"op\":\"list\"}"[..]).await,
            Err("invalid_request")
        );

        let overhead = success_reply(&json!("")).ok_or("unavailable")?.len();
        let data = Value::String("x".repeat(MAX_LINE - overhead));
        assert_eq!(success_reply(&data).ok_or("unavailable")?.len(), MAX_LINE);
        let data = Value::String("x".repeat(MAX_LINE - overhead + 1));
        assert!(success_reply(&data).is_none());
        Ok(())
    }

    /// Protects an active listener and non-socket files while reclaiming a stale socket.
    #[tokio::test]
    async fn publishes_socket_without_replacing_active_or_foreign_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let staging = match std::env::var_os("AGENT_RUN_TEST_SOCKET_TMP") {
            Some(dir) => tempfile::Builder::new().prefix("s").tempdir_in(dir)?,
            None => tempfile::Builder::new().prefix("s").tempdir()?,
        };
        let dir = staging.path();
        let path = dir.join("s");
        let uid = rustix::process::geteuid().as_raw();

        fs::write(&path, b"fixture")?;
        assert!(bind_socket(dir, &path, uid).await.is_err());
        assert_eq!(fs::read(&path)?, b"fixture");
        fs::remove_file(&path)?;

        let listener = bind_socket(dir, &path, uid).await?;
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o660);
        assert!(bind_socket(dir, &path, uid).await.is_err());
        let (probe, _) = listener.accept().await?;
        drop(probe);
        let client = UnixStream::connect(&path).await?;
        let (peer, _) = listener.accept().await?;
        assert_eq!(peer.peer_cred()?.uid(), uid);
        drop(client);
        drop(peer);
        drop(listener);

        let _listener = bind_socket(dir, &path, uid).await?;
        let _client = UnixStream::connect(&path).await?;
        Ok(())
    }
}
