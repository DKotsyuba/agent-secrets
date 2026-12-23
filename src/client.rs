//! Bounded Unix client. Only the configured service UID can receive a request.
use rustix::fs::{Mode, OFlags, open, openat};
use serde_json::Value;
use std::{
    env, fs,
    io::{self, Read, Write},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::timeout,
};
use zeroize::{Zeroize, Zeroizing};

/// Maximum request or response frame size, including the line ending.
const MAX_FRAME: usize = 1024 * 1024;
/// Maximum UTF-8 byte length of a secret value.
pub(crate) const MAX_VALUE: usize = 8192;
const DEFAULT_SOCKET: &str = "/run/agent-secrets/secrets.sock";

/// Wrap a request so a put or rotate value is cleared even on connection failure.
struct Request(Value);

impl Drop for Request {
    fn drop(&mut self) {
        if let Some(Value::String(value)) = self.0.get_mut("value") {
            value.zeroize();
        }
    }
}

/// Bounded, zeroized serialization buffer for one outgoing frame.
struct RequestFrame(Zeroizing<Vec<u8>>);

impl Write for RequestFrame {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.0.len().saturating_add(bytes.len()) >= MAX_FRAME {
            return Err(io::Error::other("request frame limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Check the global secret identifier grammar without rewriting the name.
pub(crate) fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_uppercase()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'_')
}

/// Check secret encoding rules before upload.
pub(crate) fn valid_value(value: &str) -> bool {
    value.len() <= MAX_VALUE && !value.chars().any(char::is_control)
}

/// Authorize the socket directory and node before connecting. The connected
/// socket's kernel peer credentials are checked separately before any write.
fn check_socket(path: &Path, server_uid: u32) -> Result<(), &'static str> {
    let parent = path.parent().ok_or("unavailable")?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let dir = fs::symlink_metadata(parent).map_err(|_| "unavailable")?;
    if !dir.is_dir() || dir.uid() != server_uid || dir.mode() & 0o022 != 0 {
        return Err("unavailable");
    }
    let socket = fs::symlink_metadata(path).map_err(|_| "unavailable")?;
    if !socket.file_type().is_socket() || socket.uid() != server_uid {
        return Err("unavailable");
    }
    Ok(())
}

/// Read a decimal Unix UID with no signs, extra fields or platform-dependent coercions.
fn parse_uid(text: &str) -> Result<u32, &'static str> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("unavailable");
    }
    text.parse().map_err(|_| "unavailable")
}

/// Read the default service UID from a pinned, root-controlled configuration path.
/// All components reject symlinks, and the final open cannot block on a FIFO.
fn default_uid() -> Result<u32, &'static str> {
    let dir_flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let etc = open("/etc", dir_flags, Mode::empty()).map_err(|_| "unavailable")?;
    let config =
        openat(etc, "agent-secrets", dir_flags, Mode::empty()).map_err(|_| "unavailable")?;
    let meta = rustix::fs::fstat(&config).map_err(|_| "unavailable")?;
    if meta.st_uid != 0 || meta.st_mode & 0o022 != 0 {
        return Err("unavailable");
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let file = openat(config, "server.uid", flags, Mode::empty()).map_err(|_| "unavailable")?;
    let file = fs::File::from(file);
    let meta = file.metadata().map_err(|_| "unavailable")?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("unavailable");
    }
    let mut uid = String::new();
    file.take(33)
        .read_to_string(&mut uid)
        .map_err(|_| "unavailable")?;
    if uid.len() > 32 {
        return Err("unavailable");
    }
    parse_uid(uid.trim_ascii())
}

/// The service socket and the only UID allowed to answer on it.
#[derive(Clone)]
pub(crate) struct Endpoint {
    pub(crate) path: PathBuf,
    pub(crate) server_uid: u32,
}

/// Select either the explicit environment pair or the administrator's fixed defaults.
pub(crate) fn endpoint() -> Result<Endpoint, &'static str> {
    let (path, server_uid) = match (
        env::var_os("AGENT_SECRETS_SOCKET"),
        env::var_os("AGENT_SECRETS_SERVER_UID"),
    ) {
        (None, None) => (PathBuf::from(DEFAULT_SOCKET), default_uid()?),
        (Some(path), Some(uid)) if !path.is_empty() => {
            let uid = uid.to_str().ok_or("unavailable")?;
            (PathBuf::from(path), parse_uid(uid)?)
        }
        _ => return Err("unavailable"),
    };
    Ok(Endpoint { path, server_uid })
}

/// Verify the service, exchange one bounded UTF-8 JSON frame in each direction and
/// keep the connection open for operations that continue on it.
async fn exchange(
    Endpoint { path, server_uid }: &Endpoint,
    frame: RequestFrame,
) -> Result<(UnixStream, Value), &'static str> {
    check_socket(path, *server_uid)?;
    let mut socket = UnixStream::connect(path).await.map_err(|_| "unavailable")?;
    if socket.peer_cred().map_err(|_| "unavailable")?.uid() != *server_uid {
        return Err("unavailable");
    }

    socket
        .write_all(&frame.0)
        .await
        .map_err(|_| "unavailable")?;
    drop(frame);

    // The service sends nothing after its reply until the client speaks again.
    let mut reader = BufReader::new(socket);
    let mut frame = Zeroizing::new(Vec::new());
    (&mut reader)
        .take(MAX_FRAME as u64)
        .read_until(b'\n', &mut frame)
        .await
        .map_err(|_| "unavailable")?;
    if frame.pop() != Some(b'\n') {
        return Err("unavailable");
    }
    let reply: Value = serde_json::from_slice(&frame).map_err(|_| "unavailable")?;
    Ok((reader.into_inner(), decode_reply(reply)?))
}

/// Split the owned response envelope and expose only fixed protocol errors.
fn decode_reply(reply: Value) -> Result<Value, &'static str> {
    let Value::Object(mut fields) = reply else {
        return Err("unavailable");
    };
    if fields.len() != 2 {
        return Err("unavailable");
    }
    match fields.remove("ok").and_then(|ok| ok.as_bool()) {
        Some(true) => fields.remove("data").ok_or("unavailable"),
        Some(false) => Err(
            match fields.remove("error").as_ref().and_then(Value::as_str) {
                Some("invalid_request") => "invalid_request",
                Some("forbidden") => "forbidden",
                Some("not_found") => "not_found",
                Some("conflict") => "conflict",
                Some("expired") => "expired",
                _ => "unavailable",
            },
        ),
        None => Err("unavailable"),
    }
}

/// Send a request and return its data together with the open connection.
pub(crate) async fn request(
    endpoint: &Endpoint,
    req: Value,
) -> Result<(UnixStream, Value), &'static str> {
    let req = Request(req);
    let mut frame = RequestFrame(Zeroizing::new(Vec::new()));
    serde_json::to_writer(&mut frame, &req.0).map_err(|_| "invalid_request")?;
    drop(req);
    frame.0.push(b'\n');
    timeout(Duration::from_secs(30), exchange(endpoint, frame))
        .await
        .map_err(|_| "unavailable")?
}

/// Connect using the configured socket and expected UID, returning data only.
/// Suppress endpoints from older list replies during rollout. Configuration,
/// transport and malformed replies use the fixed unavailable code.
pub(crate) async fn call(req: Value) -> Result<Value, &'static str> {
    let list = req["op"] == "list";
    let (_, mut data) = request(&endpoint()?, req).await?;
    if list {
        for row in data.as_array_mut().ok_or("unavailable")? {
            let fields = row.as_object_mut().ok_or("unavailable")?;
            fields.insert("url".into(), Value::Null);
            fields.insert("method".into(), Value::Null);
        }
    }
    Ok(data)
}
