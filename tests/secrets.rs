//! Linux CLI tests using a private Unix socket, state directory and synthetic credentials.
//! Fixtures use the standard temporary directory, including sticky directories.
//! Set `AGENT_RUN_TEST_SOCKET_TMP` to a short writable directory if the default
//! path exceeds the Unix socket limit or crosses an ancestor the service rejects.
//! A non-sticky ancestor with a writable group mode, including an ACL write mask,
//! requires a different temporary root.
#![allow(
    clippy::unwrap_used,
    reason = "Explicit fixture and assertion failures"
)]

use serde_json::{Value, json};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_agent-secrets");
const ORIGINAL: &str = "qa-before-rotation-4bfc6e5f";
const ROTATED: &str = "qa-after-rotation-07c4ad5b";
const PROTECTED: &str = "qa-protected-41dfeb9e";
const LEGACY_URL: &str = "https://example.invalid/legacy";
const TIMEOUT: Duration = Duration::from_secs(10);

/// Owns a child so timeouts and test failures still terminate and reap it.
struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs one isolated service and keeps its files until after the process is reaped.
struct Fixture {
    server: Option<Process>,
    root: tempfile::TempDir,
    socket: PathBuf,
    uid: u32,
    use_key_file: bool,
}

impl Fixture {
    /// Builds private state and a synthetic master key beneath the configured test root.
    fn start() -> Self {
        Self::start_in_mode(true)
    }

    /// Starts with the legacy key fixture only when explicitly requested.
    fn start_in_mode(use_key_file: bool) -> Self {
        let uid = rustix::process::geteuid().as_raw();
        let base = std::env::var_os("AGENT_RUN_TEST_SOCKET_TMP")
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let base = base.canonicalize().unwrap_or_else(|error| {
            panic!("cannot resolve the fixture root ({error}); set AGENT_RUN_TEST_SOCKET_TMP")
        });
        for ancestor in base.ancestors() {
            let metadata = ancestor.metadata().unwrap();
            let mode = metadata.mode();
            assert!(
                metadata.is_dir()
                    && (metadata.uid() == 0 || metadata.uid() == uid)
                    && (mode & 0o022 == 0 || mode & 0o1000 != 0),
                "fixture ancestor {} is rejected by the service; set AGENT_RUN_TEST_SOCKET_TMP to a short writable directory with protected ancestors",
                ancestor.display()
            );
        }
        let root = tempfile::Builder::new()
            .prefix("s")
            .tempdir_in(base)
            .unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(root.path().join("state"))
            .unwrap();
        if use_key_file {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(root.path().join("key"))
                .unwrap()
                .write_all(&[0x5a; 32])
                .unwrap();
        }

        let mut fixture = Self {
            server: None,
            socket: root.path().join("s"),
            root,
            uid,
            use_key_file,
        };
        fixture.serve(uid);
        fixture
    }

    /// Starts the server and waits for the socket to appear within the startup deadline.
    fn serve(&mut self, owner_uid: u32) {
        assert!(
            SocketAddr::from_pathname(&self.socket).is_ok(),
            "set AGENT_RUN_TEST_SOCKET_TMP to a shorter protected path"
        );
        let mut command = Command::new(BIN);
        command
            .env_clear()
            .arg("serve")
            .arg("--socket")
            .arg(&self.socket)
            .arg("--state-dir")
            .arg(self.root.path().join("state"));
        if self.use_key_file {
            command.arg("--key-file").arg(self.root.path().join("key"));
        }
        let mut server = Process(
            command
                .args(["--owner-uid", &owner_uid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + TIMEOUT;
        loop {
            assert!(
                server.0.try_wait().unwrap().is_none(),
                "fixture service exited during startup"
            );
            if self
                .socket
                .metadata()
                .is_ok_and(|m| m.file_type().is_socket())
            {
                break;
            }
            assert!(Instant::now() < deadline, "fixture socket did not appear");
            thread::sleep(Duration::from_millis(10));
        }
        self.server = Some(server);
    }

    /// Stops the server, reaps it and removes its socket so readiness can be checked again.
    fn stop(&mut self) {
        drop(self.server.take());
        match fs::remove_file(&self.socket) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => panic!("cannot remove fixture socket ({error})"),
        }
    }

    /// Restarts using the current fixture files and the selected owner UID.
    fn restart(&mut self, owner_uid: u32) {
        self.stop();
        self.serve(owner_uid);
    }

    /// Exchanges one JSON frame with the isolated daemon, with a deadline on socket I/O.
    fn wire(&self, request: &Value) -> Value {
        let op = request["op"].as_str().unwrap();
        let mut socket = UnixStream::connect(&self.socket).unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.set_write_timeout(Some(TIMEOUT)).unwrap();
        serde_json::to_writer(&mut socket, request).unwrap();
        socket.write_all(b"\n").unwrap();
        let _ = socket.shutdown(Shutdown::Write);
        let mut frame = Vec::new();
        BufReader::new(socket)
            .take(1024 * 1024)
            .read_until(b'\n', &mut frame)
            .unwrap();
        assert!(frame.last() == Some(&b'\n'), "missing {op} reply frame");
        assert_no_canaries(&frame);
        serde_json::from_slice(&frame).unwrap_or_else(|_| panic!("invalid {op} reply"))
    }

    /// Returns wire success data without printing the reply on failure.
    fn wire_data(&self, request: &Value) -> Value {
        let mut reply = self.wire(request);
        let fields = reply.as_object_mut().unwrap();
        assert!(
            fields.len() == 2 && fields.remove("ok") == Some(json!(true)),
            "{} failed",
            request["op"]
        );
        fields.remove("data").unwrap()
    }

    /// Checks the exact wire error envelope without printing its payload.
    fn wire_refuses(&self, request: &Value, code: &str) {
        assert!(
            self.wire(request) == json!({"ok":false,"error":code}),
            "{} did not return {code}",
            request["op"]
        );
    }

    /// Captures CLI output in private files so large writes cannot fill a fixture pipe.
    fn call(&self, args: &[&str], input: Option<&str>) -> Output {
        let mut stdout_file = tempfile::tempfile_in(self.root.path()).unwrap();
        let mut stderr_file = tempfile::tempfile_in(self.root.path()).unwrap();
        let mut command = Command::new(BIN);
        command
            .env_clear()
            .env("AGENT_SECRETS_SOCKET", &self.socket)
            .env("AGENT_SECRETS_SERVER_UID", self.uid.to_string())
            .args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(stdout_file.try_clone().unwrap())
            .stderr(stderr_file.try_clone().unwrap());
        if args == ["init"] {
            // SAFETY: setsid is async-signal-safe and removes any inherited controlling terminal.
            unsafe {
                command.pre_exec(|| rustix::process::setsid().map(|_| ()).map_err(Into::into));
            }
        }
        let mut process = Process(command.spawn().unwrap());
        if let Some(input) = input {
            let result = process.0.stdin.take().unwrap().write_all(input.as_bytes());
            if let Err(error) = result {
                assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
            }
        }
        let deadline = Instant::now() + TIMEOUT;
        let status = loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "CLI {} timed out", args[0]);
            thread::sleep(Duration::from_millis(10));
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        stdout_file.rewind().unwrap();
        stderr_file.rewind().unwrap();
        stdout_file.read_to_end(&mut stdout).unwrap();
        stderr_file.read_to_end(&mut stderr).unwrap();
        Output {
            status,
            stdout,
            stderr,
        }
    }

    /// Parses a successful CLI JSON reply after checking both output streams for canaries.
    fn data(&self, args: &[&str], input: Option<&str>) -> Value {
        let output = self.call(args, input);
        assert_no_canaries(&output.stdout);
        assert_no_canaries(&output.stderr);
        assert!(output.status.success(), "CLI {} failed", args[0]);
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// Verifies the CLI returns a fixed refusal code and no successful output.
    fn refuses(&self, args: &[&str], input: Option<&str>, code: &str) {
        let output = self.call(args, input);
        assert_no_canaries(&output.stderr);
        assert!(
            !output.status.success(),
            "CLI {} unexpectedly succeeded",
            args[0]
        );
        assert!(output.stdout.is_empty(), "refused command produced stdout");
        let stderr = std::str::from_utf8(&output.stderr).unwrap();
        assert!(
            stderr
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|word| word == code),
            "CLI {} did not report {code}",
            args[0]
        );
    }

    /// Checks env refusal and detects any accidental child execution through its stdout.
    fn refuses_run(&self, name: &str, code: &str) {
        self.refuses(
            &[
                "run",
                "--secret",
                name,
                "--",
                "/bin/sh",
                "-c",
                "printf child-ran",
            ],
            None,
            code,
        );
    }

    /// Checks the injected value inside the child and verifies its printed copy is masked.
    fn assert_trusted_value(&self, value: &str) {
        let output = self.call(
            &[
                "run",
                "--secret",
                "QA_TRUSTED",
                "--",
                "/bin/sh",
                "-c",
                "test \"$QA_TRUSTED\" = \"$1\" && printf %s \"$QA_TRUSTED\"",
                "sh",
                value,
            ],
            None,
        );
        assert_no_canaries(&output.stdout);
        assert_no_canaries(&output.stderr);
        assert!(output.status.success(), "trusted child failed");
        assert!(
            output.stdout == b"[REDACTED]",
            "trusted child output was not masked"
        );
    }
}

/// Checks byte-for-byte output on both streams, stdin forwarding and a nonzero child exit.
#[test]
fn cli_run_masks_all_supplied_values_on_both_streams() {
    let fixture = Fixture::start();
    for (name, value) in [("QA_TRUSTED", ORIGINAL), ("QA_SECOND", ROTATED)] {
        fixture.data(&["put", name], Some(value));
    }

    let script = r#"
        IFS= read -r line || exit 98
        printf '\377%s:' "$line"
        printf '%s-' "${QA_TRUSTED%-*}"
        printf '%s/%s/%s' "${QA_TRUSTED##*-}" "$QA_SECOND" "$QA_TRUSTED"
        printf '\000%s:' "$line" >&2
        printf '%s/%s/%s' "$QA_SECOND" "$QA_TRUSTED" "$QA_SECOND" >&2
        block=0123456789abcdef
        for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
            block=$block$block
        done
        for i in 1 2 3 4; do
            printf '%s%s' "$block" "$QA_TRUSTED"
            printf '%s%s' "$block" "$QA_SECOND" >&2
        done
        exit 37
    "#;
    let output = fixture.call(
        &[
            "run",
            "--secret",
            "QA_TRUSTED",
            "--secret",
            "QA_SECOND",
            "--",
            "/bin/sh",
            "-c",
            script,
        ],
        Some("ordinary input\n"),
    );
    assert_no_canaries(&output.stdout);
    assert_no_canaries(&output.stderr);
    assert_eq!(output.status.code(), Some(37));

    let suffix = format!("{}[REDACTED]", "0123456789abcdef".repeat(4096)).repeat(4);
    let prefix = b"ordinary input:[REDACTED]/[REDACTED]/[REDACTED]";
    for (actual, first_byte) in [(&output.stdout, 0xff), (&output.stderr, 0)] {
        let expected = [
            [first_byte].as_slice(),
            prefix.as_slice(),
            suffix.as_bytes(),
        ]
        .concat();
        assert!(*actual == expected, "masked output bytes differ");
    }
}

/// Asserts all persisted state files exclude the synthetic plaintext and returns bytes inspected.
fn assert_state_ciphertext(path: &Path) -> usize {
    fs::read_dir(path)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                assert_state_ciphertext(&entry.path())
            } else {
                assert!(kind.is_file(), "unexpected state entry type");
                let bytes = fs::read(entry.path()).unwrap();
                assert_no_canaries(&bytes);
                bytes.len()
            }
        })
        .sum()
}

/// Fails without printing the offending bytes if any credential canary is present.
fn assert_no_canaries(bytes: &[u8]) {
    for value in [ORIGINAL, ROTATED, PROTECTED, LEGACY_URL] {
        assert!(
            !bytes
                .windows(value.len())
                .any(|window| window == value.as_bytes()),
            "credential canary leaked"
        );
    }
}

/// Returns the current Unix epoch second for the real CLI expiry boundary.
fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Exercises the trusted credential lifecycle, auditing and restart persistence.
#[test]
fn cli_credential_lifecycle() {
    let mut fixture = Fixture::start();
    assert_eq!(fixture.data(&["list"], None), json!([]));
    let put = [
        "put",
        "QA_TRUSTED",
        "--description",
        "QA fixture",
        "--project",
        "test-project",
    ];
    assert_eq!(
        fixture.data(&put, Some(ORIGINAL)),
        json!({"name":"QA_TRUSTED"})
    );
    fixture.refuses(&put, Some(ROTATED), "conflict");

    let list = fixture.data(&["list"], None);
    let first_revision = list[0]["revision"].as_u64().unwrap();
    assert_eq!(
        list,
        json!([{
            "name":"QA_TRUSTED", "description":"QA fixture", "project":"test-project",
            "mode":"trusted", "url":null, "method":null, "uids":[], "expires_at":null,
            "revision":first_revision, "domains":[], "body":false
        }])
    );
    fixture.assert_trusted_value(ORIGINAL);
    assert!(assert_state_ciphertext(&fixture.root.path().join("state")) > 0);

    let stale_revision = first_revision.to_string();
    let rotate = ["rotate", "QA_TRUSTED", "--revision", &stale_revision];
    assert_eq!(
        fixture.data(&rotate, Some(ROTATED)),
        json!({"name":"QA_TRUSTED"})
    );
    fixture.refuses(&rotate, Some(ORIGINAL), "conflict");
    fixture.refuses(
        &["revoke", "QA_TRUSTED", "--revision", &stale_revision],
        None,
        "conflict",
    );
    fixture.assert_trusted_value(ROTATED);
    assert!(assert_state_ciphertext(&fixture.root.path().join("state")) > 0);

    let audit = fixture.data(&["audit"], None);
    let entries = audit.as_array().unwrap();
    for entry in entries {
        let fields = entry.as_object().unwrap();
        // Use of a key carries a count, and a refused use also a reason.
        let extra = match (entry["op"] == "env", entry["ok"] == true) {
            (false, _) => 0,
            (true, true) => 1,
            (true, false) => 2,
        };
        assert_eq!(fields.len(), 5 + extra);
        assert!(entry["op"] != "list" && entry["op"] != "audit");
        assert!(entry["at"].is_u64() && entry["op"].is_string() && entry["ok"].is_boolean());
        assert_eq!(entry["uid"].as_u64(), Some(u64::from(fixture.uid)));
        assert!(
            fields.contains_key("name") && (entry["name"].is_null() || entry["name"].is_string())
        );
    }
    assert!(
        entries
            .windows(2)
            .all(|pair| pair[0]["at"].as_u64() >= pair[1]["at"].as_u64())
    );
    assert!(entries.iter().any(|entry| {
        entry["op"] == "rotate"
            && entry["name"] == "QA_TRUSTED"
            && entry["ok"].as_bool() == Some(true)
    }));

    let before_restart = fixture.data(&["list"], None);
    fixture.restart(fixture.uid);
    assert_eq!(fixture.data(&["list"], None), before_restart);
    fixture.assert_trusted_value(ROTATED);
    let current_revision = before_restart
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "QA_TRUSTED")
        .unwrap()["revision"]
        .as_u64()
        .unwrap();
    assert!(current_revision > first_revision);
    assert!(current_revision < 1_u64 << 53);
    assert_eq!(
        fixture.data(
            &[
                "revoke",
                "QA_TRUSTED",
                "--revision",
                &current_revision.to_string()
            ],
            None
        ),
        json!({"name":"QA_TRUSTED"})
    );
    fixture.refuses_run("QA_TRUSTED", "not_found");
    assert_eq!(fixture.data(&["list"], None), json!([]));
}

/// Rejects removed commands and options while keeping the explicit trusted CLI alias.
#[test]
fn cli_rejects_removed_endpoint_surface() {
    let fixture = Fixture::start();
    fixture.data(&["put", "QA_TRUSTED", "--mode", "trusted"], Some(ORIGINAL));
    fixture.assert_trusted_value(ORIGINAL);

    for args in [
        &[
            "put",
            "QA_NEW",
            "--mode",
            "protected",
            "--url",
            LEGACY_URL,
            "--method",
            "POST",
        ][..],
        &["put", "QA_NEW", "--mode", "protected"],
        &["put", "QA_NEW", "--url", LEGACY_URL],
        &["put", "QA_NEW", "--method", "POST"],
    ] {
        fixture.refuses(args, Some(ROTATED), "invalid_request");
    }
    for args in [&["request", "QA_TRUSTED"], &["proxy", "QA_TRUSTED"]] {
        fixture.refuses(args, None, "invalid_request");
    }

    let put_help = fixture.call(&["put", "--help"], None);
    assert!(put_help.status.success());
    let put_help = std::str::from_utf8(&put_help.stdout).unwrap();
    for option in ["--url", "--method"] {
        assert!(!put_help.contains(option));
    }

    let help = fixture.call(&["--help"], None);
    assert!(help.status.success());
    let help = std::str::from_utf8(&help.stdout).unwrap();
    for command in ["request", "proxy"] {
        assert!(
            !help
                .lines()
                .any(|line| line.split_whitespace().next() == Some(command))
        );
    }
}

/// Checks socket put compatibility and rejects obsolete operations and invalid fields.
#[test]
fn socket_rejects_removed_endpoint_surface() {
    let fixture = Fixture::start();
    let put = json!({
        "op":"put", "name":"QA_TRUSTED", "description":"", "project":null,
        "mode":"trusted", "uids":[], "expires_at":null, "value":ORIGINAL
    });
    for (field, value) in [
        ("mode", json!("protected")),
        ("mode", Value::Null),
        ("url", json!(LEGACY_URL)),
        ("method", json!("POST")),
        ("unexpected", Value::Null),
    ] {
        let mut invalid = put.clone();
        invalid[field] = value;
        if invalid["mode"] == "protected" {
            invalid["url"] = json!(LEGACY_URL);
            invalid["method"] = json!("POST");
        }
        fixture.wire_refuses(&invalid, "invalid_request");
    }
    let mut missing_mode = put.clone();
    missing_mode.as_object_mut().unwrap().remove("mode");
    fixture.wire_refuses(&missing_mode, "invalid_request");
    assert_eq!(fixture.wire_data(&put), json!({"name":"QA_TRUSTED"}));
    let mut with_null_endpoint = put;
    with_null_endpoint["name"] = json!("QA_COMPAT");
    with_null_endpoint["url"] = Value::Null;
    with_null_endpoint["method"] = Value::Null;
    assert_eq!(
        fixture.wire_data(&with_null_endpoint),
        json!({"name":"QA_COMPAT"})
    );

    let request = json!({"op":"request","name":"QA_TRUSTED","body":null});
    fixture.wire_refuses(&request, "invalid_request");
    fixture.wire_refuses(
        &json!({"op":"hub","session":null,"request":request}),
        "invalid_request",
    );
    let audit = fixture.data(&["audit"], None);
    assert!(
        audit
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["op"] != "request")
    );
}

/// Replaces the initialized empty snapshot with an authenticated v1 test snapshot.
fn seed_legacy_protected(fixture: &mut Fixture, historical_request: &Value) {
    use ring::{
        aead,
        rand::{SecureRandom, SystemRandom},
    };

    fixture.stop();
    let mut snapshot = serde_json::to_vec(&json!({
        "revision":1,
        "entries":[{
            "metadata":{
                "name":"QA_LEGACY", "description":"legacy fixture", "project":null,
                "mode":"protected", "url":LEGACY_URL, "method":"POST", "uids":[fixture.uid],
                "expires_at":null, "revision":1
            },
            "value":PROTECTED
        }],
        "audit":[historical_request]
    }))
    .unwrap();
    let mut nonce = [0; aead::NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).unwrap();
    let key = fs::read(fixture.root.path().join("key")).unwrap();
    let key =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key).unwrap());
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(b"agent-secrets/v1"),
        &mut snapshot,
    )
    .unwrap();
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(fixture.root.path().join("state/vault.bin"))
        .unwrap();
    file.write_all(&nonce).unwrap();
    file.write_all(&snapshot).unwrap();
    drop(file);
    fixture.serve(fixture.uid);
}

/// Keeps legacy protected records encrypted and inert until an owner revokes them.
#[test]
fn legacy_protected_record_is_inert() {
    let mut fixture = Fixture::start();
    let historical_request =
        json!({"at":1,"uid":fixture.uid,"op":"request","name":"QA_LEGACY","ok":true});
    seed_legacy_protected(&mut fixture, &historical_request);

    let expected_list = json!([{
        "name":"QA_LEGACY", "description":"legacy fixture", "project":null,
        "mode":"protected", "url":null, "method":null, "uids":[fixture.uid],
        "expires_at":null, "revision":1, "domains":[], "body":false
    }]);
    assert_eq!(fixture.data(&["list"], None), expected_list);
    assert_eq!(fixture.wire_data(&hub_list(None)), expected_list);
    fixture.refuses_run("QA_LEGACY", "forbidden");
    fixture.refuses(
        &["rotate", "QA_LEGACY", "--revision", "1"],
        Some(ROTATED),
        "forbidden",
    );
    fixture.refuses(
        &["grant", "QA_LEGACY", "--revision", "1"],
        None,
        "forbidden",
    );
    fixture.refuses(&["put", "QA_LEGACY"], Some(ORIGINAL), "conflict");
    fixture.wire_refuses(
        &json!({"op":"request","name":"QA_LEGACY","body":null}),
        "invalid_request",
    );

    fixture.restart(if fixture.uid == 0 { 1 } else { 0 });
    assert_eq!(fixture.data(&["list"], None), json!([]));
    fixture.refuses_run("QA_LEGACY", "forbidden");
    fixture.refuses(
        &["revoke", "QA_LEGACY", "--revision", "1"],
        None,
        "forbidden",
    );

    fixture.restart(fixture.uid);
    assert_eq!(fixture.data(&["list"], None), expected_list);
    assert!(assert_state_ciphertext(&fixture.root.path().join("state")) > 0);
    let audit = fixture.data(&["audit"], None);
    let requests = audit
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["op"] == "request");
    assert!(requests.eq([&historical_request]));
    assert_eq!(
        fixture.data(&["revoke", "QA_LEGACY", "--revision", "1"], None),
        json!({"name":"QA_LEGACY"})
    );
    assert_eq!(fixture.data(&["list"], None), json!([]));
}

/// Checks a granted caller retains env access when a restarted service has a different owner UID.
#[test]
fn cli_restart_keeps_service_uid_distinct_from_owner() {
    let mut fixture = Fixture::start();
    assert_eq!(
        fixture.data(
            &["put", "QA_TRUSTED", "--uid", &fixture.uid.to_string()],
            Some(ORIGINAL),
        ),
        json!({"name":"QA_TRUSTED"})
    );
    let list = fixture.data(&["list"], None);
    let revision = list[0]["revision"].as_u64().unwrap().to_string();

    // Choose a different configured principal without switching the process UID.
    fixture.restart(if fixture.uid == 0 { 1 } else { 0 });
    assert_eq!(fixture.data(&["list"], None), list);
    fixture.assert_trusted_value(ORIGINAL);
    fixture.refuses(&["audit"], None, "forbidden");
    fixture.refuses(
        &["revoke", "QA_TRUSTED", "--revision", &revision],
        None,
        "forbidden",
    );
}

/// Verifies an accepted credential cannot be injected into a child after its expiry.
#[test]
fn cli_refuses_expired_credential() {
    let fixture = Fixture::start();
    let expires_at = unix_seconds() + 2;
    assert_eq!(
        fixture.data(
            &["put", "QA_EXPIRES", "--expires-at", &expires_at.to_string()],
            Some(ORIGINAL)
        ),
        json!({"name":"QA_EXPIRES"})
    );
    let deadline = Instant::now() + TIMEOUT;
    while unix_seconds() <= expires_at {
        assert!(Instant::now() < deadline, "fixture expiry did not elapse");
        thread::sleep(Duration::from_millis(25));
    }
    fixture.refuses_run("QA_EXPIRES", "expired");
}

/// Returns an owner session from a fixture activation or unlock without logging it.
fn vault_session(fixture: &Fixture, request: &Value) -> String {
    let data = fixture.wire_data(request);
    let session = data["session"].as_str().unwrap();
    assert!(
        data.as_object().unwrap().len() == 1
            && session.len() == 64
            && session
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
        "invalid vault session response"
    );
    session.to_owned()
}

/// Builds a synthetic activation request with independent passkey and recovery material.
fn vault_activation() -> Value {
    json!({"op":"vault_activate","id":"a1".repeat(32),"key":"b2".repeat(32),"recovery":"c3".repeat(32)})
}

/// Builds a vault unlock request for a synthetic wrapping key.
fn vault_unlock(key: &str) -> Value {
    json!({"op":"vault_unlock","key":key})
}

/// Builds the Hub wrapper for an existing list request.
fn hub_list(session: Option<&str>) -> Value {
    json!({"op":"hub","session":session,"request":{"op":"list"}})
}

/// Verifies exact vault status without exposing unexpected reply fields.
fn assert_vault_status(fixture: &Fixture, mode: &str, locked: bool) {
    assert!(
        fixture.wire_data(&json!({"op":"vault_status"})) == json!({"mode":mode,"locked":locked}),
        "incorrect vault status or unexpected fields"
    );
}

/// Verifies a session mutation returns the fixed acknowledgement.
fn assert_vault_done(fixture: &Fixture, request: &Value) {
    assert!(
        fixture.wire_data(request) == json!({"done":true}),
        "{} did not acknowledge completion",
        request["op"]
    );
}

/// Migrates populated legacy state, then checks access through both clients across restarts.
#[test]
fn vault_migration_preserves_credentials_and_disables_legacy_bootstrap() {
    let mut fixture = Fixture::start();
    let uid = fixture.uid;
    let legacy_key_path = fixture.root.path().join("key");
    let legacy_key = fs::read(&legacy_key_path).unwrap();
    fixture.data(
        &["put", "QA_TRUSTED", "--uid", &uid.to_string()],
        Some(ORIGINAL),
    );
    let revision = fixture.data(&["list"], None)[0]["revision"]
        .as_u64()
        .unwrap();
    fixture.data(
        &["rotate", "QA_TRUSTED", "--revision", &revision.to_string()],
        Some(ROTATED),
    );
    let legacy_list = fixture.data(&["list"], None);
    assert_eq!(legacy_list[0]["uids"], json!([uid]));
    assert!(legacy_list[0]["revision"].as_u64().unwrap() > revision);
    assert_vault_status(&fixture, "legacy", false);
    assert_eq!(fixture.wire_data(&hub_list(None)), legacy_list);

    let activation = vault_activation();
    let mut invalid_setup = activation.clone();
    invalid_setup["recovery"] = activation["key"].clone();
    let refusal = fixture.wire(&invalid_setup);
    assert!(
        refusal == json!({"ok":false,"error":"invalid_request"})
            || refusal == json!({"ok":false,"error":"conflict"}),
        "activation accepted duplicate material or returned an unexpected error"
    );
    assert_vault_status(&fixture, "legacy", false);
    assert_eq!(fixture.wire_data(&hub_list(None)), legacy_list);
    fixture.assert_trusted_value(ROTATED);

    let session = vault_session(&fixture, &activation);
    assert_vault_status(&fixture, "passkey", false);
    fixture.wire_refuses(&hub_list(None), "forbidden");
    fixture.wire_refuses(&activation, "conflict");
    assert_eq!(fixture.wire_data(&hub_list(Some(&session))), legacy_list);
    fixture.wire_refuses(
        &json!({"op":"hub","session":session,"request":{"op":"env","name":"QA_TRUSTED"}}),
        "invalid_request",
    );
    fixture.assert_trusted_value(ROTATED);

    // Restore the exact synthetic legacy key if activation removed it.
    fixture.stop();
    OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&legacy_key_path)
        .unwrap()
        .write_all(&legacy_key)
        .unwrap();
    fixture.serve(uid);
    assert_vault_status(&fixture, "passkey", true);
    fixture.refuses_run("QA_TRUSTED", "unavailable");
    fixture.wire_refuses(&hub_list(None), "forbidden");
    fixture.wire_refuses(&vault_unlock(&"5a".repeat(32)), "forbidden");

    fixture.stop();
    fs::remove_file(legacy_key_path).unwrap();
    fixture.serve(uid);
    assert_vault_status(&fixture, "passkey", true);
    fixture.refuses_run("QA_TRUSTED", "unavailable");
    let current = vault_session(&fixture, &vault_unlock(activation["key"].as_str().unwrap()));
    fixture.wire_refuses(&hub_list(Some(&session)), "forbidden");
    assert_eq!(fixture.wire_data(&hub_list(Some(&current))), legacy_list);
    fixture.assert_trusted_value(ROTATED);
    assert!(assert_state_ciphertext(&fixture.root.path().join("state")) > 0);
}

/// Checks passkey and recovery changes, and the lifetime of sessions using each operation.
#[test]
fn vault_key_and_session_lifecycle() {
    let mut fixture = Fixture::start();
    let activation = vault_activation();
    let first_id = activation["id"].as_str().unwrap();
    let first_key = activation["key"].as_str().unwrap();
    let old_recovery = activation["recovery"].as_str().unwrap();
    let second_id = "d4".repeat(32);
    let second_key = "e5".repeat(32);
    let new_recovery = "f6".repeat(32);

    let first = vault_session(&fixture, &activation);
    let keys = |session: &str| json!({"op":"vault_keys","session":session});
    let remove = |id: &str| json!({"op":"vault_remove","session":first,"id":id});
    assert_eq!(fixture.wire_data(&keys(&first)), json!({"ids":[first_id]}));
    fixture.wire_refuses(&remove(first_id), "conflict");
    fixture.wire_refuses(&vault_unlock(&"17".repeat(32)), "forbidden");

    let add = json!({"op":"vault_add","session":first,"id":second_id,"key":second_key});
    assert_vault_done(&fixture, &add);
    fixture.wire_refuses(&add, "conflict");
    let listed = fixture.wire_data(&keys(&first));
    let ids = listed["ids"].as_array().unwrap();
    assert!(ids.len() == 2 && ids.contains(&json!(first_id)) && ids.contains(&json!(second_id)));
    let second = vault_session(&fixture, &vault_unlock(&second_key));
    assert!(first != second, "unlock reused an active session");

    assert_vault_done(&fixture, &remove(first_id));
    fixture.wire_refuses(&keys(&second), "forbidden");
    fixture.wire_refuses(&vault_unlock(first_key), "forbidden");
    assert_eq!(fixture.wire_data(&keys(&first)), json!({"ids":[second_id]}));

    let recovery_session = vault_session(&fixture, &vault_unlock(old_recovery));
    assert_vault_done(
        &fixture,
        &json!({"op":"vault_recovery","session":first,"recovery":new_recovery}),
    );
    fixture.wire_refuses(&keys(&recovery_session), "forbidden");
    fixture.wire_refuses(&vault_unlock(old_recovery), "forbidden");
    let recovery_session = vault_session(&fixture, &vault_unlock(&new_recovery));
    assert_vault_done(
        &fixture,
        &json!({"op":"vault_logout","session":recovery_session}),
    );
    fixture.wire_refuses(&keys(&recovery_session), "forbidden");
    assert_eq!(fixture.wire_data(&keys(&first)), json!({"ids":[second_id]}));

    let second = vault_session(&fixture, &vault_unlock(&second_key));
    assert_vault_done(&fixture, &json!({"op":"vault_lock","session":first}));
    assert_vault_status(&fixture, "passkey", true);
    fixture.refuses(&["list"], None, "unavailable");
    let current = vault_session(&fixture, &vault_unlock(&new_recovery));
    fixture.wire_refuses(&keys(&first), "forbidden");
    fixture.wire_refuses(&keys(&second), "forbidden");
    assert_eq!(
        fixture.wire_data(&keys(&current)),
        json!({"ids":[second_id]})
    );

    fixture.restart(fixture.uid);
    fixture.wire_refuses(&vault_unlock(old_recovery), "forbidden");
    fixture.wire_refuses(&vault_unlock(first_key), "forbidden");
    let current = vault_session(&fixture, &vault_unlock(&new_recovery));
    assert_eq!(
        fixture.wire_data(&keys(&current)),
        json!({"ids":[second_id]})
    );
}

/// Changes the configured owner to exercise denial by kernel UID without elevated test privileges.
#[test]
fn vault_admin_requires_owner_peer_uid() {
    let mut fixture = Fixture::start();
    let activation = vault_activation();
    let other_uid = u32::from(fixture.uid == 0);

    fixture.restart(other_uid);
    fixture.wire_refuses(&activation, "forbidden");
    fixture.wire_refuses(&hub_list(None), "forbidden");
    fixture.wire_refuses(&json!({"op":"vault_init"}), "forbidden");
    fixture.wire_refuses(&pair_request("0123456789abcdef"), "forbidden");
    fixture.wire_refuses(&setup_request(&"ab".repeat(32)), "forbidden");

    fixture.restart(fixture.uid);
    fixture.data(
        &["put", "QA_TRUSTED", "--uid", &fixture.uid.to_string()],
        Some(ORIGINAL),
    );
    let session = vault_session(&fixture, &activation);
    fixture.restart(other_uid);
    fixture.refuses_run("QA_TRUSTED", "unavailable");
    fixture.wire_refuses(&json!({"op":"vault_status"}), "forbidden");
    fixture.wire_refuses(
        &vault_unlock(activation["key"].as_str().unwrap()),
        "forbidden",
    );
    fixture.wire_refuses(&json!({"op":"vault_keys","session":session}), "forbidden");
}

/// Drives the raw socket and CLI as the owner UID once the vault uses passkeys. Only
/// the session wrapper may administer keys, including their allowed hosts.
#[test]
fn raw_owner_is_an_ordinary_peer_in_passkey_mode() {
    let fixture = Fixture::start();
    fixture.data(
        &["put", "QA_TRUSTED", "--domain", "api.example.com"],
        Some(ORIGINAL),
    );
    let before = fixture.data(&["list"], None);
    assert_eq!(before[0]["domains"], json!(["api.example.com"]));
    let revision = before[0]["revision"].as_u64().unwrap();
    let session = vault_session(&fixture, &vault_activation());

    assert_eq!(fixture.data(&["list"], None), json!([]));
    let text = revision.to_string();
    for (args, input) in [
        (&["put", "QA_NEW"][..], Some(ROTATED)),
        (
            &["rotate", "QA_TRUSTED", "--revision", &text],
            Some(ROTATED),
        ),
        (
            &["grant", "QA_TRUSTED", "--revision", &text, "--uid", "0"],
            None,
        ),
        (
            &["domains", "QA_TRUSTED", "--revision", &text, "--body"],
            None,
        ),
        (&["revoke", "QA_TRUSTED", "--revision", &text], None),
        (&["audit"], None),
    ] {
        fixture.refuses(args, input, "forbidden");
    }
    fixture.refuses_run("QA_TRUSTED", "forbidden");

    let hub = |request: Value| json!({"op":"hub","session":session,"request":request});
    assert_eq!(fixture.wire_data(&hub(json!({"op":"list"}))), before);
    fixture.wire_data(&hub(json!({"op":"domains","name":"QA_TRUSTED",
        "revision":revision,"domains":["b.example"],"body":true})));
    let after = fixture.wire_data(&hub(json!({"op":"list"})));
    assert_eq!(
        (&after[0]["domains"], &after[0]["body"]),
        (&json!(["b.example"]), &json!(true))
    );
    let audit = fixture.wire_data(&hub(json!({"op":"audit"})));
    assert!(
        audit.as_array().unwrap().iter().any(|row| {
            row["op"] == "domains" && row["ok"] == true && row.get("count").is_none()
        })
    );
}

/// Returns an ephemeral proof after checking its complete wire shape and lifetime.
fn pairing_proof(data: &Value, name: &str, len: usize, expires_in: u32) -> String {
    let proof = data[name].as_str().unwrap();
    assert!(
        data.as_object().unwrap().len() == 2
            && data["expires_in"] == expires_in
            && proof.len() == len
            && proof
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid {name} response"
    );
    proof.to_owned()
}

/// Issues a fresh owner code through the top-level wire operation.
fn issue_code(fixture: &Fixture) -> String {
    pairing_proof(
        &fixture.wire_data(&json!({"op":"vault_init"})),
        "code",
        16,
        600,
    )
}

/// Builds the request to redeem a canonical owner code.
fn pair_request(code: &str) -> Value {
    json!({"op":"vault_pair","code":code})
}

/// Changes one digit while retaining the canonical wire format.
fn wrong_code(code: &str) -> String {
    let first = if code.starts_with('0') { '1' } else { '0' };
    format!("{first}{}", &code[1..])
}

/// Redeems a code for a temporary setup-only ticket.
fn redeem_code(fixture: &Fixture, code: &str) -> String {
    pairing_proof(&fixture.wire_data(&pair_request(code)), "ticket", 64, 900)
}

/// Builds a ticket-authorized setup request using the existing synthetic wrapping material.
fn setup_request(ticket: &str) -> Value {
    let mut setup = vault_activation();
    setup["op"] = json!("vault_setup");
    setup["ticket"] = json!(ticket);
    setup
}

/// Starts cold twice with no key file and uses recovery to open the resulting sealed vault.
#[test]
fn vault_first_setup_survives_restart_without_a_key_file() {
    let mut fixture = Fixture::start_in_mode(false);
    let state = fixture.root.path().join("state");
    for restart in [false, true] {
        if restart {
            fixture.restart(fixture.uid);
        }
        assert_vault_status(&fixture, "uninitialized", true);
        fixture.refuses(&["list"], None, "unavailable");
        fixture.refuses_run("QA_TRUSTED", "unavailable");
        fixture.wire_refuses(&hub_list(None), "forbidden");
        fixture.wire_refuses(&vault_activation(), "conflict");
        assert!(
            !state.join("vault.bin").exists(),
            "vault created before setup"
        );
    }

    let code = issue_code(&fixture);
    let ticket = redeem_code(&fixture, &code);
    let setup = setup_request(&ticket);
    fixture.wire_refuses(&hub_list(Some(&ticket)), "forbidden");
    fixture.wire_refuses(
        &json!({"op":"hub","session":null,"request":setup}),
        "invalid_request",
    );
    let mut alias = setup.clone();
    alias.as_object_mut().unwrap().remove("ticket");
    alias["session"] = json!(ticket);
    fixture.wire_refuses(&alias, "invalid_request");
    fixture.refuses(&["list"], None, "unavailable");
    let session = vault_session(&fixture, &setup);
    assert_vault_status(&fixture, "passkey", false);
    assert_eq!(fixture.wire_data(&hub_list(Some(&session))), json!([]));
    fixture.wire_refuses(&json!({"op":"vault_init"}), "conflict");
    fixture.wire_refuses(&setup, "conflict");

    fixture.restart(fixture.uid);
    assert_vault_status(&fixture, "passkey", true);
    fixture.refuses(&["list"], None, "unavailable");
    fixture.wire_refuses(&hub_list(Some(&session)), "forbidden");
    let recovery = setup["recovery"].as_str().unwrap();
    let recovered = vault_session(&fixture, &vault_unlock(recovery));
    let ids = fixture.wire_data(&json!({"op":"vault_keys","session":recovered}));
    assert!(
        ids == json!({"ids":[setup["id"]]}),
        "recovery changed passkey slots"
    );
    assert_eq!(fixture.wire_data(&hub_list(Some(&recovered))), json!([]));

    assert!(!fixture.root.path().join("key").exists());
    assert!(
        fs::read(state.join("vault.bin"))
            .unwrap()
            .starts_with(b"agent-secrets/v2"),
        "setup did not persist a v2 envelope"
    );
    for entry in fs::read_dir(state).unwrap() {
        let entry = entry.unwrap();
        assert!(
            matches!(entry.file_name().to_str(), Some("vault.bin" | "vault.lock")),
            "unexpected persistent setup file"
        );
        let bytes = fs::read(entry.path()).unwrap();
        for proof in [&code, &ticket, &session] {
            assert!(
                !bytes
                    .windows(proof.len())
                    .any(|window| window == proof.as_bytes()),
                "setup proof persisted"
            );
        }
        for (field, raw) in [("key", [0xb2; 32]), ("recovery", [0xc3; 32])] {
            let hex = setup[field].as_str().unwrap().as_bytes();
            assert!(
                !bytes.windows(raw.len()).any(|window| window == raw)
                    && !bytes.windows(hex.len()).any(|window| window == hex),
                "plaintext wrapping material persisted"
            );
        }
    }
}

/// Exercises retry limits and the revocation of outstanding codes and tickets.
#[test]
fn vault_pairing_proofs_are_ephemeral_and_single_use() {
    let mut fixture = Fixture::start_in_mode(false);
    fixture.wire_refuses(
        &json!({"op":"hub","session":null,"request":{"op":"vault_init"}}),
        "invalid_request",
    );
    fixture.wire_refuses(&pair_request("not-hex"), "invalid_request");
    let code = issue_code(&fixture);
    for _ in 0..4 {
        fixture.wire_refuses(&pair_request(&wrong_code(&code)), "forbidden");
    }
    let _ = redeem_code(&fixture, &code);

    let code = issue_code(&fixture);
    for _ in 0..5 {
        fixture.wire_refuses(&pair_request(&wrong_code(&code)), "forbidden");
    }
    fixture.wire_refuses(&pair_request(&code), "forbidden");

    let stale_code = issue_code(&fixture);
    let code = issue_code(&fixture);
    fixture.wire_refuses(&pair_request(&stale_code), "forbidden");
    let ticket = redeem_code(&fixture, &code);
    fixture.wire_refuses(&pair_request(&code), "forbidden");
    let code = issue_code(&fixture);
    fixture.wire_refuses(&setup_request(&ticket), "forbidden");

    fixture.restart(fixture.uid);
    assert_vault_status(&fixture, "uninitialized", true);
    fixture.wire_refuses(&pair_request(&code), "forbidden");
    let ticket = redeem_code(&fixture, &issue_code(&fixture));
    fixture.restart(fixture.uid);
    fixture.wire_refuses(&setup_request(&ticket), "forbidden");
}

/// Verifies ticket-based conversion preserves a legacy grant and its trusted value.
#[test]
fn vault_pairing_migrates_existing_legacy_state() {
    let mut fixture = Fixture::start();
    fixture.data(
        &["put", "QA_TRUSTED", "--uid", &fixture.uid.to_string()],
        Some(ORIGINAL),
    );
    let before = fixture.data(&["list"], None);
    assert_eq!(before[0]["uids"], json!([fixture.uid]));
    let ticket = redeem_code(&fixture, &issue_code(&fixture));
    let setup = setup_request(&ticket);
    let session = vault_session(&fixture, &setup);
    assert_eq!(fixture.wire_data(&hub_list(Some(&session))), before);
    fixture.assert_trusted_value(ORIGINAL);

    fixture.use_key_file = false;
    fixture.restart(fixture.uid);
    assert_vault_status(&fixture, "passkey", true);
    let unlocked = vault_session(&fixture, &vault_unlock(setup["key"].as_str().unwrap()));
    assert_eq!(fixture.wire_data(&hub_list(Some(&unlocked))), before);
    fixture.assert_trusted_value(ORIGINAL);
    assert!(assert_state_ciphertext(&fixture.root.path().join("state")) > 0);
}

/// Checks that init refuses a detached invocation and neither captured stream contains a code.
#[test]
fn vault_init_cli_never_prints_a_code_without_a_terminal() {
    let fixture = Fixture::start_in_mode(false);
    let output = fixture.call(&["init"], None);
    assert!(
        !output.status.success(),
        "detached init unexpectedly succeeded"
    );
    for stream in [&output.stdout, &output.stderr] {
        let text = std::str::from_utf8(stream).unwrap();
        for token in text.split(|c: char| !c.is_ascii_hexdigit() && c != '-') {
            let token = token.trim_matches('-');
            assert!(
                token.len() != 16 || token.contains('-'),
                "init printed a raw code"
            );
            assert!(
                token.len() != 19 || !token.split('-').all(|group| group.len() == 4),
                "init printed a grouped code"
            );
        }
    }
}
