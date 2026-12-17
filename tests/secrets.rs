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
use std::io::{Read, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_agent-secrets");
const ORIGINAL: &str = "qa-before-rotation-4bfc6e5f";
const ROTATED: &str = "qa-after-rotation-07c4ad5b";
const PROTECTED: &str = "qa-protected-41dfeb9e";
// Only exercised with a non-null GET body, which must be refused before upstream I/O.
const URL: &str = "https://api.example.com/qa";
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
}

impl Fixture {
    /// Builds private state and a synthetic master key beneath the configured test root.
    fn start() -> Self {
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
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(root.path().join("key"))
            .unwrap()
            .write_all(&[0x5a; 32])
            .unwrap();

        let mut fixture = Self {
            server: None,
            socket: root.path().join("s"),
            root,
            uid,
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
        let mut server = Process(
            Command::new(BIN)
                .env_clear()
                .arg("serve")
                .arg("--socket")
                .arg(&self.socket)
                .arg("--state-dir")
                .arg(self.root.path().join("state"))
                .arg("--key-file")
                .arg(self.root.path().join("key"))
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

    /// Restarts with the same key and state, a fresh socket and the selected owner UID.
    fn restart(&mut self, owner_uid: u32) {
        drop(self.server.take());
        self.socket = self.root.path().join("s2");
        self.serve(owner_uid);
    }

    /// Captures CLI output in private files so large writes cannot fill a fixture pipe.
    fn call(&self, args: &[&str], input: Option<&str>) -> Output {
        let mut stdout_file = tempfile::tempfile_in(self.root.path()).unwrap();
        let mut stderr_file = tempfile::tempfile_in(self.root.path()).unwrap();
        let mut process = Process(
            Command::new(BIN)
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
                .stderr(stderr_file.try_clone().unwrap())
                .spawn()
                .unwrap(),
        );
        if let Some(input) = input {
            process
                .0
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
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
        fixture.data(&["put", name, "--mode", "trusted"], Some(value));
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
    for value in [ORIGINAL, ROTATED, PROTECTED] {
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

/// Exercises the credential lifecycle and the separation between protected requests and env access.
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
        "--mode",
        "trusted",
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
            "revision":first_revision
        }])
    );
    fixture.assert_trusted_value(ORIGINAL);
    fixture.refuses(&["request", "QA_TRUSTED"], None, "forbidden");

    assert_eq!(
        fixture.data(
            &[
                "put",
                "QA_PROTECTED",
                "--mode",
                "protected",
                "--url",
                URL,
                "--method",
                "GET"
            ],
            Some(PROTECTED)
        ),
        json!({"name":"QA_PROTECTED"})
    );
    fixture.refuses(
        &["request", "QA_PROTECTED"],
        Some(r#"{"unexpected":true}"#),
        "invalid_request",
    );
    fixture.refuses_run("QA_PROTECTED", "forbidden");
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
        assert_eq!(fields.len(), 5);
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
    let list = fixture.data(&["list"], None);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "QA_PROTECTED");
}

/// Checks a granted caller retains env access when a restarted service has a different owner UID.
#[test]
fn cli_restart_keeps_service_uid_distinct_from_owner() {
    let mut fixture = Fixture::start();
    assert_eq!(
        fixture.data(
            &[
                "put",
                "QA_TRUSTED",
                "--mode",
                "trusted",
                "--uid",
                &fixture.uid.to_string()
            ],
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
            &[
                "put",
                "QA_EXPIRES",
                "--mode",
                "trusted",
                "--expires-at",
                &expires_at.to_string()
            ],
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
