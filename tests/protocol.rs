//! Black-box SDK lifecycle and raw JSON-RPC compatibility tests against a spawned binary.
//! This is SDK-pair compatibility, not certification of all external agent hosts.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Explicit test failures"
)]
use rmcp::{ServiceExt, model::CallToolRequestParams, transport::TokioChildProcess};
use std::{
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
/// Resolve an explicitly supplied shipped binary or the Cargo-built product.
fn binary() -> PathBuf {
    std::env::var_os("MCP_TEST_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_agent-secrets")))
}
/// Exercise discovery, valid and invalid calls through the SDK within 20 seconds.
#[tokio::test]
async fn protocol() {
    let root = tempfile::tempdir().unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut command = tokio::process::Command::new(binary());
        command
            .arg("mcp")
            .env_clear()
            .env("HOME", root.path())
            .current_dir(root.path())
            .kill_on_drop(true)
            .stderr(Stdio::null());
        let client = ().serve(TokioChildProcess::new(command).unwrap()).await.unwrap();
        let listed = client.list_tools(Default::default()).await.unwrap();
        assert_catalog(&serde_json::json!({"tools": listed.tools}));
        let result = client
            .call_tool(CallToolRequestParams::new("get_status"))
            .await
            .unwrap();
        let wire = serde_json::to_value(result).unwrap();
        assert_eq!(wire["isError"], false);
        assert_eq!(wire["content"].as_array().unwrap().len(), 1);
        let args = serde_json::json!({"unexpected":true})
            .as_object()
            .unwrap()
            .clone();
        let invalid = client
            .call_tool(CallToolRequestParams::new("get_status").with_arguments(args))
            .await
            .unwrap();
        assert_eq!(serde_json::to_value(invalid).unwrap()["isError"], true);
        assert!(
            client
                .call_tool(CallToolRequestParams::new("missing_tool"))
                .await
                .is_err()
        );
        client.cancel().await.unwrap();
    })
    .await
    .expect("protocol deadline");
}

/// Exchange raw JSON-RPC in an isolated child. Notifications receive no reply.
/// A 20-second deadline covers reads and EOF shutdown; cancellation kills the child.
async fn raw_exchange(requests: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let root = tempfile::tempdir().unwrap();
    let mut child = tokio::process::Command::new(binary())
        .arg("mcp")
        .env_clear()
        .env("HOME", root.path())
        .current_dir(root.path())
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut replies = Vec::new();
        for request in requests {
            input
                .write_all(format!("{request}\n").as_bytes())
                .await
                .unwrap();
            input.flush().await.unwrap();
            if request.get("id").is_some() {
                let line = output
                    .next_line()
                    .await
                    .unwrap()
                    .expect("JSON-RPC response before EOF");
                let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
                assert_eq!(reply["id"], request["id"]);
                assert!(reply.get("error").is_none(), "{reply}");
                replies.push(reply);
            }
        }
        drop(input);
        assert!(child.wait().await.unwrap().success());
        replies
    })
    .await
    .expect("raw protocol deadline")
}

/// Build a modern request with its version and empty client capabilities.
fn modern_request(method: &str) -> serde_json::Value {
    serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":{"_meta":{
        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{}
    }}})
}

/// Require the exact read-only tools and their reviewed schemas.
fn assert_catalog(result: &serde_json::Value) {
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("../schemas/tools.json")).unwrap();
    let mut names = result["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(names, ["get_status", "list_secrets"]);
    assert_eq!(result["tools"], expected);
}

/// Modern tools/list has no handshake and supplies exact private cache hints.
#[tokio::test]
async fn modern_tools_list() {
    let replies = raw_exchange(&[modern_request("tools/list")]).await;
    let result = &replies[0]["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["ttlMs"].as_u64(), Some(60_000));
    assert_eq!(result["cacheScope"], "private");
    assert_catalog(result);
}

/// Legacy initialize/initialized sessions omit all modern-only result fields.
#[tokio::test]
async fn legacy_tools_list() {
    let replies = raw_exchange(&[
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-11-25","capabilities":{},
            "clientInfo":{"name":"raw-test","version":"1"}
        }}),
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    ])
    .await;
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-11-25");
    let result = &replies[1]["result"];
    for field in ["ttlMs", "cacheScope", "resultType"] {
        assert!(
            result.get(field).is_none(),
            "legacy field {field}: {result}"
        );
    }
    assert_catalog(result);
}

/// Guard modern server/discover defaults and the advertised modern revision.
#[tokio::test]
async fn modern_server_discover() {
    let replies = raw_exchange(&[modern_request("server/discover")]).await;
    let result = &replies[0]["result"];
    assert!(
        result["supportedVersions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|version| version == "2026-07-28")
    );
    assert_eq!(result["ttlMs"].as_u64(), Some(0));
    assert_eq!(result["cacheScope"], "private");
}

/// Require termination within five seconds after stdin closes.
#[test]
fn eof_releases_stdio_process() {
    let mut child = std::process::Command::new(binary())
        .arg("mcp")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    drop(child.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if child.try_wait().unwrap().is_some() {
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("MCP process survived stdin EOF");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Bind a private Unix socket for a fixture that only speaks the product wire format.
fn fixture_socket() -> (tempfile::TempDir, PathBuf, tokio::net::UnixListener) {
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::var_os("AGENT_RUN_TEST_SOCKET_TMP");
    let dir = tempfile::Builder::new()
        .prefix("s")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(base.map_or_else(std::env::temp_dir, PathBuf::from))
        .unwrap();
    let path = dir.path().join("s");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    (dir, path, listener)
}

/// Set explicit endpoint options without relying on the host's default service.
fn fixture_command(socket: &std::path::Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(binary());
    command
        .env_clear()
        .env("AGENT_SECRETS_SOCKET", socket)
        .env(
            "AGENT_SECRETS_SERVER_UID",
            rustix::process::geteuid().as_raw().to_string(),
        )
        .kill_on_drop(true);
    command
}

/// Return canned replies and assert the exact JSON request for each connection.
async fn serve_fixture(
    listener: tokio::net::UnixListener,
    exchanges: Vec<(serde_json::Value, serde_json::Value)>,
) {
    use tokio::io::AsyncReadExt as _;

    for (expected, reply) in exchanges {
        let (socket, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = Vec::new();
        (&mut reader)
            .take(1024 * 1024)
            .read_until(b'\n', &mut line)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&line).unwrap(),
            expected
        );
        reader
            .get_mut()
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .unwrap();
    }
}

/// Exercise metadata pagination, disabled legacy rendering and capability denial over MCP.
#[tokio::test]
async fn mcp_service_tools() {
    use serde_json::json;

    let (_dir, path, listener) = fixture_socket();
    let rows = (0..18)
        .rev()
        .map(|n| {
            json!({
                "name": format!("KEY_{n:02}"), "description":"Untrusted\nlabel",
                "project":null,"mode":if n == 17 { "protected" } else { "trusted" },
                "url":null,"method":null,"uids":[],"expires_at":(n == 17).then_some(0),"revision":1,
                "domains":match n {
                    0 => vec!["api.example.com".to_owned(), "b.example".to_owned()],
                    1 => (0..32).map(|i| format!("host-{i}.example.com")).collect(),
                    _ => Vec::new(),
                },
                "body":n == 0
            })
        })
        .collect::<Vec<_>>();
    tokio::time::timeout(Duration::from_secs(10), async {
        let fixture = serve_fixture(
            listener,
            vec![
                (json!({"op":"list"}), json!({"ok":true,"data":rows})),
                (json!({"op":"list"}), json!({"ok":true,"data":rows})),
            ],
        );
        let rpc = async {
            let mut command = fixture_command(&path);
            command.arg("mcp").stderr(Stdio::null());
            let client = ().serve(TokioChildProcess::new(command).unwrap()).await.unwrap();
            let first = client
                .call_tool(CallToolRequestParams::new("list_secrets"))
                .await
                .unwrap();
            let first = serde_json::to_value(first).unwrap();
            let page = first["content"][0]["text"].as_str().unwrap();
            assert_eq!(first["isError"], false, "{page}");
            assert!(
                page.contains(
                    "KEY_00 | trusted | domains=api.example.com,b.example | body | \"Untrusted\\nlabel\"\n"
                ),
                "{page}"
            );
            assert!(
                page.contains("KEY_01 | trusted | domains=[32 omitted] | \"Untrusted"),
                "{page}"
            );
            assert!(page.contains("KEY_02 | trusted | domains=none | \"Untrusted"));
            assert!(page.contains("Next page: list_secrets after=KEY_15"));
            assert!(!page.contains("KEY_16"));
            let second = client
                .call_tool(
                    CallToolRequestParams::new("list_secrets")
                        .with_arguments(json!({"after":"KEY_15"}).as_object().unwrap().clone()),
                )
                .await
                .unwrap();
            let second = serde_json::to_value(second).unwrap();
            let page = second["content"][0]["text"].as_str().unwrap();
            assert_eq!(second["isError"], false, "{page}");
            assert!(page.contains("KEY_17 | protected (disabled) | expires_at=0 | \"Untrusted"));
            assert!(!page.contains("KEY_15"));
            assert!(!page.contains("Next page"));
            for tool in [
                "env", "grant", "domains", "rotate", "put", "revoke", "audit",
            ] {
                assert!(
                    client
                        .call_tool(CallToolRequestParams::new(tool))
                        .await
                        .is_err()
                );
            }
            let removed = CallToolRequestParams::new("secret_http_request").with_arguments(
                json!({"name":"KEY_01","body":{"input":3}})
                    .as_object()
                    .unwrap()
                    .clone(),
            );
            assert!(client.call_tool(removed).await.is_err());
            client.cancel().await.unwrap();
        };
        tokio::join!(fixture, rpc);
    })
    .await
    .expect("MCP fixture deadline");
}

/// Verify the grant and run wire shapes, bare CLI data and fixed errors.
#[tokio::test]
async fn cli_grants_and_trusted_runner() {
    use serde_json::json;

    let (_dir, path, listener) = fixture_socket();
    tokio::time::timeout(Duration::from_secs(10), async {
        let fixture = serve_fixture(
            listener,
            vec![
                (
                    json!({"op":"grant","name":"KEY","revision":2,"uids":[123,456]}),
                    json!({"ok":true,"data":{"name":"KEY"}}),
                ),
                (
                    json!({"op":"grant","name":"KEY","revision":3,"uids":[]}),
                    json!({"ok":false,"error":"conflict"}),
                ),
                (
                    json!({"op":"domains","name":"KEY","revision":4,
                        "domains":["api.example.com","b.example"],"body":true}),
                    json!({"ok":true,"data":{"name":"KEY"}}),
                ),
                (
                    json!({"op":"domains","name":"KEY","revision":5,"domains":[],"body":false}),
                    json!({"ok":true,"data":{"name":"KEY"}}),
                ),
                (json!({"op":"list"}), json!({"ok":true,"data":[]})),
                (json!({"op":"audit"}), json!({"ok":true,"data":[]})),
                (
                    json!({"op":"run","names":["PROTECTED"]}),
                    json!({"ok":false,"error":"forbidden"}),
                ),
                (
                    json!({"op":"run","names":["FIXTURE"]}),
                    json!({"ok":true,"data":{"run":"00","ca":"","keys":[
                        {"name":"FIXTURE","marker":"fixture-marker","domains":[]}
                    ]}}),
                ),
            ],
        );
        let cli = async {
            let granted = fixture_command(&path)
                .args([
                    "grant",
                    "KEY",
                    "--revision",
                    "2",
                    "--uid",
                    "123",
                    "--uid",
                    "456",
                ])
                .output()
                .await
                .unwrap();
            assert!(granted.status.success());
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&granted.stdout).unwrap(),
                json!({"name":"KEY"})
            );
            let stale = fixture_command(&path)
                .args(["grant", "KEY", "--revision", "3"])
                .output()
                .await
                .unwrap();
            assert!(!stale.status.success());
            assert!(stale.stdout.is_empty());
            assert_eq!(stale.stderr, b"conflict\n");
            for args in [
                &[
                    "domains",
                    "KEY",
                    "--revision",
                    "4",
                    "--domain",
                    "api.example.com",
                    "--domain",
                    "b.example",
                    "--body",
                ][..],
                &["domains", "KEY", "--revision", "5"],
            ] {
                let output = fixture_command(&path).args(args).output().await.unwrap();
                assert!(output.status.success());
            }
            for command in ["list", "audit"] {
                let output = fixture_command(&path).arg(command).output().await.unwrap();
                assert!(output.status.success());
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
                    json!([])
                );
            }

            let denied = fixture_command(&path)
                .args([
                    "run",
                    "--secret",
                    "PROTECTED",
                    "--",
                    "sh",
                    "-c",
                    "echo executed",
                ])
                .output()
                .await
                .unwrap();
            assert!(!denied.status.success());
            assert!(denied.stdout.is_empty());
            assert_eq!(denied.stderr, b"forbidden\n");
            let ran = fixture_command(&path)
                .args([
                    "run",
                    "--secret",
                    "FIXTURE",
                    "--",
                    "sh",
                    "-c",
                    "test \"$FIXTURE\" = fixture-marker && test \"$1\" = literal && exit 42",
                    "test",
                    "literal",
                ])
                .output()
                .await
                .unwrap();
            assert_eq!(ran.status.code(), Some(42));
            assert!(ran.stdout.is_empty());
            assert!(ran.stderr.is_empty());
        };
        tokio::join!(fixture, cli);
    })
    .await
    .expect("CLI fixture deadline");
}

/// Reject an unsafe socket directory, mismatched UID and partial explicit configuration.
#[tokio::test]
async fn cli_refuses_untrusted_endpoint_configuration() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let (dir, path, listener) = fixture_socket();
    let assert_unavailable = |output: std::process::Output| {
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"unavailable\n");
    };
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o772)).unwrap();
    let unsafe_dir = fixture_command(&path).arg("list").output().await.unwrap();
    assert_unavailable(unsafe_dir);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let wrong_uid = rustix::process::geteuid().as_raw().wrapping_add(1);
    let wrong_peer = fixture_command(&path)
        .env("AGENT_SECRETS_SERVER_UID", wrong_uid.to_string())
        .arg("list")
        .output()
        .await
        .unwrap();
    assert_unavailable(wrong_peer);
    let partial = fixture_command(&path)
        .env_remove("AGENT_SECRETS_SERVER_UID")
        .arg("list")
        .output()
        .await
        .unwrap();
    assert_unavailable(partial);
    let bad_name = fixture_command(&path)
        .args(["revoke", "lowercase", "--revision", "1"])
        .output()
        .await
        .unwrap();
    assert!(!bad_name.status.success());
    assert!(bad_name.stdout.is_empty());
    assert_eq!(bad_name.stderr, b"invalid_request\n");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
}

/// Reject all requested loader and lookup names before connecting to fetch even a valid name.
#[tokio::test]
async fn cli_run_refuses_loader_and_path_secrets() {
    let (_dir, path, listener) = fixture_socket();
    tokio::time::timeout(Duration::from_secs(10), async {
        for forbidden in [
            "PATH",
            "LD_PRELOAD",
            "LD_CUSTOM",
            "HTTPS_PROXY",
            "WSS_PROXY",
            "NO_PROXY",
            "NODE_USE_ENV_PROXY",
            "NODE_EXTRA_CA_CERTS",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "GIT_SSL_CAINFO",
        ] {
            let output = fixture_command(&path)
                .args([
                    "run",
                    "--secret",
                    "KEY",
                    "--secret",
                    forbidden,
                    "--",
                    "sh",
                    "-c",
                    "echo executed",
                ])
                .output()
                .await
                .unwrap();
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert_eq!(output.stderr, b"invalid_request\n");
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    })
    .await
    .expect("reserved environment names must be rejected before connecting to the fixture");
}

/// A killed runner cannot clean up, but the kernel closes the connection that holds the
/// run, even while its child is still alive.
#[tokio::test]
async fn killed_runner_releases_its_run() {
    use serde_json::json;
    use tokio::io::AsyncReadExt as _;

    let (_dir, path, listener) = fixture_socket();
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut runner = fixture_command(&path)
            .args(["run", "--secret", "KEY", "--", "/bin/sh", "-c"])
            .arg("echo $$; exec /bin/sleep 30")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        let mut lease = BufReader::new(socket);
        let mut line = String::new();
        lease.read_line(&mut line).await.unwrap();
        let reply = json!({"ok":true,"data":{"run":"00","ca":"","keys":[
            {"name":"KEY","marker":"marker","domains":[]}
        ]}});
        let reply = format!("{reply}\n");
        lease.get_mut().write_all(reply.as_bytes()).await.unwrap();
        let mut output = BufReader::new(runner.stdout.take().unwrap());
        let mut child = String::new();
        output.read_line(&mut child).await.unwrap();
        let child = rustix::process::Pid::from_raw(child.trim().parse().unwrap()).unwrap();
        let open = tokio::time::timeout(Duration::from_millis(200), lease.read_u8()).await;
        assert!(open.is_err(), "the run ended early");

        runner.start_kill().unwrap();
        assert!(lease.read_u8().await.is_err());
        assert!(rustix::process::test_kill_process(child).is_ok());
        rustix::process::kill_process(child, rustix::process::Signal::KILL).unwrap();
    })
    .await
    .expect("killed runner deadline");
}

/// On a terminal, Ctrl-C belongs to the command: one that handles it keeps running, and
/// one that does not ends the run with the status of the signal.
#[tokio::test]
async fn terminal_interrupt_is_left_to_the_command() {
    use serde_json::json;

    let reply = json!({"ok":true,"data":{"run":"00","ca":"","keys":[
        {"name":"KEY","marker":"marker","domains":[]}
    ]}});
    // Some shells end `read` when a trapped signal arrives.
    let handles = "trap 'echo caught' INT; echo ready; \
        until [ \"$line\" = end ]; do read -r line && echo \"got $line\"; done; exit 7";
    let ordinary = "echo ready; exec sleep 30";
    for (command, status) in [(handles, 7), (ordinary, 130)] {
        let (_dir, path, listener) = fixture_socket();
        // `script` runs its command on a new pseudo-terminal and returns its status.
        let line = "exec \"$RUNNER\" run --secret KEY -- /bin/sh -c \"$COMMAND\"";
        let mut script = tokio::process::Command::new("script")
            .args(["-q", "-e", "-c", line, "/dev/null"])
            .env("SHELL", "/bin/sh")
            .env("RUNNER", binary())
            .env("COMMAND", command)
            .env("AGENT_SECRETS_SOCKET", &path)
            .env(
                "AGENT_SECRETS_SERVER_UID",
                rustix::process::geteuid().as_raw().to_string(),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(15), async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut lease = BufReader::new(socket);
            lease.read_line(&mut String::new()).await.unwrap();
            let reply = format!("{reply}\n");
            lease.get_mut().write_all(reply.as_bytes()).await.unwrap();

            let mut keys = script.stdin.take().unwrap();
            let mut screen = BufReader::new(script.stdout.take().unwrap()).lines();
            let mut wait_for = async |text: &str| {
                while !screen.next_line().await.unwrap().unwrap().contains(text) {}
            };
            wait_for("ready").await;
            keys.write_all(b"\x03").await.unwrap();
            if status == 7 {
                wait_for("caught").await;
                // Longer than the grace period after a forwarded signal.
                tokio::time::sleep(Duration::from_millis(1300)).await;
                keys.write_all(b"more\n").await.unwrap();
                wait_for("got more").await;
                keys.write_all(b"end\n").await.unwrap();
            }
            assert_eq!(script.wait().await.unwrap().code(), Some(status));
        })
        .await
        .expect("terminal deadline");
    }
}
