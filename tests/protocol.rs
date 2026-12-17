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
        let expected: serde_json::Value =
            serde_json::from_str(include_str!("../schemas/tools.json")).unwrap();
        assert_eq!(serde_json::to_value(&listed.tools).unwrap(), expected);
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

/// Require a nonempty live catalog identical to the reviewed snapshot.
fn assert_catalog(result: &serde_json::Value) {
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("../schemas/tools.json")).unwrap();
    assert!(!result["tools"].as_array().unwrap().is_empty());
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
    let dir = match std::env::var_os("AGENT_RUN_TEST_SOCKET_TMP") {
        Some(path) => tempfile::Builder::new().prefix("s").tempdir_in(path),
        None => tempfile::Builder::new().prefix("s").tempdir(),
    }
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

/// Exercise pagination, scoped protected forwarding and capability denial over MCP.
#[tokio::test]
async fn mcp_service_tools() {
    use serde_json::json;

    let (_dir, path, listener) = fixture_socket();
    let rows = (0..18)
        .rev()
        .map(|n| {
            json!({
                "name": format!("KEY_{n:02}"), "description":"Untrusted\nlabel",
                "project":null,"mode":"protected","url":"https://example.invalid/path",
                "method":"POST","uids":[],"expires_at":(n == 17).then_some(0),"revision":1
            })
        })
        .collect::<Vec<_>>();
    tokio::time::timeout(Duration::from_secs(10), async {
        let fixture = serve_fixture(
            listener,
            vec![
                (json!({"op":"list"}), json!({"ok":true,"data":rows})),
                (json!({"op":"list"}), json!({"ok":true,"data":rows})),
                (
                    json!({"op":"request","name":"KEY_01","body":{"input":3}}),
                    json!({"ok":true,"data":{"status":201,"body":{"result":"accepted"}}}),
                ),
                (
                    json!({"op":"request","name":"KEY_01","body":null}),
                    json!({"ok":true,"data":{"status":202,"body":"x".repeat(5000)}}),
                ),
                (
                    json!({"op":"request","name":"KEY_01","body":null}),
                    json!({"ok":false,"error":"upstream"}),
                ),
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
                page.contains("KEY_00 | protected POST | \"Untrusted\\nlabel\""),
                "{page}"
            );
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
            assert!(page.contains("KEY_17 | protected POST | expires_at=0"));
            assert!(!page.contains("KEY_15"));
            assert!(!page.contains("Next page"));
            for tool in ["env", "grant", "rotate", "put", "revoke", "audit"] {
                assert!(
                    client
                        .call_tool(CallToolRequestParams::new(tool))
                        .await
                        .is_err()
                );
            }
            let forged = client
                .call_tool(
                    CallToolRequestParams::new("secret_http_request").with_arguments(
                        json!({"name":"KEY_01","url":"https://example.invalid"})
                            .as_object()
                            .unwrap()
                            .clone(),
                    ),
                )
                .await
                .unwrap();
            assert_eq!(serde_json::to_value(forged).unwrap()["isError"], true);

            for (args, is_error, text) in [
                (
                    json!({"name":"KEY_01","body":{"input":3}}),
                    false,
                    "HTTP_RESPONSE KEY_01 201\nJSON body: {\"result\":\"accepted\"}",
                ),
                (
                    json!({"name":"KEY_01"}),
                    false,
                    "HTTP_RESPONSE KEY_01 202\nJSON body omitted",
                ),
                (
                    json!({"name":"KEY_01"}),
                    true,
                    "OUTCOME_UNKNOWN upstream KEY_01",
                ),
            ] {
                let call = CallToolRequestParams::new("secret_http_request")
                    .with_arguments(args.as_object().unwrap().clone());
                let result = serde_json::to_value(client.call_tool(call).await.unwrap()).unwrap();
                assert_eq!(result["isError"], is_error);
                assert!(
                    result["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .contains(text),
                    "{result}"
                );
            }
            client.cancel().await.unwrap();
        };
        tokio::join!(fixture, rpc);
    })
    .await
    .expect("MCP fixture deadline");
}

/// Verify the grant wire shape, bare CLI data and fixed errors including protected value refusal.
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
                (json!({"op":"list"}), json!({"ok":true,"data":[]})),
                (json!({"op":"audit"}), json!({"ok":true,"data":[]})),
                (
                    json!({"op":"env","name":"PROTECTED"}),
                    json!({"ok":false,"error":"forbidden"}),
                ),
                (
                    json!({"op":"env","name":"FIXTURE"}),
                    json!({"ok":true,"data":{"value":"fixture-value"}}),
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
                    "test \"$FIXTURE\" = fixture-value && test \"$1\" = literal && exit 42",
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
        for forbidden in ["PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_CUSTOM"] {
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
