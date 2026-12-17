//! Agent Secrets CLI and MCP entry points for the local vault service.
mod client;
mod daemon;
mod proxy;
mod response;
mod run_output;
mod tools;
mod vault;
use agent_mcp_delivery::{InstallOptions, install, use_version};
use agent_mcp_presentation::Renderer;
use clap::{Parser, Subcommand, ValueEnum};
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler, ServiceExt, model::*, service::RequestContext,
};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Read, Write},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};
use zeroize::Zeroizing;

/// Private catalog cache lifetime in milliseconds for modern MCP requests.
const TOOLS_LIST_TTL_MS: u64 = 60_000;

/// The product's current on-disk state schema (`state/v1`). The installer
/// accepts no release above it; keep it in lockstep with the store layout and
/// with the release tooling's ceiling in `xtask/src/main.rs`.
const CURRENT_STATE_SCHEMA: u32 = 1;

/// The Rust target triple of this executable, when installation supports it.
/// A bundle for another target is refused before anything is staged.
fn installation_target() -> agent_mcp_delivery::Result<&'static str> {
    if cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu"
    )) {
        Ok("x86_64-unknown-linux-gnu")
    } else {
        Err("this build has no supported installation target".into())
    }
}

/// Installation policy of this product: exact 0755 executables, and no
/// automatic recovery of a missing installation lock in an existing layout.
fn install_options() -> agent_mcp_delivery::Result<InstallOptions<'static>> {
    Ok(InstallOptions {
        product: env!("CARGO_PKG_NAME"),
        target: installation_target()?,
        current_state_schema: CURRENT_STATE_SCHEMA,
        respect_executable_umask: false,
        recreate_missing_lock: false,
    })
}

#[derive(Parser)]
#[command(version, about = "Local Agent Secrets service and clients")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}
/// Local service, interactive owner commands and constrained agent clients.
#[derive(Subcommand)]
enum Commands {
    /// Serve the vault under its dedicated Unix account.
    Serve {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
        /// Supply the existing master key for legacy storage. Omit for new passkey setup.
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        owner_uid: u32,
    },
    /// Show a one-use code on the owner's terminal for passkey setup in Hub.
    Init,
    /// List metadata visible to the calling Unix account.
    List,
    /// Read the owner-only audit log.
    Audit,
    /// Create a secret using a value read from piped stdin.
    Put {
        #[arg(value_parser = parse_name)]
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        mode: SecretMode,
        #[arg(long, required_if_eq("mode", "protected"))]
        url: Option<String>,
        #[arg(long, required_if_eq("mode", "protected"))]
        method: Option<HttpMethod>,
        #[arg(long = "uid")]
        uids: Vec<u32>,
        #[arg(long)]
        expires_at: Option<u64>,
    },
    /// Replace a secret value read from piped stdin at a known revision.
    Rotate {
        #[arg(value_parser = parse_name)]
        name: String,
        #[arg(long, value_parser = clap::value_parser!(u64).range(..=9_007_199_254_740_991))]
        revision: u64,
    },
    /// Revoke a secret at a known revision.
    Revoke {
        #[arg(value_parser = parse_name)]
        name: String,
        #[arg(long, value_parser = clap::value_parser!(u64).range(..=9_007_199_254_740_991))]
        revision: u64,
    },
    /// Replace the allowed Unix UIDs at a known revision. Omit UIDs to clear grants.
    Grant {
        #[arg(value_parser = parse_name)]
        name: String,
        #[arg(long, value_parser = clap::value_parser!(u64).range(..=9_007_199_254_740_991))]
        revision: u64,
        #[arg(long = "uid")]
        uids: Vec<u32>,
    },
    /// Forward a protected request with optional JSON piped to stdin.
    Request {
        #[arg(value_parser = parse_name)]
        name: String,
    },
    /// Run with trusted secrets in the child environment and mask matching output.
    Run {
        #[arg(long = "secret", required = true, value_parser = parse_name)]
        secrets: Vec<String>,
        #[arg(last = true, required = true, value_name = "COMMAND ARGS")]
        command: Vec<OsString>,
    },
    /// Run the local HTTP adapter for one protected secret.
    Proxy {
        #[arg(value_parser = parse_name)]
        name: String,
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
    /// Run the protocol-only stdio endpoint.
    Mcp,
    /// Check local resources, without credentials, network or mutation.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Export the actual registry or inspect unimplemented tool stubs.
    Contract {
        #[command(subcommand)]
        command: ContractCommand,
    },
    /// Install a verified single-binary bundle. Does not restart services.
    SelfInstall {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        home: PathBuf,
        #[arg(long)]
        bin_dir: PathBuf,
    },
    /// Select a retained compatible installation.
    Releases {
        #[command(subcommand)]
        command: ReleaseCommand,
    },
}
/// Product modes serialized with the wire's lowercase spelling.
#[derive(Clone, ValueEnum, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum SecretMode {
    Trusted,
    Protected,
}

/// Allowed protected endpoint methods, using the same spelling on CLI and wire.
#[derive(Clone, ValueEnum, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum HttpMethod {
    #[value(name = "GET")]
    Get,
    #[value(name = "POST")]
    Post,
}

/// Validate IDs before a service call or child process can be started.
fn parse_name(input: &str) -> Result<String, &'static str> {
    client::valid_name(input)
        .then(|| input.to_owned())
        .ok_or("expected an uppercase secret name of 1–64 ASCII characters")
}
#[derive(Subcommand)]
enum ContractCommand {
    Export,
    Readiness,
}
#[derive(Subcommand)]
enum ReleaseCommand {
    Use {
        version: String,
        #[arg(long)]
        home: PathBuf,
        #[arg(long)]
        bin_dir: PathBuf,
    },
}
#[derive(Clone)]
struct Handler {
    identity: Arc<Renderer>,
    templates: Arc<response::Templates>,
    catalog: Vec<Tool>,
}
impl Handler {
    /// Build the closed templates and static discovery catalog before serving requests.
    fn new() -> Result<Self, &'static str> {
        let identity = Renderer::new().map_err(|_| "presentation_setup_failed")?;
        let templates = response::Templates::new(&tools::templates())?;
        let catalog = serde_json::from_value(serde_json::Value::Array(tools::definitions()))
            .map_err(|_| "catalog_invalid")?;
        Ok(Self {
            identity: Arc::new(identity),
            templates: Arc::new(templates),
            catalog,
        })
    }
}
impl ServerHandler for Handler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")))
            .with_instructions("Use list_secrets to find protected secret names granted to this Unix account. Each name has a fixed destination and method.")
    }
    /// Return the static catalog; modern requests cache it privately for 60 seconds.
    /// Pagination is unused; legacy sessions retain their original wire fields.
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let mut result = ListToolsResult::with_all_items(self.catalog.clone());
        if context
            .protocol_version()
            .is_some_and(|version| version.as_str() >= ProtocolVersion::V_2026_07_28.as_str())
        {
            result = result
                .with_ttl_ms(TOOLS_LIST_TTL_MS)
                .with_cache_scope(CacheScope::Private);
        }
        Ok(result)
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let args = serde_json::Value::Object(request.arguments.unwrap_or_default());
        let reply = tools::call(&request.name, args, &self.identity, &self.templates)
            .await
            .ok_or_else(|| McpError::new(ErrorCode::METHOD_NOT_FOUND, "Unknown tool", None))?;
        Ok(reply.into())
    }
}
/// Write an explicit CLI result outside the MCP protocol entry point.
fn print_json(value: impl serde::Serialize) -> ExitCode {
    let result = serde_json::to_string_pretty(&value)
        .map_err(|_| "unavailable")
        .and_then(|text| writeln!(io::stdout().lock(), "{text}").map_err(|_| "unavailable"));
    finish_cli(result)
}

/// Report a fixed error to stderr and translate the local command result to an exit code.
fn finish_cli(result: Result<(), &'static str>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("{code}");
            ExitCode::FAILURE
        }
    }
}

/// Issue only with terminal stderr and show only a validated, grouped code.
/// A failed exchange can still replace an earlier code, so never retry here.
async fn init() -> Result<(), &'static str> {
    if !io::stderr().is_terminal() {
        return Err("Run agent-secrets init in an interactive terminal with the service running.");
    }
    let mut reply = client::call(json!({"op":"vault_init"})).await.map_err(|code| match code {
        "conflict" => "Passkey access is already configured. Open Secrets in Hub to unlock.",
        "forbidden" => "Run agent-secrets init as the configured owner.",
        _ => "Agent Secrets is unavailable. Check that the service is installed and running, and verify the socket and server UID.",
    })?;
    let Some(Value::String(code)) = reply.get_mut("code").map(Value::take) else {
        return Err("Invalid setup reply.");
    };
    let code = Zeroizing::new(code);
    if !vault::valid_code(&code)
        || reply["expires_in"] != 600
        || reply.as_object().is_none_or(|fields| fields.len() != 2)
    {
        return Err("Invalid setup reply.");
    }
    let mut terminal = io::stderr().lock();
    if !terminal.is_terminal() {
        return Err("Run agent-secrets init in an interactive terminal.");
    }
    writeln!(
        terminal,
        "Open Secrets in Hub and enter this one-use code within 10 minutes:\n{}-{}-{}-{}\nSave the recovery secret and register your passkey.",
        &code[..4], &code[4..8], &code[8..12], &code[12..],
    ).map_err(|_| "Could not display the setup code. Run agent-secrets init again.")
}

/// Read limited noninteractive input and clear its buffer on drop.
/// A terminal is accepted as empty input only when no body is required.
fn read_stdin(limit: usize, allow_terminal: bool) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let input = io::stdin();
    let mut buffer = Zeroizing::new(Vec::with_capacity((limit + 1).min(client::MAX_VALUE + 3)));
    if input.is_terminal() {
        return if allow_terminal {
            Ok(buffer)
        } else {
            Err("invalid_request")
        };
    }
    input
        .lock()
        .take((limit + 1) as u64)
        .read_to_end(&mut buffer)
        .map_err(|_| "invalid_request")?;
    if buffer.len() > limit {
        return Err("invalid_request");
    }
    Ok(buffer)
}

/// Read a UTF-8 secret from stdin, dropping at most one final LF or CRLF.
fn read_secret() -> Result<String, &'static str> {
    let input = read_stdin(client::MAX_VALUE + 2, false)?;
    let value = std::str::from_utf8(&input).map_err(|_| "invalid_request")?;
    let value = value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(value);
    if !client::valid_value(value) {
        return Err("invalid_request");
    }
    Ok(value.to_owned())
}

/// Read one JSON request body, interpreting empty stdin as JSON null.
fn read_body() -> Result<Value, &'static str> {
    let input = read_stdin(client::MAX_FRAME, true)?;
    if input.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&input).map_err(|_| "invalid_request")
}

/// Execute a CLI service operation and print its data-only success response.
async fn service_cli(req: Result<Value, &'static str>) -> ExitCode {
    let result = match req {
        Ok(req) => client::call(req).await,
        Err(code) => Err(code),
    };
    match result {
        Ok(data) => print_json(data),
        Err(code) => finish_cli(Err(code)),
    }
}

/// Fetch trusted values for a single child and supervise its masked output.
/// Reject names that can reach the loader or change command lookup before fetching any values.
async fn run_trusted(names: Vec<String>, argv: Vec<OsString>) -> Result<ExitCode, &'static str> {
    let (program, args) = argv.split_first().ok_or("invalid_request")?;
    if names
        .iter()
        .any(|name| name == "PATH" || name.starts_with("LD_"))
    {
        return Err("invalid_request");
    }
    let mut secrets = Vec::with_capacity(names.len());
    for name in names {
        let mut data = client::call(json!({"op":"env", "name":name})).await?;
        let Some(Value::String(value)) = data.as_object_mut().and_then(|obj| obj.remove("value"))
        else {
            return Err("unavailable");
        };
        let value = Zeroizing::new(value);
        if !client::valid_value(&value) {
            return Err("unavailable");
        }
        secrets.push((name, value));
    }
    let mut command = tokio::process::Command::new(program);
    command.args(args);
    run_output::run(command, &secrets)
        .await
        .map_err(|_| "unavailable")
}
/// Release qualification recorded in the embedded family manifest, so
/// `doctor` and `get_status` report the same value the release tooling reads.
/// An unreadable manifest fails closed to `not_verified`.
fn qualification() -> &'static str {
    static QUALIFICATION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    QUALIFICATION.get_or_init(|| {
        toml::from_str::<toml::Value>(include_str!("../family.toml"))
            .ok()
            .and_then(|family| {
                family
                    .get("qualification")
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "not_verified".to_owned())
    })
}

/// Dispatch from the caller's CLI into the requested product role.
#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            return finish_cli(error.print().map_err(|_| "unavailable"));
        }
        Err(_) => return finish_cli(Err("invalid_request")),
    };
    match cli.command {
        Commands::Serve {
            socket,
            state_dir,
            key_file,
            owner_uid,
        } => finish_cli(daemon::serve(&socket, &state_dir, key_file.as_deref(), owner_uid).await),
        Commands::Init => finish_cli(init().await),
        Commands::List => service_cli(Ok(json!({"op":"list"}))).await,
        Commands::Audit => service_cli(Ok(json!({"op":"audit"}))).await,
        Commands::Put {
            name,
            description,
            project,
            mode,
            url,
            method,
            uids,
            expires_at,
        } => service_cli(read_secret().map(|value| {
            let mut req = json!({
                "op":"put", "name":name, "description":description, "project":project, "mode":mode,
                "url":url, "method":method, "uids":uids, "expires_at":expires_at
            });
            req["value"] = Value::String(value);
            req
        }))
        .await,
        Commands::Rotate { name, revision } => {
            service_cli(read_secret().map(|value| {
                let mut req = json!({"op":"rotate", "name":name, "revision":revision});
                req["value"] = Value::String(value);
                req
            }))
            .await
        }
        Commands::Revoke { name, revision } => {
            service_cli(Ok(json!({"op":"revoke", "name":name, "revision":revision}))).await
        }
        Commands::Grant {
            name,
            revision,
            uids,
        } => {
            service_cli(Ok(
                json!({"op":"grant", "name":name, "revision":revision, "uids":uids}),
            ))
            .await
        }
        Commands::Request { name } => {
            service_cli(read_body().map(|body| json!({"op":"request", "name":name, "body":body})))
                .await
        }
        Commands::Run { secrets, command } => match run_trusted(secrets, command).await {
            Ok(code) => code,
            Err(code) => {
                let _ = writeln!(io::stderr(), "{code}");
                ExitCode::FAILURE
            }
        },
        Commands::Proxy { name, port } => finish_cli(proxy::listen(&name, port).await),
        Commands::SelfInstall {
            bundle,
            home,
            bin_dir,
        } => {
            match install_options().and_then(|options| install(&bundle, &home, &bin_dir, options)) {
                Ok(m) => print_json(m),
                Err(e) => {
                    eprintln!("install: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Releases {
            command:
                ReleaseCommand::Use {
                    version,
                    home,
                    bin_dir,
                },
        } => match install_options()
            .and_then(|options| use_version(&home, &bin_dir, &version, options))
        {
            Ok(m) => print_json(m),
            Err(e) => {
                eprintln!("activate: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::Doctor { json: _ } => {
            let ready = Handler::new().is_ok();
            let output = print_json(
                serde_json::json!({"product":env!("CARGO_PKG_NAME"),"version":env!("CARGO_PKG_VERSION"),
                "local_ready":ready,"release_qualification":qualification(),"incomplete_tools":tools::incomplete()}),
            );
            if ready { output } else { ExitCode::from(2) }
        }
        Commands::Contract {
            command: ContractCommand::Export,
        } => match Handler::new() {
            Ok(h) => print_json(h.catalog),
            Err(e) => {
                eprintln!("contract: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::Contract {
            command: ContractCommand::Readiness,
        } => print_json(tools::incomplete()),
        Commands::Mcp => {
            let h = match Handler::new() {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("startup: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match h.serve(rmcp::transport::stdio()).await {
                Ok(service) => match service.waiting().await {
                    Ok(_) => ExitCode::SUCCESS,
                    Err(_) => ExitCode::FAILURE,
                },
                // Stateless 2026-07-28 clients never send `initialize`; EOF before it is a clean close.
                Err(rmcp::service::ServerInitializeError::ConnectionClosed(_)) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!("MCP transport failed");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
