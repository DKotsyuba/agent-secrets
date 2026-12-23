//! Rust-only product automation; no implicit remote writes or runtime interpreter.
//! Workspace discovery, helper commands, managed-tree checks, test scratch and release
//! text helpers come from the shared `agent-mcp-xtask` crate.
#![allow(clippy::print_stdout, reason = "Developer CLI, not MCP")]
mod release;
mod upgrade;

use agent_mcp_delivery::Manifest;
use agent_mcp_xtask::{
    Project as SharedProject, Result, TestScratch, capture, check_destination, files, helper,
    integration_tests_included, run, text, tool_name_valid,
};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

/// The product's current on-disk state schema (`state/v1`), passed to release
/// tooling as the ceiling. Keep it in lockstep with the store layout and the
/// product binary's installer constant in `src/main.rs`.
const CURRENT_STATE_SCHEMA: u32 = 1;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Task,
}
#[derive(Subcommand)]
enum Task {
    /// Network preparation without changing Cargo.lock.
    Prepare,
    /// Check the canonical source without formatting or updating snapshots.
    Check,
    /// Check declarative Rust family invariants.
    Standard {
        #[command(subcommand)]
        command: Standard,
    },
    /// Verify or explicitly update the real tool-discovery snapshot.
    Contract {
        #[command(subcommand)]
        command: Contract,
    },
    /// Add a typed, registered, non-executing tool skeleton and fixture.
    AddTool {
        name: String,
        #[arg(long, default_value = "read")]
        effect: String,
        #[arg(long, default_value = "entity")]
        response: String,
        #[arg(long)]
        idempotent: bool,
    },
    /// Focused tests: protocol, presentation or delivery.
    Test { suite: String },
    /// Build a new immutable single-binary directory, or verify an existing one.
    Package {
        #[command(subcommand)]
        command: Option<PackageCommand>,
    },
    /// Version preparation, authenticated publishing or release observation.
    Release {
        #[command(subcommand)]
        command: release::Release,
    },
    /// Read-only three-way template update plan.
    Template {
        #[command(subcommand)]
        command: upgrade::Template,
    },
}
#[derive(Subcommand)]
enum Standard {
    Check,
}
#[derive(Subcommand)]
enum Contract {
    Check,
    Update,
}
#[derive(Subcommand)]
enum PackageCommand {
    Verify { directory: PathBuf },
}

/// Product-specific gates and packaging around the shared workspace discovery.
/// Identity, target directory and gate flags are the shared `Project` fields.
struct Project(SharedProject);

impl std::ops::Deref for Project {
    type Target = SharedProject;
    fn deref(&self) -> &SharedProject {
        &self.0
    }
}

impl Project {
    /// Read product manifests and locked Cargo metadata without changing the lockfile.
    /// Reuse that metadata for output paths and feature gates; propagate I/O, parsing,
    /// missing identity and helper errors before running the requested command.
    fn load() -> Result<Self> {
        Ok(Self(SharedProject::load(Path::new(env!(
            "CARGO_MANIFEST_DIR"
        )))?))
    }
    fn build(&self, release: bool) -> Result<()> {
        let mut args = vec![
            "build",
            "--frozen",
            "--package",
            &self.name,
            "--bin",
            &self.name,
        ];
        if release {
            args.push("--release");
        }
        run(&self.root, "cargo", &args)
    }
    fn catalog(&self) -> Result<Value> {
        self.build(false)?;
        let binary = self.binary(false);
        Ok(serde_json::from_slice(&capture(
            &self.root,
            binary.to_str().ok_or("non-UTF8 binary path")?,
            &["contract", "export"],
            10,
        )?)?)
    }
    fn contract(&self, update: bool) -> Result<()> {
        let catalog = self.catalog()?;
        let path = self.root.join("schemas/tools.json");
        check_destination(&self.root, Path::new("schemas/tools.json"))?;
        if update {
            fs::write(
                path,
                format!("{}\n", serde_json::to_string_pretty(&catalog)?),
            )?;
        } else {
            let snapshot: Value = serde_json::from_slice(&fs::read(path)?)?;
            if catalog != snapshot {
                return Err("contract drift: review cargo xtask contract update".into());
            }
        }
        Ok(())
    }
    fn standard(&self) -> Result<()> {
        let w = &self.manifest["workspace"];
        if w["resolver"].as_str() != Some("3")
            || w["package"]["edition"].as_str() != Some("2024")
            || self.manifest["package"]["publish"].as_bool() != Some(false)
            || self.manifest["lints"]["workspace"].as_bool() != Some(true)
        {
            return Err("Rust workspace invariant failed".into());
        }
        if self.family["product"].as_str() != Some(self.name.as_str())
            || self.family["standard_version"].as_str() != Some("1.0.0-rc.2")
            || self.family["response_profile"].as_str() != Some("rust-minijinja-v1")
        {
            return Err("family identity/standard mismatch".into());
        }
        let toolchain: toml::Value =
            toml::from_str(&fs::read_to_string(self.root.join("rust-toolchain.toml"))?)?;
        if toolchain["toolchain"]["channel"].as_str() != w["package"]["rust-version"].as_str() {
            return Err("candidate compiler baseline mismatch".into());
        }
        for file in [
            "Cargo.lock",
            "AGENTS.md",
            "SECURITY.md",
            "CHANGELOG.md",
            "deny.toml",
            "schemas/tools.json",
            "docs/MCP_RESPONSE_STANDARD.md",
        ] {
            if !self.root.join(file).is_file() {
                return Err(format!("required file absent: {file}").into());
            }
        }
        for directory in ["src", "xtask", "crates"] {
            for path in files(&self.root.join(directory))?.keys() {
                if matches!(
                    path.extension().and_then(|s| s.to_str()),
                    Some("py" | "js" | "ts" | "rb")
                ) {
                    return Err("non-Rust tooling source".into());
                }
            }
        }
        integration_tests_included(&self.root)?;
        if self.root.join(".git").exists() {
            run(&self.root, "sh", &["xtask/check-bridge-only.sh"])?;
        }
        println!("standard: structural checks passed (not a semantic or security certificate)");
        Ok(())
    }
    /// Run structural, formatting, Clippy, test, rustdoc and catalog gates in order.
    /// Always check all features; also check defaults unless metadata proves every
    /// workspace member has no features. Doctests need a library target. Stop on
    /// the first failed gate without fixing it.
    fn check(&self) -> Result<()> {
        self.standard()?;
        run(&self.root, "cargo", &["fmt", "--all", "--check"])?;
        for args in [
            vec![
                "clippy",
                "--frozen",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
            vec![
                "clippy",
                "--frozen",
                "--workspace",
                "--all-targets",
                "--all-features",
                "--",
                "-D",
                "warnings",
            ],
        ] {
            if self.has_features || args.contains(&"--all-features") {
                run(&self.root, "cargo", &args)?;
            }
        }
        // nextest runs each test in its own process; doctests need cargo's runner.
        let scratch = TestScratch::create();
        for args in [
            vec![
                "nextest",
                "run",
                "--frozen",
                "--workspace",
                "--no-fail-fast",
            ],
            vec![
                "nextest",
                "run",
                "--frozen",
                "--workspace",
                "--all-features",
                "--no-fail-fast",
            ],
            vec!["test", "--frozen", "--workspace", "--doc", "--no-fail-fast"],
            vec![
                "test",
                "--frozen",
                "--workspace",
                "--all-features",
                "--doc",
                "--no-fail-fast",
            ],
        ] {
            if (self.has_features || args.contains(&"--all-features"))
                && (self.has_doctests || !args.contains(&"--doc"))
            {
                scratch.cargo(&self.root, &args)?;
            }
        }
        if !helper(&self.root, "cargo")
            .args([
                "doc",
                "--frozen",
                "--workspace",
                "--all-features",
                "--no-deps",
            ])
            .env("RUSTDOCFLAGS", "-D warnings")
            .status()?
            .success()
        {
            return Err("rustdoc failed".into());
        }
        self.contract(false)
    }
    fn add_tool(&self, name: &str, effect: &str, response: &str, idempotent: bool) -> Result<()> {
        if !tool_name_valid(name) {
            return Err("invalid tool name".into());
        }
        if !["read", "write", "external-write"].contains(&effect)
            || !["entity", "page", "ack"].contains(&response)
        {
            return Err("unsupported tool effect/response profile".into());
        }
        check_destination(&self.root, Path::new("src/tools/mod.rs"))?;
        let registry_path = self.root.join("src/tools/mod.rs");
        let mut registry = fs::read_to_string(&registry_path)?;
        if self
            .catalog()?
            .as_array()
            .ok_or("catalog not array")?
            .iter()
            .any(|t| t["name"] == name)
        {
            return Err("tool already exists".into());
        }
        let source = include_str!("../templates/tool.rs.txt")
            .replace("@@TOOL@@", name)
            .replace("@@EFFECT@@", effect)
            .replace(
                "@@READ_ONLY@@",
                if effect == "read" { "true" } else { "false" },
            )
            .replace(
                "@@DESTRUCTIVE@@",
                if effect == "read" { "false" } else { "true" },
            )
            .replace("@@IDEMPOTENT@@", if idempotent { "true" } else { "false" })
            .replace(
                "@@OPEN_WORLD@@",
                if effect == "external-write" {
                    "true"
                } else {
                    "false"
                },
            );
        // Prefix Rust module names, so an MCP name such as `match` is not a Rust keyword.
        let module = format!("tool_{name}");
        let edits = [
            (
                "// xtask:modules",
                format!("#[path = \"{name}.rs\"]\nmod {module};"),
            ),
            ("// xtask:definitions", format!("{module}::definition(),")),
            (
                "// xtask:templates",
                format!("(\"{name}\", {module}::TEMPLATE),"),
            ),
            (
                "// xtask:readiness",
                format!("(\"{name}\", {module}::IMPLEMENTED),"),
            ),
            (
                "// xtask:routes",
                format!("\"{name}\" => Some({module}::call(args, _templates).await),"),
            ),
        ];
        for (marker, line) in edits {
            if registry.matches(marker).count() != 1 {
                return Err("registry marker missing or duplicated".into());
            }
            registry = registry.replace(marker, &format!("{line}\n        {marker}"));
        }
        let additions = [
            (format!("src/tools/{name}.rs"), source),
            (
                format!("assets/mcp/tools/{name}.txt.j2"),
                "ERROR {{ code }}: {{ message }}\n".to_owned(),
            ),
            (
                format!("tests/fixtures/{name}.txt"),
                format!(
                    "ERROR not_implemented: {name} has no implementation. No effect was performed.\n"
                ),
            ),
            (
                format!("docs/tools/{name}.md"),
                format!(
                    "# {name}\n\nEffect: {effect}. Intended response: {response}.\n\nStatus: not implemented. Define arguments, DTO, outcome, view and recovery policy before setting IMPLEMENTED=true. No effects or success are fabricated by this skeleton.\n"
                ),
            ),
        ];
        for (path, _) in &additions {
            check_destination(&self.root, Path::new(path))?;
            if fs::symlink_metadata(self.root.join(path)).is_ok() {
                return Err("generated path already exists".into());
            }
        }
        for (path, contents) in additions {
            let path = self.root.join(path);
            fs::create_dir_all(path.parent().ok_or("missing parent")?)?;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?;
            std::io::Write::write_all(&mut file, contents.as_bytes())?;
        }
        fs::write(registry_path, registry)?;
        run(&self.root, "cargo", &["fmt", "--all"])?;
        self.contract(true)?;
        run(
            &self.root,
            "cargo",
            &["test", "--frozen", "--package", &self.name],
        )?;
        println!(
            "tool generated and registered; release remains blocked until IMPLEMENTED and its evidence are reviewed"
        );
        Ok(())
    }
    pub(crate) fn package(&self) -> Result<PathBuf> {
        self.standard()?;
        if !text(&self.root, "git", &["status", "--porcelain"])?.is_empty() {
            return Err("commit product changes before packaging".into());
        }
        let commit = text(&self.root, "git", &["rev-parse", "HEAD"])?;
        let target = text(&self.root, "rustc", &["-vV"])?
            .lines()
            .find_map(|s| s.strip_prefix("host: "))
            .ok_or("host target missing")?
            .to_owned();
        let state_schema = match self.family["profiles"]["state"].as_str() {
            Some("local") => CURRENT_STATE_SCHEMA,
            Some("none") => 0,
            other => {
                return Err(format!("unsupported state profile for packaging: {other:?}").into());
            }
        };
        self.build(true)?;
        let output = self
            .root
            .join("dist")
            .join(format!("{}-{}-{}", self.name, self.version, target));
        fs::create_dir_all(output.parent().ok_or("package parent absent")?)?;
        let manifest = Manifest {
            schema_version: 1,
            profile: "single-binary-v1".into(),
            product: self.name.clone(),
            version: self.version.clone(),
            source_commit: commit,
            target: target.clone(),
            binary: format!("{}-{target}", self.name),
            size: 1,
            sha256: "0".repeat(64),
            state_schema,
            run_id: std::env::var("GITHUB_RUN_ID")
                .ok()
                .and_then(|s| s.parse().ok()),
            run_attempt: std::env::var("GITHUB_RUN_ATTEMPT")
                .ok()
                .and_then(|s| s.parse().ok()),
        };
        agent_mcp_delivery::package(&self.binary(true), &output, manifest, CURRENT_STATE_SCHEMA)?;
        println!("{}", output.display());
        Ok(output)
    }
}
fn main_result() -> Result<()> {
    let command = Cli::parse().command;
    let project = Project::load()?;
    match command {
        Task::Prepare => run(&project.root, "cargo", &["fetch", "--locked"]),
        Task::Check => project.check(),
        Task::Standard {
            command: Standard::Check,
        } => project.standard(),
        Task::Contract { command } => project.contract(matches!(command, Contract::Update)),
        Task::AddTool {
            name,
            effect,
            response,
            idempotent,
        } => project.add_tool(&name, &effect, &response, idempotent),
        Task::Test { suite } => match suite.as_str() {
            "presentation" => run(
                &project.root,
                "cargo",
                &["test", "--frozen", "-p", "agent-mcp-presentation"],
            ),
            "delivery" => run(
                &project.root,
                "cargo",
                &[
                    "test",
                    "--frozen",
                    "-p",
                    &project.name,
                    "--test",
                    "it",
                    "delivery::",
                ],
            ),
            "protocol" => run(
                &project.root,
                "cargo",
                &[
                    "test",
                    "--frozen",
                    "-p",
                    &project.name,
                    "--test",
                    "it",
                    "protocol::",
                ],
            ),
            _ => Err("unknown test suite".into()),
        },
        Task::Package { command: None } => project.package().map(|_| ()),
        Task::Package {
            command: Some(PackageCommand::Verify { directory }),
        } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&agent_mcp_delivery::verify(
                    &directory,
                    CURRENT_STATE_SCHEMA
                )?)?
            );
            Ok(())
        }
        Task::Release { command } => release::execute(&project, command),
        Task::Template { command } => upgrade::execute(&project, command),
    }
}
fn main() -> ExitCode {
    match main_result() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}
