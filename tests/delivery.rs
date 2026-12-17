//! Consumer-owned delivery tests for the shared `agent-mcp-delivery` crate:
//! bundle verification, install, upgrade, rollback and the shipped self-installer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Explicit test failures"
)]
use agent_mcp_delivery::{InstallOptions, Manifest, install, package, use_version, verify};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The product's installation policy under test; mirrors `src/main.rs`.
fn options() -> InstallOptions<'static> {
    InstallOptions {
        product: "agent-test",
        target: "aarch64-apple-darwin",
        current_state_schema: 1,
        respect_executable_umask: false,
        recreate_missing_lock: false,
    }
}

/// Package a fixture executable; its bytes are not run.
fn fixture(root: &Path, version: &str, state_schema: u32) -> PathBuf {
    let binary = root.join(format!("source-{version}"));
    fs::write(&binary, b"fixture, not executable").unwrap();
    let bundle = root.join(format!("bundle-{version}"));
    package(
        &binary,
        &bundle,
        Manifest {
            schema_version: 1,
            profile: "single-binary-v1".into(),
            product: "agent-test".into(),
            version: version.into(),
            source_commit: "a".repeat(40),
            target: "aarch64-apple-darwin".into(),
            binary: "agent-test-aarch64-apple-darwin".into(),
            size: 1,
            sha256: "0".repeat(64),
            state_schema,
            run_id: None,
            run_attempt: None,
        },
        1,
    )
    .unwrap();
    bundle
}

/// Create the launcher directory the installer requires to exist.
fn bin_dir(root: &Path) -> PathBuf {
    let bin = root.join("bin");
    fs::create_dir(&bin).unwrap();
    bin
}

#[test]
fn verified_bundle() {
    let t = tempfile::tempdir().unwrap();
    assert_eq!(
        verify(&fixture(t.path(), "0.1.0", 0), 1).unwrap().version,
        "0.1.0"
    );
}

#[test]
fn tampered_binary_rejected() {
    let t = tempfile::tempdir().unwrap();
    let b = fixture(t.path(), "0.1.0", 0);
    fs::write(b.join("agent-test-aarch64-apple-darwin"), b"tampered").unwrap();
    assert!(verify(&b, 1).is_err());
}

#[test]
fn extra_file_rejected() {
    let t = tempfile::tempdir().unwrap();
    let b = fixture(t.path(), "0.1.0", 0);
    fs::write(b.join("extra"), b"x").unwrap();
    assert!(verify(&b, 1).is_err());
}

#[test]
fn traversal_rejected() {
    // Path components reach the installer only through validated manifests.
    for s in ["..", "../x", "/tmp/x", "x/y", "x\\y", ""] {
        let t = tempfile::tempdir().unwrap();
        let bin = bin_dir(t.path());
        assert!(use_version(t.path(), &bin, s, options()).is_err(), "{s:?}");
    }
}

#[cfg(unix)]
#[test]
fn binary_symlink_rejected() {
    let t = tempfile::tempdir().unwrap();
    let b = fixture(t.path(), "0.1.0", 0);
    let p = b.join("agent-test-aarch64-apple-darwin");
    fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink(t.path().join("source-0.1.0"), p).unwrap();
    assert!(verify(&b, 1).is_err());
}

#[cfg(unix)]
#[test]
fn install_noop_and_rollback() {
    let t = tempfile::tempdir().unwrap();
    let h = t.path().join("home");
    let bin = bin_dir(t.path());
    let a = fixture(t.path(), "0.1.0", 0);
    let b = fixture(t.path(), "0.2.0", 0);
    install(&a, &h, &bin, options()).unwrap();
    install(&a, &h, &bin, options()).unwrap();
    install(&b, &h, &bin, options()).unwrap();
    use_version(&h, &bin, "0.1.0", options()).unwrap();
    assert_eq!(
        fs::read_link(h.join("standalone/current")).unwrap(),
        PathBuf::from("releases/0.1.0")
    );
}

#[cfg(unix)]
#[test]
fn stateful_upgrade_and_rollback_keep_owner_state_intact() {
    let t = tempfile::tempdir().unwrap();
    let h = t.path().join("home");
    // The owner's pre-existing local state, outside `standalone/`. The home is
    // a private 0700 directory whatever the process umask, as the previous
    // installer always left it; a broader mode is refused by the shared crate.
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&h)
            .unwrap();
        fs::set_permissions(&h, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::create_dir_all(h.join("state/v1")).unwrap();
    fs::write(h.join("config.toml"), b"[storage]\nroot = \"/tmp/wt\"\n").unwrap();
    fs::write(h.join("state/v1/registry.json"), b"{\"entries\":[]}\n").unwrap();
    let (config, registry) = (
        fs::read(h.join("config.toml")).unwrap(),
        fs::read(h.join("state/v1/registry.json")).unwrap(),
    );
    let bin = bin_dir(t.path());
    install(&fixture(t.path(), "0.1.0", 1), &h, &bin, options()).unwrap();
    install(&fixture(t.path(), "0.2.0", 1), &h, &bin, options()).unwrap();
    use_version(&h, &bin, "0.1.0", options()).unwrap();
    assert_eq!(
        fs::read_link(h.join("standalone/current")).unwrap(),
        PathBuf::from("releases/0.1.0")
    );
    assert_eq!(fs::read(h.join("config.toml")).unwrap(), config);
    assert_eq!(
        fs::read(h.join("state/v1/registry.json")).unwrap(),
        registry
    );
}

#[cfg(unix)]
#[test]
fn older_state_schema_cannot_run_over_newer_state() {
    let t = tempfile::tempdir().unwrap();
    let h = t.path().join("home");
    let bin = bin_dir(t.path());
    install(&fixture(t.path(), "0.1.0", 1), &h, &bin, options()).unwrap();
    assert!(install(&fixture(t.path(), "0.2.0", 0), &h, &bin, options()).is_err());
    assert!(use_version(&h, &bin, "0.2.0", options()).is_err());
    assert_eq!(
        fs::read_link(h.join("standalone/current")).unwrap(),
        PathBuf::from("releases/0.1.0")
    );
}

#[cfg(unix)]
#[test]
fn unmanaged_launcher_preserved() {
    let t = tempfile::tempdir().unwrap();
    let b = fixture(t.path(), "0.1.0", 0);
    let bin = bin_dir(t.path());
    fs::write(bin.join("agent-test"), b"mine").unwrap();
    assert!(install(&b, &t.path().join("home"), &bin, options()).is_err());
    assert_eq!(fs::read(bin.join("agent-test")).unwrap(), b"mine");
}

/// A layout written by the previous private installer keeps upgrading and
/// rolling back: its 0644 `install.lock` and leftover staging directory are
/// accepted without any recovery step.
#[cfg(unix)]
#[test]
fn legacy_layout_keeps_upgrading_and_rolling_back() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let h = t.path().join("home");
    let bin = bin_dir(t.path());
    install(&fixture(t.path(), "0.1.0", 1), &h, &bin, options()).unwrap();
    let base = h.join("standalone");
    fs::set_permissions(base.join("install.lock"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::create_dir(base.join(".install-99999")).unwrap();

    install(&fixture(t.path(), "0.2.0", 1), &h, &bin, options()).unwrap();
    use_version(&h, &bin, "0.1.0", options()).unwrap();
    assert_eq!(
        fs::read_link(base.join("current")).unwrap(),
        PathBuf::from("releases/0.1.0")
    );
    assert_eq!(
        fs::metadata(base.join("install.lock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644,
        "an existing lock inode and mode are left in place"
    );
}

/// A bundle for another product or target is refused before activation.
#[cfg(unix)]
#[test]
fn foreign_product_or_target_refused() {
    let t = tempfile::tempdir().unwrap();
    let h = t.path().join("home");
    let bin = bin_dir(t.path());
    let b = fixture(t.path(), "0.1.0", 0);
    for (product, target) in [
        ("agent-test", "x86_64-unknown-linux-gnu"),
        ("agent-other", "aarch64-apple-darwin"),
    ] {
        assert!(
            install(
                &b,
                &h,
                &bin,
                InstallOptions {
                    product,
                    target,
                    ..options()
                }
            )
            .is_err()
        );
    }
    assert!(!h.join("standalone").exists());
}

/// Missing lock and `current` are refused by default, never recreated.
#[cfg(unix)]
#[test]
fn missing_lock_or_current_refused_without_recovery() {
    let t = tempfile::tempdir().unwrap();
    let h = t.path().join("home");
    let bin = bin_dir(t.path());
    let b = fixture(t.path(), "0.2.0", 0);
    install(&fixture(t.path(), "0.1.0", 0), &h, &bin, options()).unwrap();
    let base = h.join("standalone");
    fs::remove_file(base.join("install.lock")).unwrap();
    assert!(install(&b, &h, &bin, options()).is_err());
    assert!(use_version(&h, &bin, "0.1.0", options()).is_err());

    let t2 = tempfile::tempdir_in(t.path()).unwrap();
    let h2 = t2.path().join("home");
    let bin2 = bin_dir(t2.path());
    install(&fixture(t2.path(), "0.1.0", 0), &h2, &bin2, options()).unwrap();
    fs::remove_file(h2.join("standalone/current")).unwrap();
    assert!(install(&fixture(t2.path(), "0.2.0", 0), &h2, &bin2, options()).is_err());
    assert!(use_version(&h2, &bin2, "0.1.0", options()).is_err());
}

/// Resolve an explicitly supplied shipped binary or the Cargo-built product.
fn binary() -> PathBuf {
    std::env::var_os("MCP_TEST_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_agent-secrets")))
}

/// The target triple the product binary was built for (`rustc -vV` host).
fn host_target() -> String {
    let output = Command::new("rustc").arg("-vV").output().unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("host triple")
        .to_owned()
}

/// The shipped executable installs, upgrades and rolls back itself through its
/// launcher, refusing a bundle built for another target.
#[cfg(unix)]
#[test]
fn binary_self_install_upgrade_and_rollback() {
    let product = env!("CARGO_PKG_NAME");
    let t = tempfile::tempdir().unwrap();
    let bin = bin_dir(t.path());
    let home = t.path().join("home");
    let target = host_target();
    // Package the shipped executable under a version and target.
    let bundle = |version: &str, target: &str| {
        let directory = t.path().join(format!("bundle-{version}-{target}"));
        package(
            &binary(),
            &directory,
            Manifest {
                schema_version: 1,
                profile: "single-binary-v1".into(),
                product: product.into(),
                version: version.into(),
                source_commit: "a".repeat(40),
                target: target.into(),
                binary: format!("{product}-{target}"),
                size: 1,
                sha256: "0".repeat(64),
                state_schema: 0,
                run_id: None,
                run_attempt: None,
            },
            1,
        )
        .unwrap();
        directory
    };
    // Run the shipped installer; `version` selects a rollback instead.
    let run = |directory: Option<&Path>, version: Option<&str>| {
        let mut command = Command::new(binary());
        match version {
            None => {
                command
                    .args(["self-install", "--bundle"])
                    .arg(directory.unwrap());
            }
            Some(version) => {
                command.args(["releases", "use", version]);
            }
        }
        command
            .args(["--home"])
            .arg(&home)
            .args(["--bin-dir"])
            .arg(&bin);
        command.output().unwrap()
    };
    let launcher_version = || {
        let output = Command::new(bin.join(product))
            .arg("--version")
            .output()
            .unwrap();
        assert!(output.status.success(), "launcher run");
        String::from_utf8(output.stdout).unwrap()
    };

    let first = bundle("0.1.0", &target);
    assert!(run(Some(&first), None).status.success());
    assert_eq!(
        launcher_version(),
        format!("{product} {}\n", env!("CARGO_PKG_VERSION"))
    );
    let second = bundle("0.2.0", &target);
    assert!(run(Some(&second), None).status.success());
    let other = if target == "aarch64-apple-darwin" {
        "x86_64-unknown-linux-gnu"
    } else {
        "aarch64-apple-darwin"
    };
    let foreign = bundle("0.3.0", other);
    assert!(!run(Some(&foreign), None).status.success());
    assert!(!home.join("standalone/releases/0.3.0").exists());
    assert!(run(None, Some("0.1.0")).status.success());
    assert_eq!(
        fs::read_link(home.join("standalone/current")).unwrap(),
        PathBuf::from("releases/0.1.0")
    );
    assert_eq!(
        launcher_version(),
        format!("{product} {}\n", env!("CARGO_PKG_VERSION"))
    );
}
