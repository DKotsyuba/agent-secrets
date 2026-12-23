# Delivery and development

## Platform support

Linux x86-64 (`x86_64-unknown-linux-gnu`) is the only supported target. It is qualified on Ubuntu 24.04. `install.sh` also recognizes macOS arm64, as in the other family products, but no macOS binary is published.

## Install

`install.sh` downloads one release, verifies its checksums and installs the binary for the current user. It accepts `--version`, `--repo`, `--home` and `--bin-dir`. Versions are kept side by side under the product home, and `agent-secrets` in the bin directory is a small launcher that starts the selected one.

The systemd unit runs `/usr/local/bin/agent-secrets`. An administrator copies the verified binary there. Copy the binary itself, not the launcher, which depends on files in your home directory:

```sh
version=0.2.1
sudo install -o root -g root -m 0755 \
  "$HOME/.agent-secrets/standalone/releases/$version/agent-secrets-x86_64-unknown-linux-gnu" \
  /usr/local/bin/agent-secrets
```

Continue with [service setup](operations.md#service-setup). Before replacing the binary of a running service, [back up the vault](operations.md#backup-and-restore) and read the [changelog](../CHANGELOG.md). An older version may not load newer vault state. A passkey vault starts locked after every restart.

## Development

The pinned toolchain is in `rust-toolchain.toml`. The full gate also needs `cargo-nextest`.

```sh
cargo fetch --locked
cargo nextest run -p agent-secrets --offline --locked
cargo xtask check
```

Socket tests need a short path whose ancestors other users cannot write. If the default fails, set `AGENT_RUN_TEST_SOCKET_TMP` to such a directory and use `umask 022`.

## Package

Commit first, then build and verify a local bundle:

```sh
cargo xtask package
cargo xtask package verify dist/agent-secrets-<version>-x86_64-unknown-linux-gnu
```

## CI and releases

CI runs the full gate and the dependency policy on Ubuntu 24.04. Pushes to `main` also build and verify a package.

`cargo xtask release prepare VERSION --apply` updates the version files. After the change is merged, an annotated `vVERSION` tag starts the release workflow. It repeats the gate, builds the payload once, tests those exact bytes and publishes them with checksums. Published tags and assets are never replaced.
