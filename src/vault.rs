//! Service-owned, authenticated storage. Only the daemon supplies caller identity.
//! Each data operation opens the current snapshot under the lifetime lock. Plaintext
//! entries are dropped after the operation, including on a failed replacement.

mod control;
mod envelope;

use crate::SecretMode;
use control::{Mode, Pairing};
pub(crate) use control::{hub_request, valid_code, valid_hex};
use envelope::Key;
use rustix::fs::{self, AtFlags, CWD, OFlags, ResolveFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Write},
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use zeroize::{Zeroize, Zeroizing};

const DATA: &str = "vault.bin";
const LOCK: &str = "vault.lock";
const FORMAT: &[u8] = b"agent-secrets/v1";
const MAX_REVISION: u64 = (1 << 53) - 1;
/// Bounds the administrative and the use log separately.
const MAX_AUDIT: usize = 1000;
/// Seconds within which identical use records become one.
const COLLAPSE: u64 = 300;
const MAX_DOMAINS: usize = 32;
const MAX_ENTRIES_BYTES: usize = 8 * 1024 * 1024;
// Separate space for both bounded logs, the envelope, nonce and authentication tag.
const MAX_FILE: usize = MAX_ENTRIES_BYTES + 1024 * 1024;
const INVALID: &str = "invalid_request";
const UNAVAILABLE: &str = "unavailable";
const FORBIDDEN: &str = "forbidden";

/// Converts all local failures to one wire code without exposing paths or input.
fn unavailable<T>(_: T) -> &'static str {
    UNAVAILABLE
}

/// Reads a required field. Nullable fields still have to appear in the object.
fn field<'a, T: Deserialize<'a>>(req: &'a Value, key: &str) -> Result<T, &'static str> {
    T::deserialize(req.get(key).ok_or(INVALID)?).map_err(|_| INVALID)
}

/// Returns whole Unix seconds or refuses access if the clock is before the epoch.
fn now() -> Result<u64, &'static str> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(unavailable)?
        .as_secs())
}

/// Checks the exact identifier alphabet used for storage and audit names.
fn valid_name(name: &str) -> bool {
    name.len() <= 64
        && name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Validate a new trusted value before it enters the snapshot.
fn credential(req: &Value) -> Result<&str, &'static str> {
    let value: &str = field(req, "value")?;
    if !(1..=8192).contains(&value.len()) || value.contains(char::is_control) {
        return Err(INVALID);
    }
    Ok(value)
}

/// Accepts only an explicit array of at most 64 unsigned kernel UIDs.
fn grants(req: &Value) -> Result<Vec<u32>, &'static str> {
    let values = req.get("uids").and_then(Value::as_array).ok_or(INVALID)?;
    if values.len() > 64 {
        return Err(INVALID);
    }
    field(req, "uids")
}

/// Accept an exact lowercase DNS name with at least one dot. A final label that
/// starts with a letter excludes every numeric spelling of an IPv4 address.
pub(crate) fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain
            .rsplit_once('.')
            .is_some_and(|(_, last)| last.starts_with(|c: char| c.is_ascii_lowercase()))
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Accept an exact host name, or `*.` before one that has at least one dot itself.
/// The star stands for exactly one label, as in certificates.
fn valid_rule(rule: &str) -> bool {
    rule.len() <= 253 && valid_domain(rule.strip_prefix("*.").unwrap_or(rule))
}

/// Whether a list of allowed hosts covers an exact host name.
pub(crate) fn allows(rules: &[String], host: &str) -> bool {
    let parent = host.split_once('.').map(|(_, parent)| parent);
    valid_domain(host)
        && rules
            .iter()
            .any(|rule| rule == host || rule.strip_prefix("*.").is_some_and(|p| Some(p) == parent))
}

/// Accept a bounded list of unique allowed hosts. An empty list permits no use.
pub(crate) fn valid_domains(domains: &[String]) -> bool {
    domains.len() <= MAX_DOMAINS
        && domains
            .iter()
            .enumerate()
            .all(|(i, domain)| valid_rule(domain) && !domains[..i].contains(domain))
}

/// Read the complete destination policy without normalizing any host name.
pub(crate) fn destinations(req: &Value) -> Result<(Vec<String>, bool), &'static str> {
    let domains: Vec<String> = field(req, "domains")?;
    if !valid_domains(&domains) {
        return Err(INVALID);
    }
    Ok((domains, field(req, "body")?))
}

/// Require a literal trusted mode and the normalized null endpoint placeholders.
pub(crate) fn trusted_put(req: &Value) -> bool {
    req["mode"] == "trusted"
        && req.get("url") == Some(&Value::Null)
        && req.get("method") == Some(&Value::Null)
}

/// Stored metadata retains the original mode and any legacy endpoint across rewrites.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    name: String,
    description: String,
    project: Option<String>,
    mode: SecretMode,
    url: Option<String>,
    method: Option<String>,
    uids: Vec<u32>,
    expires_at: Option<u64>,
    revision: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    domains: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    body: bool,
}

impl Metadata {
    /// Only trusted, endpoint-free records may be created.
    fn from_put(req: &Value, name: &str, revision: u64) -> Result<Self, &'static str> {
        if !trusted_put(req) {
            return Err(INVALID);
        }
        let (domains, body) = destinations(req)?;
        let meta = Self {
            name: name.to_owned(),
            description: field(req, "description")?,
            project: field(req, "project")?,
            mode: SecretMode::Trusted,
            url: None,
            method: None,
            uids: grants(req)?,
            expires_at: field(req, "expires_at")?,
            revision,
            domains,
            body,
        };
        if meta.description.len() > 512
            || meta.project.as_ref().is_some_and(|p| {
                !(1..=64).contains(&p.len())
                    || !p
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
        {
            return Err(INVALID);
        }
        Ok(meta)
    }

    /// Keep the list wire shape without disclosing an old endpoint or changing stored data.
    fn listed(&self) -> Value {
        json!({
            "name": self.name, "description": self.description, "project": self.project,
            "mode": self.mode, "url": null, "method": null, "uids": self.uids,
            "expires_at": self.expires_at, "revision": self.revision,
            "domains": self.domains, "body": self.body
        })
    }

    /// Expiration is inclusive, in Unix seconds.
    fn expired(&self, at: u64) -> bool {
        self.expires_at.is_some_and(|expiry| at >= expiry)
    }
}

/// Private snapshot record. Only metadata can cross the list boundary.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    metadata: Metadata,
    value: String,
}

impl Drop for Entry {
    /// Clear the owned value on removal and at the end of each operation.
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// Audit fields are independent of request and response payloads. Only the use
/// log fills the optional fields, which older records lack.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    at: u64,
    uid: u32,
    op: String,
    name: Option<String>,
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    count: Option<u64>,
}

impl Audit {
    /// The outcome for one key of a request that went through the proxy.
    fn proxied(at: u64, uid: u32, name: &str, domain: &str, reason: Option<&str>) -> Self {
        Self {
            at,
            uid,
            op: "use".to_owned(),
            name: Some(name.to_owned()),
            ok: reason.is_none(),
            domain: Some(domain.to_owned()),
            reason: reason.map(str::to_owned),
            count: None,
        }
    }

    /// Everything except the time and count, which a repeated use updates.
    fn identity(&self) -> impl PartialEq {
        (
            self.uid,
            &self.op,
            &self.name,
            self.ok,
            &self.domain,
            &self.reason,
        )
    }
}

/// The current state of one key of an open run, for use inside the process only.
pub(crate) struct RunKey {
    /// The stored value of a trusted key, whether or not the peer may still use it.
    pub(crate) value: Option<Zeroizing<String>>,
    /// Empty if the peer may not use the key now.
    pub(crate) domains: Vec<String>,
    pub(crate) body: bool,
}

/// The recorded reason one key stopped an outgoing request.
#[derive(Debug, PartialEq)]
pub(crate) struct Refusal {
    pub(crate) name: String,
    pub(crate) reason: &'static str,
}

/// The high-water mark survives deletion of the last entry.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    revision: u64,
    entries: Vec<Entry>,
    /// Operations with owner authority, plus everything recorded before `uses`.
    audit: VecDeque<Audit>,
    /// Key use and refused calls by peers without owner authority.
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    uses: VecDeque<Audit>,
}

/// The value, the grant list and the destination policy are replaced independently.
enum Change<'a> {
    Rotate(&'a str),
    Grant(Vec<u32>),
    Domains(Vec<String>, bool),
    Revoke,
}

impl State {
    /// Keep only validated names and domains. A name absent from the vault is
    /// recorded only for a successful operation, such as a revoke.
    fn sanitize(&self, event: &mut Audit) {
        if event.name.as_ref().is_some_and(|name| {
            !valid_name(name)
                || (!event.ok && !self.entries.iter().any(|e| e.metadata.name == *name))
        }) {
            event.name = None;
        }
        if event.domain.as_ref().is_some_and(|d| !valid_domain(d)) {
            event.domain = None;
        }
    }

    /// Record an operation that ran with owner authority.
    fn record_admin(&mut self, mut event: Audit) {
        self.sanitize(&mut event);
        self.audit.push_front(event);
        self.audit.truncate(MAX_AUDIT);
    }

    /// Record a use or a refused call in its own log, so that no peer can displace
    /// administration. An identical record from the last minutes moves to the front
    /// and counts the repetition, so that alternating keys cannot flush the log.
    fn record_use(&mut self, mut event: Audit) {
        self.sanitize(&mut event);
        let repeated = self
            .uses
            .iter()
            .take_while(|last| event.at.saturating_sub(last.at) <= COLLAPSE)
            .position(|last| last.identity() == event.identity());
        let count = repeated
            .and_then(|index| self.uses.remove(index))
            .and_then(|last| last.count)
            .unwrap_or(0);
        event.count = Some(count.saturating_add(1));
        self.uses.push_front(event);
        self.uses.truncate(MAX_AUDIT);
    }

    /// Merge both logs, newest first.
    fn audit_rows(&self) -> Result<Value, &'static str> {
        let mut rows: Vec<_> = self.uses.iter().chain(&self.audit).collect();
        rows.sort_by_key(|event| std::cmp::Reverse(event.at));
        serde_json::to_value(rows).map_err(unavailable)
    }

    /// Release only live trusted entries to the owner or a granted peer.
    fn access(&self, uid: u32, owner: bool, name: &str, at: u64) -> Result<&Entry, &'static str> {
        if !valid_name(name) {
            return Err(INVALID);
        }
        let entry = self
            .entries
            .iter()
            .find(|e| e.metadata.name == name)
            .ok_or(if owner { "not_found" } else { FORBIDDEN })?;
        if entry.metadata.mode != SecretMode::Trusted
            || (!owner && !entry.metadata.uids.contains(&uid))
        {
            return Err(FORBIDDEN);
        }
        if entry.metadata.expired(at) {
            return Err("expired");
        }
        Ok(entry)
    }

    /// Apply an owner mutation to a candidate snapshot. Legacy protected names
    /// remain reserved until an explicit, revision-checked revoke.
    fn mutate(&mut self, op: &str, name: &str, req: &Value) -> Result<Value, &'static str> {
        let index = self.entries.iter().position(|e| e.metadata.name == name);
        let next = self.revision.checked_add(1).filter(|n| *n <= MAX_REVISION);
        if op == "put" {
            let revision = next.ok_or(UNAVAILABLE)?;
            let metadata = Metadata::from_put(req, name, revision)?;
            let value = credential(req)?;
            if index.is_some() {
                return Err("conflict");
            }
            self.entries.push(Entry {
                metadata,
                value: value.to_owned(),
            });
            self.revision = revision;
        } else {
            let revision: u64 = field(req, "revision")?;
            if !(1..=MAX_REVISION).contains(&revision) {
                return Err(INVALID);
            }
            let index = index.ok_or("not_found")?;
            let entry = &mut self.entries[index];
            if entry.metadata.mode != SecretMode::Trusted && op != "revoke" {
                return Err(FORBIDDEN);
            }
            let change = match op {
                "rotate" => Change::Rotate(credential(req)?),
                "grant" => Change::Grant(grants(req)?),
                "domains" => {
                    let (domains, body) = destinations(req)?;
                    Change::Domains(domains, body)
                }
                "revoke" => Change::Revoke,
                _ => return Err(INVALID),
            };
            if entry.metadata.revision != revision {
                return Err("conflict");
            }
            match change {
                Change::Rotate(value) => {
                    self.revision = next.ok_or(UNAVAILABLE)?;
                    entry.value.zeroize();
                    entry.value.push_str(value);
                }
                Change::Grant(uids) => {
                    self.revision = next.ok_or(UNAVAILABLE)?;
                    entry.metadata.uids = uids;
                }
                Change::Domains(domains, body) => {
                    self.revision = next.ok_or(UNAVAILABLE)?;
                    entry.metadata.domains = domains;
                    entry.metadata.body = body;
                }
                Change::Revoke => {
                    self.entries.remove(index);
                    return Ok(json!({"name": name}));
                }
            }
            entry.metadata.revision = self.revision;
        }
        Ok(json!({"name": name}))
    }

    /// Keep a full owner list within the wire budget even as revisions grow.
    fn fits(&self) -> Result<bool, &'static str> {
        let metadata: Vec<_> = self.entries.iter().map(|e| e.metadata.listed()).collect();
        let reserve = 16 * metadata.len();
        Ok(
            serde_json::to_vec(&metadata).map_err(unavailable)?.len() + reserve + 32 <= 1024 * 1024
                && Zeroizing::new(serde_json::to_vec(&self.entries).map_err(unavailable)?).len()
                    + reserve
                    <= MAX_ENTRIES_BYTES,
        )
    }
}

/// Open without following any symlink, including in the configured path.
/// Nonblocking open keeps a substituted FIFO from hanging startup.
fn open_path(dir: impl AsFd, path: &Path, flags: OFlags) -> io::Result<File> {
    let mode = if flags.contains(OFlags::CREATE) {
        fs::Mode::RUSR | fs::Mode::WUSR
    } else {
        fs::Mode::empty()
    };
    Ok(fs::openat2(
        dir,
        path,
        flags | OFlags::CLOEXEC | OFlags::NONBLOCK,
        mode,
        ResolveFlags::NO_SYMLINKS,
    )?
    .into())
}

/// Open an existing private file without following symlinks.
fn private_file(dir: impl AsFd, path: &Path, flags: OFlags) -> io::Result<File> {
    let file = open_path(dir, path, flags)?;
    check_private(&file)?;
    Ok(file)
}

/// Check the opened inode, including ownership, permissions and alias count.
fn check_private(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
        || meta.nlink() != 1
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// Check that a name still refers to the pinned inode without following links.
fn same_file(dir: &File, path: &Path, file: &File) -> io::Result<bool> {
    let current = fs::statat(dir, path, AtFlags::SYMLINK_NOFOLLOW)?;
    let created = file.metadata()?;
    Ok(current.st_dev == created.dev() && current.st_ino == created.ino())
}

/// Remove only a file we created, under the exclusive directory lock.
fn discard(dir: &File, path: &Path, file: &File) -> io::Result<()> {
    if same_file(dir, path, file)? {
        fs::unlinkat(dir, path, AtFlags::empty())?;
        dir.sync_all()?;
    }
    Ok(())
}

/// Pin a service-owned 0700 directory, creating only the final component.
fn directory(path: &Path) -> io::Result<File> {
    let flags = OFlags::DIRECTORY | OFlags::RDONLY;
    let dir = match open_path(CWD, path, flags) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let parent = open_path(CWD, parent, flags)?;
            let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
            fs::mkdirat(&parent, name, fs::Mode::RWXU)?;
            parent.sync_all()?;
            open_path(&parent, Path::new(name), flags)?
        }
        result => result?,
    };
    let meta = dir.metadata()?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(dir)
}

/// Read the legacy secret only for an unversioned file or first initialization.
fn legacy_key(path: &Path) -> Result<Key, &'static str> {
    let mut file = private_file(CWD, path, OFlags::RDONLY).map_err(unavailable)?;
    let mut raw = Zeroizing::new([0u8; 32]);
    if file.metadata().map_err(unavailable)?.len() != 32 {
        return Err(UNAVAILABLE);
    }
    file.read_exact(&mut *raw).map_err(unavailable)?;
    Ok(raw)
}

/// A keyless first start requires a completely empty pinned directory. Even an
/// orphaned temporary file could indicate an interrupted write or lost vault.
fn require_empty(dir: &File) -> Result<(), &'static str> {
    for entry in fs::Dir::read_from(dir).map_err(unavailable)? {
        if !matches!(
            entry.map_err(unavailable)?.file_name().to_bytes(),
            b"." | b".."
        ) {
            return Err(UNAVAILABLE);
        }
    }
    Ok(())
}

/// Require an empty 0600 marker so the service can reopen it read-write after restart.
fn lock_file(lock: &File) -> io::Result<()> {
    check_private(lock)?;
    fs2::FileExt::try_lock_exclusive(lock)?;
    let meta = lock.metadata()?;
    if meta.mode() & 0o7777 != 0o600 || meta.len() != 0 {
        return Err(io::Error::other(UNAVAILABLE));
    }
    Ok(())
}

/// Durably mark a synced first snapshot before publishing it. Roll back only
/// our own marker when the staged inode proves the rename did not commit.
fn publish_first(dir: &File, path: &Path, staged: &File) -> io::Result<File> {
    let marker = Path::new(LOCK);
    let lock = open_path(dir, marker, OFlags::RDWR | OFlags::CREATE | OFlags::EXCL)?;
    let publish = || -> io::Result<()> {
        lock_file(&lock)?;
        lock.sync_all()?;
        dir.sync_all()?;
        fs::renameat_with(dir, path, dir, DATA, fs::RenameFlags::NOREPLACE)?;
        Ok(())
    };
    if let Err(error) = publish() {
        if same_file(dir, path, staged)? {
            discard(dir, marker, &lock)?;
        }
        return Err(error);
    }
    Ok(lock)
}

/// Exclusive owner of the directory and, once initialized, the persistent lock.
pub(crate) struct Vault {
    dir: File,
    lock: Option<File>,
    mode: Mode,
    pairing: Option<Pairing>,
    locks: watch::Sender<()>,
}

impl Vault {
    /// Lock the directory even before the first setup, leaving it empty across
    /// restarts. A supplied legacy key is required for v1 and ignored for v2.
    pub(crate) fn open(state_dir: &Path, key_file: Option<&Path>) -> Result<Self, &'static str> {
        let dir = directory(state_dir).map_err(unavailable)?;
        fs2::FileExt::try_lock_exclusive(&dir).map_err(unavailable)?;
        let mut vault = Self {
            dir,
            lock: None,
            mode: Mode::Uninitialized,
            pairing: None,
            locks: watch::Sender::new(()),
        };
        match fs::statat(&vault.dir, DATA, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => {
                if let Some(path) = key_file {
                    vault.commit(Mode::Legacy(legacy_key(path)?), &State::default())?;
                } else {
                    require_empty(&vault.dir)?;
                }
            }
            Ok(_) => {
                let lock =
                    open_path(&vault.dir, Path::new(LOCK), OFlags::RDWR).map_err(unavailable)?;
                lock_file(&lock).map_err(unavailable)?;
                vault.lock = Some(lock);
                let mut bytes = vault.read()?;
                vault.mode = if bytes.starts_with(b"agent-secrets/") {
                    envelope::Slots::parse(&bytes)?;
                    Mode::Locked
                } else {
                    let key = legacy_key(key_file.ok_or(UNAVAILABLE)?)?;
                    envelope::decrypt(&key, &[], &mut bytes)?;
                    Mode::Legacy(key)
                };
            }
            Err(_) => return Err(UNAVAILABLE),
        }
        Ok(vault)
    }

    /// Bound reads even if an opened file grows concurrently.
    fn read_file(file: File) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(MAX_FILE as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(unavailable)?;
        if bytes.len() > MAX_FILE {
            return Err(UNAVAILABLE);
        }
        Ok(bytes)
    }

    /// Recheck owner, permissions and link count on every read.
    fn read(&self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        Self::read_file(
            private_file(&self.dir, Path::new(DATA), OFlags::RDONLY).map_err(unavailable)?,
        )
    }

    /// Refuse locked operations and authenticate the current snapshot before use.
    fn load(&self) -> Result<State, &'static str> {
        let (key, header) = self.mode.encryption()?;
        envelope::decrypt(key, &header, &mut self.read()?)
    }

    /// Seal and durably replace a snapshot under the current key.
    fn save(&mut self, state: &State) -> Result<(), &'static str> {
        Self::replace(&self.dir, &mut self.lock, &self.mode, state).map_err(unavailable)?;
        self.dir.sync_all().map_err(unavailable)
    }

    /// The rename commits the change. Retire old proofs immediately, even
    /// if the subsequent directory sync reports uncertain crash durability.
    fn commit(&mut self, mode: Mode, state: &State) -> Result<(), &'static str> {
        if matches!(self.mode, Mode::Uninitialized) && matches!(mode, Mode::Open { .. }) {
            require_empty(&self.dir)?;
        }
        Self::replace(&self.dir, &mut self.lock, &mode, state).map_err(unavailable)?;
        self.mode = mode;
        self.pairing = None;
        self.dir.sync_all().map_err(unavailable)
    }

    /// Stage and sync ciphertext before acquiring the first marker or replacing
    /// a snapshot. The caller must sync the directory after a successful rename.
    fn replace(dir: &File, lock: &mut Option<File>, mode: &Mode, state: &State) -> io::Result<()> {
        let (key, header) = mode.encryption().map_err(io::Error::other)?;
        let (nonce, ciphertext) =
            envelope::encrypt(key, &header, state).map_err(io::Error::other)?;
        if header.len() + nonce.len() + ciphertext.len() > MAX_FILE {
            return Err(io::Error::other(UNAVAILABLE));
        }
        let temp = format!(".vault-{nonce:02x?}");
        let path = Path::new(&temp);
        let mut file = open_path(dir, path, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
        let mut write = || -> io::Result<()> {
            check_private(&file)?;
            file.write_all(&header)?;
            file.write_all(&nonce)?;
            file.write_all(&ciphertext)?;
            file.sync_all()?;
            if let Some(marker) = lock {
                // Refuse to commit a snapshot that could not be reopened after
                // marker loss, substitution or damage, including during migration.
                if !same_file(dir, Path::new(LOCK), marker)? {
                    return Err(io::Error::other(UNAVAILABLE));
                }
                lock_file(marker)?;
                fs::renameat(dir, path, dir, DATA)?;
            } else {
                *lock = Some(publish_first(dir, path, &file)?);
            }
            Ok(())
        };
        if let Err(e) = write() {
            discard(dir, path, &file)?;
            return Err(e);
        }
        Ok(())
    }

    /// Handle one wire request from a kernel-authenticated peer. The owner UID alone
    /// administers keys only in legacy mode. In every other mode that authority
    /// needs a session through the `hub` wrapper.
    pub(crate) fn apply(
        &mut self,
        uid: u32,
        owner: bool,
        req: &Value,
    ) -> Result<Value, &'static str> {
        let op: &str = field(req, "op")?;
        if op == "hub" || op.starts_with("vault_") {
            if !owner {
                return Err(FORBIDDEN);
            }
            return if op == "hub" {
                self.hub(uid, req)
            } else {
                self.control(op, req)
            };
        }
        let owner = self.raw_owner(owner);
        self.operate(uid, owner, op, req)
    }

    /// Whether the owner UID has authority over keys without a session.
    fn raw_owner(&self, owner: bool) -> bool {
        owner && matches!(self.mode, Mode::Legacy(_))
    }

    /// Run a data operation with settled authority and persist everything except
    /// successful reads before releasing the result.
    fn operate(
        &mut self,
        uid: u32,
        owner: bool,
        op: &str,
        req: &Value,
    ) -> Result<Value, &'static str> {
        let fields = match op {
            "list" | "audit" => 1,
            "revoke" => 3,
            "rotate" | "grant" => 4,
            "domains" => 5,
            "put" => 12,
            _ => return Err(INVALID),
        };
        let mut state = self.load()?;
        let at = now()?;
        let name = req.get("name").and_then(Value::as_str).unwrap_or_default();
        let mut result = if req.as_object().is_none_or(|o| o.len() != fields)
            || (fields > 1 && !valid_name(name))
        {
            Err(INVALID)
        } else {
            match op {
                "list" => Ok(Value::Array(
                    state
                        .entries
                        .iter()
                        .map(|e| &e.metadata)
                        .filter(|m| {
                            owner
                                || (m.mode == SecretMode::Trusted
                                    && m.uids.contains(&uid)
                                    && !m.expired(at))
                        })
                        .map(Metadata::listed)
                        .collect(),
                )),
                _ if !owner => Err(FORBIDDEN),
                "audit" => state.audit_rows(),
                _ => state.mutate(op, name, req),
            }
        };
        if result.is_ok() && matches!(op, "list" | "audit") {
            return result;
        }
        if result.is_ok()
            && matches!(op, "put" | "rotate" | "grant" | "domains")
            && !state.fits()?
        {
            state = self.load()?;
            result = Err(UNAVAILABLE);
        }
        let hidden = matches!(result, Err(INVALID)) || !owner;
        let mut event = Audit {
            at,
            uid,
            op: op.to_owned(),
            name: (!hidden).then(|| name.to_owned()),
            ok: result.is_ok(),
            ..Audit::default()
        };
        if owner {
            state.record_admin(event);
        } else {
            event.reason = result.as_ref().err().map(|&code| code.to_owned());
            state.record_use(event);
        }
        self.save(&state)?;
        result
    }

    /// Decide one outgoing request to `domain` as a whole. Each key is a name and
    /// whether its value goes into the body. `build` receives the values in the same
    /// order and can still refuse, for example because a value does not fit. Its
    /// result is returned only after every use is durable. One refusal releases
    /// nothing, and only that refusal is recorded. An outer error, as for a locked
    /// vault or a failed write, means there is no decision and nothing may be sent.
    pub(crate) fn release<T>(
        &mut self,
        uid: u32,
        owner: bool,
        domain: &str,
        keys: &[(&str, bool)],
        build: impl FnOnce(Vec<Zeroizing<String>>) -> Result<T, Refusal>,
    ) -> Result<Result<T, Refusal>, &'static str> {
        let owner = self.raw_owner(owner);
        let mut state = self.load()?;
        let at = now()?;
        let values: Result<Vec<_>, _> = keys
            .iter()
            .map(|&(name, in_body)| {
                state
                    .access(uid, owner, name, at)
                    .and_then(|entry| {
                        if !allows(&entry.metadata.domains, domain) {
                            Err("domain_not_allowed")
                        } else if in_body && !entry.metadata.body {
                            Err("body_not_allowed")
                        } else {
                            Ok(Zeroizing::new(entry.value.clone()))
                        }
                    })
                    .map_err(|reason| Refusal {
                        name: name.to_owned(),
                        reason,
                    })
            })
            .collect();
        let decision = values.and_then(build);
        match &decision {
            Ok(_) => {
                for (name, _) in keys {
                    state.record_use(Audit::proxied(at, uid, name, domain, None));
                }
            }
            Err(Refusal { name, reason }) => {
                state.record_use(Audit::proxied(at, uid, name, domain, Some(reason)));
            }
        }
        self.save(&state)?;
        Ok(decision)
    }

    /// Record a refusal that the proxy decided itself, after a request had started.
    pub(crate) fn refuse(
        &mut self,
        uid: u32,
        domain: &str,
        refusal: &Refusal,
    ) -> Result<(), &'static str> {
        let mut state = self.load()?;
        let Refusal { name, reason } = refusal;
        state.record_use(Audit::proxied(now()?, uid, name, domain, Some(reason)));
        self.save(&state)
    }

    /// Check grant and expiry of every key of a new run and return their domains in
    /// order. Opening a run releases no value, so only a refusal is recorded.
    pub(crate) fn admit(
        &mut self,
        uid: u32,
        owner: bool,
        names: &[String],
    ) -> Result<Vec<Vec<String>>, &'static str> {
        let owner = self.raw_owner(owner);
        let mut state = self.load()?;
        let at = now()?;
        let mut domains = Vec::with_capacity(names.len());
        for name in names {
            match state.access(uid, owner, name, at) {
                Ok(entry) => domains.push(entry.metadata.domains.clone()),
                Err(reason) => {
                    // Invented names could push real uses out of the log.
                    let known = state.entries.iter().any(|e| e.metadata.name == *name);
                    state.record_use(Audit {
                        at,
                        uid,
                        op: "run".to_owned(),
                        name: known.then(|| name.clone()),
                        reason: Some(reason.to_owned()),
                        ..Audit::default()
                    });
                    self.save(&state)?;
                    return Err(reason);
                }
            }
        }
        Ok(domains)
    }

    /// Read the keys of a run for masking and routing. This is not a use: the values
    /// serve only to recognize them in a response and must never leave the process.
    pub(crate) fn inspect(
        &self,
        uid: u32,
        owner: bool,
        names: &[String],
    ) -> Result<Vec<RunKey>, &'static str> {
        let owner = self.raw_owner(owner);
        let state = self.load()?;
        let at = now()?;
        Ok(names
            .iter()
            .map(|name| {
                let usable = state.access(uid, owner, name, at).ok();
                RunKey {
                    value: state
                        .entries
                        .iter()
                        .find(|e| {
                            e.metadata.name == *name && e.metadata.mode == SecretMode::Trusted
                        })
                        .map(|e| Zeroizing::new(e.value.clone())),
                    domains: usable
                        .map(|e| e.metadata.domains.clone())
                        .unwrap_or_default(),
                    body: usable.is_some_and(|e| e.metadata.body),
                }
            })
            .collect())
    }

    /// Notifies whenever the vault locks.
    pub(crate) fn locks(&self) -> watch::Receiver<()> {
        self.locks.subscribe()
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "Assertions on controlled local fixtures"
)]
mod tests {
    use super::*;
    use ring::aead;
    use std::{
        fs::{self as disk, Permissions},
        os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
        path::PathBuf,
    };

    /// Create a private state directory containing a synthetic raw key.
    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let key = dir.path().join("key");
        File::options()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&key)
            .unwrap()
            .write_all(&[17; 32])
            .unwrap();
        (dir, key)
    }

    /// A complete trusted create request with one permitted agent.
    fn put() -> Value {
        json!({
            "op":"put", "name":"SERVICE_TOKEN", "description":"test only",
            "project":"project-a", "mode":"trusted", "url":null,
            "method":null, "uids":[42], "expires_at":null, "value":"fixture-canary",
            "domains":[], "body":false
        })
    }

    /// Read a value the way a run does: admission first, then the internal lookup.
    fn read(vault: &mut Vault, uid: u32, owner: bool, name: &str) -> Result<String, &'static str> {
        let names = [name.to_owned()];
        vault.admit(uid, owner, &names)?;
        let value = vault.inspect(uid, owner, &names)?.remove(0).value;
        Ok(value.map(|v| v.to_string()).unwrap_or_default())
    }

    /// Wrap an owner request in the session returned by activation or unlock.
    fn hub(reply: &Value, request: Value) -> Value {
        json!({"op":"hub","session":reply["session"],"request":request})
    }

    /// Convert a legacy fixture with synthetic passkey and recovery material.
    fn activate() -> Value {
        json!({"op":"vault_activate","id":"01".repeat(32),
            "key":"02".repeat(32),"recovery":"03".repeat(32)})
    }

    /// Install a snapshot written by the 0.1.4 release code under its known fixture keys.
    fn install(dir: &Path, snapshot: &[u8]) {
        for (name, bytes) in [(DATA, snapshot), (LOCK, b"")] {
            File::options()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(dir.join(name))
                .unwrap()
                .write_all(bytes)
                .unwrap();
        }
    }

    /// Snapshots written by 0.1.4 load without any change in both storage modes, keep
    /// their grants and history, and gain destinations only by an owner decision.
    #[test]
    fn state_written_by_0_1_4_loads_unchanged() {
        const PLAIN: &str = include_str!("../tests/fixtures/vault-0.1.4.json");
        for (snapshot, passkey) in [
            (
                &include_bytes!("../tests/fixtures/vault-0.1.4-legacy.bin")[..],
                false,
            ),
            (
                &include_bytes!("../tests/fixtures/vault-0.1.4-passkey.bin")[..],
                true,
            ),
        ] {
            let (dir, key) = fixture();
            install(dir.path(), snapshot);
            let mut vault = Vault::open(dir.path(), (!passkey).then_some(key.as_path())).unwrap();
            let session = if passkey {
                let unlock = json!({"op":"vault_unlock","key":"02".repeat(32)});
                vault.apply(1, true, &unlock).unwrap()
            } else {
                json!({"session":null})
            };
            assert_eq!(
                serde_json::to_string(&vault.load().unwrap()).unwrap(),
                PLAIN
            );
            assert_eq!(disk::read(dir.path().join(DATA)).unwrap(), snapshot);

            let mut owner = |req: Value| vault.apply(1, true, &hub(&session, req));
            let rows = owner(json!({"op":"list"})).unwrap();
            assert_eq!(rows.as_array().unwrap().len(), 2);
            for row in rows.as_array().unwrap() {
                assert_eq!((&row["domains"], &row["body"]), (&json!([]), &json!(false)));
            }
            let plain: Value = serde_json::from_str(PLAIN).unwrap();
            assert_eq!(owner(json!({"op":"audit"})).unwrap(), plain["audit"]);
            let allow = json!({"op":"domains","name":"SERVICE_TOKEN","revision":2,
                "domains":["api.example.com"],"body":false});
            let keys = [("SERVICE_TOKEN", false)];
            assert_eq!(
                vault
                    .release(42, false, "api.example.com", &keys, Ok)
                    .unwrap(),
                Err(Refusal {
                    name: "SERVICE_TOKEN".into(),
                    reason: "domain_not_allowed"
                })
            );
            vault.apply(1, true, &hub(&session, allow)).unwrap();
            let values = vault
                .release(42, false, "api.example.com", &keys, Ok)
                .unwrap();
            assert_eq!(*values.unwrap()[0], "fixture-canary");
            let audit = vault
                .apply(1, true, &hub(&session, json!({"op":"audit"})))
                .unwrap();
            assert!(
                audit
                    .as_array()
                    .unwrap()
                    .ends_with(plain["audit"].as_array().unwrap())
            );
        }
    }

    /// Once a vault uses passkeys, the raw owner UID is an ordinary peer. Only a
    /// session through the wrapper administers keys. Legacy mode keeps raw authority.
    #[test]
    fn raw_owner_has_no_key_authority_in_passkey_mode() {
        let (dir, master) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&master)).unwrap();
        let named = |name: &str, uids: Value| {
            let mut req = put();
            req["name"] = json!(name);
            req["uids"] = uids;
            req["domains"] = json!(["api.example.com"]);
            req
        };
        vault.apply(1, true, &named("AGENT", json!([42]))).unwrap();
        vault.apply(1, true, &named("OWNER", json!([1]))).unwrap();
        let list = json!({"op":"list"});
        let count = |rows: Value| rows.as_array().unwrap().len();
        assert_eq!(count(vault.apply(1, true, &list).unwrap()), 2);
        let agent_key = [("AGENT", false)];
        assert!(
            vault
                .release(1, true, "api.example.com", &agent_key, Ok)
                .unwrap()
                .is_ok()
        );
        let session = vault.apply(1, true, &activate()).unwrap();

        let administer = [
            named("NEW", json!([])),
            json!({"op":"grant","name":"AGENT","revision":1,"uids":[1]}),
            json!({"op":"domains","name":"AGENT","revision":4,"domains":[],"body":true}),
            json!({"op":"rotate","name":"AGENT","revision":5,"value":"new-canary"}),
            json!({"op":"revoke","name":"AGENT","revision":6}),
            json!({"op":"audit"}),
        ];
        let before = serde_json::to_value(vault.load().unwrap().entries).unwrap();
        for req in &administer {
            assert_eq!(vault.apply(1, true, req), Err(FORBIDDEN), "{}", req["op"]);
        }
        assert_eq!(
            serde_json::to_value(vault.load().unwrap().entries).unwrap(),
            before
        );
        let rows = vault.apply(1, true, &list).unwrap();
        assert_eq!(rows, vault.apply(1, false, &list).unwrap());
        assert_eq!(
            (count(rows.clone()), &rows[0]["name"]),
            (1, &json!("OWNER"))
        );
        assert_eq!(read(&mut vault, 1, true, "AGENT"), Err(FORBIDDEN));
        assert_eq!(read(&mut vault, 1, true, "ABSENT"), Err(FORBIDDEN));
        assert!(read(&mut vault, 1, true, "OWNER").is_ok());
        let refused = vault
            .release(1, true, "api.example.com", &agent_key, Ok)
            .unwrap();
        assert_eq!(refused.unwrap_err().reason, FORBIDDEN);

        assert_eq!(
            count(vault.apply(1, true, &hub(&session, list.clone())).unwrap()),
            2
        );
        for req in administer {
            assert_eq!(
                vault.apply(42, false, &hub(&session, req.clone())),
                Err(FORBIDDEN)
            );
            vault.apply(1, true, &hub(&session, req)).unwrap();
        }
        assert!(matches!(vault.mode, Mode::Open { .. }));
        vault
            .apply(
                1,
                true,
                &json!({"op":"vault_lock","session":session["session"]}),
            )
            .unwrap();
        assert_eq!(vault.apply(1, true, &list), Err(UNAVAILABLE));
        let locked = vault.release(1, true, "api.example.com", &[("OWNER", false)], Ok);
        assert_eq!(locked, Err(UNAVAILABLE));
    }

    /// A star covers one label below a name that has a dot itself, and nothing else.
    #[test]
    fn wildcards_cover_one_label() {
        let accepts = |rule: &str| valid_domains(&[rule.to_owned()]);
        assert!(accepts("*.example.com") && accepts("*.eu.example.com"));
        let long = format!("*.{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(60));
        assert!(!accepts(&long), "{}", long.len());
        for bad in [
            "*",
            "*.",
            "*.com",
            "*example.com",
            "api*.example.com",
            "api.*.com",
            "*.*.example.com",
            "**.example.com",
            "*.Example.com",
            "*.example.com.",
            "*.127.0.0.1",
            "*..example.com",
        ] {
            assert!(!accepts(bad), "{bad}");
        }
        let rules = ["*.example.com".to_owned(), "exact.test.dev".to_owned()];
        for host in ["api.example.com", "eu-1.example.com", "exact.test.dev"] {
            assert!(allows(&rules, host), "{host}");
        }
        for host in [
            "example.com",
            "a.b.example.com",
            "api.badexample.com",
            "badexample.com",
            "api.example.com.evil.dev",
            ".example.com",
            "*.example.com",
            "-.example.com",
            "sub.exact.test.dev",
            "com",
            "",
        ] {
            assert!(!allows(&rules, host), "{host}");
        }
    }

    /// Accept exact public host names only and never repair a near miss.
    #[test]
    fn domains_are_exact_host_names() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(longest.len(), 253);
        for good in [
            "api.example.com",
            "a.b",
            "1.2.example",
            "xn--e1afmkfd.xn--p1ai",
            &longest,
        ] {
            assert!(valid_domain(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "localhost",
            "Api.example.com",
            "api.example.com.",
            ".example.com",
            "a..com",
            "*.example.com",
            "api.example.com:443",
            "https://api.example.com",
            "api.example.com/x",
            "user@example.com",
            " api.example.com",
            "api.example.com\n",
            "-a.example",
            "a-.example",
            "a_b.example",
            "пример.рф",
            "127.0.0.1",
            "127.1",
            "1.0x7f",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            &format!("{label}a.example"),
            &format!("{longest}b"),
        ] {
            assert!(!valid_domain(bad), "{bad}");
        }
        let hosts = |n: usize| (0..n).map(|i| format!("h{i}.example")).collect::<Vec<_>>();
        assert!(valid_domains(&[]));
        assert!(valid_domains(&hosts(32)));
        assert!(!valid_domains(&hosts(33)));
        assert!(!valid_domains(&["a.b".into(), "c.d".into(), "a.b".into()]));
    }

    /// Replace both destination fields together under a current revision, without
    /// touching the value or grants, and drop defaults from storage again.
    #[test]
    fn destination_policy_follows_revision_rules() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        vault.apply(1, true, &put()).unwrap();
        let edit = |revision: u64, domains: Value, body: Value| {
            json!({"op":"domains","name":"SERVICE_TOKEN","revision":revision,
                "domains":domains,"body":body})
        };
        let allow = edit(1, json!(["a.example", "b.example"]), json!(true));
        assert_eq!(vault.apply(42, false, &allow), Err(FORBIDDEN));
        assert_eq!(
            vault.apply(1, true, &allow).unwrap(),
            json!({"name":"SERVICE_TOKEN"})
        );
        assert_eq!(vault.apply(1, true, &allow), Err("conflict"));
        for bad in [
            edit(2, json!(["A.example"]), json!(true)),
            edit(2, json!("a.example"), json!(true)),
            edit(2, json!([1]), json!(true)),
            edit(2, Value::Null, json!(true)),
            edit(2, json!([]), json!("true")),
            edit(2, json!([]), Value::Null),
        ] {
            assert_eq!(vault.apply(1, true, &bad), Err(INVALID));
        }
        drop(vault);
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        let row = vault.apply(42, false, &json!({"op":"list"})).unwrap()[0].take();
        assert_eq!(row["domains"], json!(["a.example", "b.example"]));
        assert_eq!(
            (&row["body"], &row["revision"], &row["uids"]),
            (&json!(true), &json!(2), &json!([42]))
        );
        vault
            .apply(1, true, &edit(2, json!([]), json!(false)))
            .unwrap();
        let state = vault.load().unwrap();
        let stored = serde_json::to_value(&state.entries[0]).unwrap();
        assert_eq!(stored["value"], "fixture-canary");
        assert!(stored["metadata"].get("domains").is_none());
        assert!(stored["metadata"].get("body").is_none());
    }

    /// Release values only for live grants, listed hosts and permitted locations,
    /// decide a multi-key request as a whole and have the record on disk first.
    #[test]
    fn release_checks_everything_and_records_the_outcome() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        for (name, value, body, uids, expires_at) in [
            ("FIRST", "first-canary", false, json!([42]), Value::Null),
            ("SECOND", "second-canary", true, json!([42]), Value::Null),
            ("OTHER", "other-canary", true, json!([43]), Value::Null),
            ("OLD", "old-canary", true, json!([42]), json!(0)),
        ] {
            let mut req = put();
            req["name"] = json!(name);
            req["value"] = json!(value);
            req["body"] = json!(body);
            req["uids"] = uids;
            req["expires_at"] = expires_at;
            req["domains"] = json!(["a.example", "b.example"]);
            vault.apply(1, true, &req).unwrap();
        }
        // Read back through a second decryption, as a restarted service would.
        let newest = |vault: &Vault| {
            let mut row = serde_json::to_value(&vault.load().unwrap().uses[0]).unwrap();
            row.as_object_mut().unwrap().remove("at").unwrap();
            row
        };
        for (domain, keys, name, reason) in [
            ("a.example", &[("OTHER", false)][..], "OTHER", "forbidden"),
            ("a.example", &[("ABSENT", false)], "ABSENT", "forbidden"),
            ("a.example", &[("OLD", false)], "OLD", "expired"),
            (
                "c.example",
                &[("FIRST", false)],
                "FIRST",
                "domain_not_allowed",
            ),
            (
                "A.example",
                &[("FIRST", false)],
                "FIRST",
                "domain_not_allowed",
            ),
            ("a.example", &[("FIRST", true)], "FIRST", "body_not_allowed"),
            (
                "b.example",
                &[("SECOND", true), ("FIRST", true)],
                "FIRST",
                "body_not_allowed",
            ),
        ] {
            let refusal = vault
                .release(42, false, domain, keys, Ok)
                .unwrap()
                .unwrap_err();
            assert_eq!((refusal.name.as_str(), refusal.reason), (name, reason));
            let mut expected = json!({"uid":42,"op":"use","name":name,"ok":false,
                "domain":domain,"reason":reason,"count":1});
            if name == "ABSENT" {
                expected["name"] = Value::Null;
            }
            if !valid_domain(domain) {
                expected.as_object_mut().unwrap().remove("domain");
            }
            assert_eq!(newest(&vault), expected);
        }
        assert!(vault.load().unwrap().uses.iter().all(|event| !event.ok));

        let both = [("SECOND", true), ("FIRST", false)];
        let values = vault
            .release(42, false, "b.example", &both, Ok)
            .unwrap()
            .unwrap();
        assert_eq!(*values[0], "second-canary");
        assert_eq!(*values[1], "first-canary");
        assert_eq!(
            newest(&vault),
            json!({"uid":42,"op":"use","name":"FIRST","ok":true,"domain":"b.example","count":1})
        );
        let audit = vault.apply(1, true, &json!({"op":"audit"})).unwrap();
        assert!(!audit.to_string().contains("canary"));

        // An owner edit applies to the very next request.
        let edit = json!({"op":"domains","name":"FIRST","revision":1,
            "domains":["a.example"],"body":false});
        vault.apply(1, true, &edit).unwrap();
        let refusal = vault.release(42, false, "b.example", &both, Ok).unwrap();
        assert_eq!(refusal.unwrap_err().reason, "domain_not_allowed");
        let revoke = json!({"op":"revoke","name":"SECOND","revision":2});
        vault.apply(1, true, &revoke).unwrap();
        let refusal = vault.release(42, false, "a.example", &both, Ok).unwrap();
        assert_eq!(refusal.unwrap_err().reason, "forbidden");
    }

    /// A key the peer lost stays available for masking but opens no destination.
    /// Reading it leaves no record, and a lock ends access and notifies the proxy.
    #[test]
    fn inspection_is_separate_from_use() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        let mut req = put();
        req["domains"] = json!(["a.example"]);
        req["body"] = json!(true);
        vault.apply(1, true, &req).unwrap();
        let names = ["SERVICE_TOKEN".to_owned(), "ABSENT".to_owned()];
        assert_eq!(
            vault.admit(42, false, &names[..1]).unwrap(),
            [["a.example"]]
        );
        let before = disk::read(dir.path().join(DATA)).unwrap();
        let keys = vault.inspect(42, false, &names).unwrap();
        assert_eq!(keys[0].value.as_ref().unwrap().as_str(), "fixture-canary");
        assert_eq!(keys[0].domains, ["a.example"]);
        assert!(keys[0].body && keys[1].value.is_none() && keys[1].domains.is_empty());
        let keys = vault.inspect(43, false, &names).unwrap();
        assert!(keys[0].value.is_some() && keys[0].domains.is_empty() && !keys[0].body);
        assert_eq!(disk::read(dir.path().join(DATA)).unwrap(), before);

        let refusal = Refusal {
            name: "SERVICE_TOKEN".into(),
            reason: "body_not_allowed",
        };
        vault.refuse(42, "a.example", &refusal).unwrap();
        let newest = &vault.load().unwrap().uses[0];
        assert_eq!(newest.reason.as_deref(), Some("body_not_allowed"));

        let session = vault.apply(1, true, &activate()).unwrap();
        let locks = vault.locks();
        assert!(!locks.has_changed().unwrap());
        let lock = json!({"op":"vault_lock","session":session["session"]});
        vault.apply(1, true, &lock).unwrap();
        assert!(locks.has_changed().unwrap());
        assert_eq!(vault.inspect(42, false, &names).err(), Some(UNAVAILABLE));
        assert_eq!(vault.admit(42, false, &names), Err(UNAVAILABLE));
    }

    /// A value is never released if its record cannot be written.
    #[test]
    fn release_fails_closed_without_a_durable_record() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        let mut req = put();
        req["domains"] = json!(["a.example"]);
        vault.apply(1, true, &req).unwrap();
        let marker = dir.path().join(LOCK);
        let moved = dir.path().join("moved");
        disk::rename(&marker, &moved).unwrap();
        let keys = [("SERVICE_TOKEN", false)];
        assert_eq!(
            vault.release(42, false, "a.example", &keys, Ok),
            Err(UNAVAILABLE)
        );
        assert!(vault.load().unwrap().uses.is_empty());
        disk::rename(&moved, &marker).unwrap();
        assert!(
            vault
                .release(42, false, "a.example", &keys, Ok)
                .unwrap()
                .is_ok()
        );
    }

    /// Enforce UID grants and expiry before releasing a trusted credential.
    #[test]
    fn access_is_per_key() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        let list = json!({"op":"list"});
        let token = "SERVICE_TOKEN";
        assert_eq!(vault.apply(42, false, &put()), Err(FORBIDDEN));
        assert_eq!(
            vault.apply(1, true, &put()).unwrap(),
            json!({"name":"SERVICE_TOKEN"})
        );
        assert_eq!(vault.apply(1, true, &put()), Err("conflict"));
        assert_eq!(read(&mut vault, 43, false, token), Err(FORBIDDEN));
        let unknown = "UNKNOWN";
        assert_eq!(read(&mut vault, 43, false, unknown), Err(FORBIDDEN));
        assert_eq!(read(&mut vault, 1, true, unknown), Err("not_found"));
        let mut expected = put();
        let fields = expected.as_object_mut().unwrap();
        fields.remove("op");
        fields.remove("value");
        expected["revision"] = json!(1);
        assert_eq!(vault.apply(42, false, &list).unwrap(), json!([expected]));
        assert_eq!(vault.apply(43, false, &list).unwrap(), json!([]));

        let mut expired = put();
        expired["name"] = json!("OLD");
        expired["expires_at"] = json!(0);
        vault.apply(1, true, &expired).unwrap();
        for (uid, owner) in [(1, true), (42, false)] {
            assert_eq!(
                read(&mut vault, uid, owner, token).unwrap(),
                "fixture-canary"
            );
            assert_eq!(read(&mut vault, uid, owner, "OLD"), Err("expired"));
        }
        assert_eq!(vault.apply(42, false, &list).unwrap(), json!([expected]));
        assert_eq!(
            vault
                .apply(1, true, &list)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    /// Old encrypted state keeps its protected grants, endpoint and history through
    /// migration. Only the owner can see the disabled record and revoke it.
    #[test]
    fn legacy_protected_entries_are_inert_across_restarts() {
        let (dir, master) = fixture();
        let legacy = json!({
            "metadata":{"name":"OLD","description":"retired","project":"project-a",
                "mode":"protected","url":"https://example.invalid/old-endpoint",
                "method":"POST","uids":[42],"expires_at":null,"revision":1},
            "value":"old-canary"
        });
        let history = json!({"at":123,"uid":42,"op":"request","name":"OLD","ok":true});
        let state: State = serde_json::from_value(json!({
            "revision":2,
            "entries":[legacy,{
                "metadata":{"name":"LIVE","description":"","project":null,"mode":"trusted",
                    "url":null,"method":null,"uids":[42],"expires_at":null,"revision":2},
                "value":"live-canary"
            }],
            "audit":[history]
        }))
        .unwrap();
        let mut vault = Vault::open(dir.path(), Some(&master)).unwrap();
        vault.save(&state).unwrap();
        drop(vault);

        let list = json!({"op":"list"});
        let old = "OLD";
        let live = "LIVE";
        let revoke = json!({"op":"revoke","name":"OLD","revision":1});
        let mut create = put();
        create["name"] = json!("OLD");
        let mut vault = Vault::open(dir.path(), Some(&master)).unwrap();
        let rows = vault.apply(1, true, &list).unwrap();
        let mut disabled = legacy["metadata"].clone();
        disabled["url"] = Value::Null;
        disabled["method"] = Value::Null;
        disabled["domains"] = json!([]);
        disabled["body"] = json!(false);
        assert_eq!(rows[0], disabled);
        assert!(!rows.to_string().contains("canary"));
        assert_eq!(vault.apply(42, false, &list).unwrap(), json!([rows[1]]));
        assert_eq!(read(&mut vault, 42, false, live).unwrap(), "live-canary");
        for (uid, owner) in [(42, false), (1, true)] {
            assert_eq!(read(&mut vault, uid, owner, old), Err(FORBIDDEN));
            let retired = json!({"op":"request","name":"OLD","body":null});
            assert_eq!(vault.apply(uid, owner, &retired), Err(INVALID));
        }
        assert_eq!(vault.apply(1, true, &create), Err("conflict"));
        for request in [
            json!({"op":"grant","name":"OLD","revision":1,"uids":[43]}),
            json!({"op":"rotate","name":"OLD","revision":1,"value":"new-canary"}),
            json!({"op":"domains","name":"OLD","revision":1,"domains":["a.example"],"body":true}),
        ] {
            let hub = json!({"op":"hub","session":null,"request":request});
            assert_eq!(vault.apply(1, true, &hub), Err(FORBIDDEN));
        }
        assert_eq!(vault.apply(42, false, &revoke), Err(FORBIDDEN));
        let stale = json!({"op":"revoke","name":"OLD","revision":2});
        assert_eq!(vault.apply(1, true, &stale), Err("conflict"));
        vault.apply(1, true, &activate()).unwrap();
        drop(vault);

        let mut vault = Vault::open(dir.path(), None).unwrap();
        let unlock = |key: &str| json!({"op":"vault_unlock","key":key.repeat(32)});
        let session = vault.apply(1, true, &unlock("02")).unwrap();
        assert_eq!(
            serde_json::to_value(&vault.load().unwrap().entries[0]).unwrap(),
            legacy
        );
        assert_eq!(read(&mut vault, 42, false, old), Err(FORBIDDEN));
        vault.apply(1, true, &hub(&session, revoke)).unwrap();
        drop(vault);

        let mut vault = Vault::open(dir.path(), None).unwrap();
        let session = vault.apply(1, true, &unlock("03")).unwrap();
        assert_eq!(
            vault.apply(1, true, &hub(&session, list)).unwrap(),
            json!([rows[1]])
        );
        assert_eq!(read(&mut vault, 1, true, old), Err(FORBIDDEN));
        assert_eq!(read(&mut vault, 42, false, live).unwrap(), "live-canary");
        let audit = vault
            .apply(1, true, &hub(&session, json!({"op":"audit"})))
            .unwrap();
        assert!(!audit.to_string().contains("canary"));
        let requests: Vec<_> = audit
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["op"] == "request")
            .collect();
        assert_eq!(requests, [&history]);
    }

    /// Trusted values retain spaces and non-ASCII text on create and rotation.
    #[test]
    fn trusted_values_preserve_exact_text() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        let mut create = put();
        create["value"] = json!(" café ");
        vault.apply(1, true, &create).unwrap();
        let token = "SERVICE_TOKEN";
        assert_eq!(read(&mut vault, 42, false, token).unwrap(), " café ");
        let rotate = json!({"op":"rotate","name":"SERVICE_TOKEN","revision":1,"value":" café 2 "});
        vault.apply(1, true, &rotate).unwrap();
        assert_eq!(read(&mut vault, 42, false, token).unwrap(), " café 2 ");
    }

    /// Replacing grants preserves the value. Recreate never revives
    /// a stale grant, rotation or revoke, including across restart.
    #[test]
    fn mutations_require_the_current_revision() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        vault.apply(1, true, &put()).unwrap();
        let name = "SERVICE_TOKEN";
        let grant = json!({"op":"grant","name":name,"revision":1,"uids":[43]});
        let rotate = json!({"op":"rotate","name":name,"revision":2,"value":"new-canary"});
        let revoke = json!({"op":"revoke","name":name,"revision":4});
        for request in [&grant, &rotate, &revoke, &json!({"op":"audit"})] {
            assert_eq!(vault.apply(42, false, request), Err(FORBIDDEN));
        }
        assert_eq!(vault.apply(1, true, &grant).unwrap(), json!({"name":name}));
        let token = name;
        assert_eq!(read(&mut vault, 42, false, token), Err(FORBIDDEN));
        assert_eq!(
            read(&mut vault, 43, false, token).unwrap(),
            "fixture-canary"
        );
        assert_eq!(vault.apply(1, true, &grant), Err("conflict"));
        vault.apply(1, true, &rotate).unwrap();
        assert_eq!(read(&mut vault, 43, false, token).unwrap(), "new-canary");
        vault
            .apply(
                1,
                true,
                &json!({"op":"grant","name":name,"revision":3,"uids":[]}),
            )
            .unwrap();
        assert_eq!(read(&mut vault, 43, false, token), Err(FORBIDDEN));
        assert!(read(&mut vault, 1, true, token).is_ok());
        vault.apply(1, true, &revoke).unwrap();
        assert_eq!(read(&mut vault, 1, true, token), Err("not_found"));
        drop(vault);
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        vault.apply(1, true, &put()).unwrap();
        for request in [&grant, &rotate, &revoke] {
            assert_eq!(vault.apply(1, true, request), Err("conflict"));
        }
        assert_eq!(
            vault.apply(1, true, &json!({"op":"list"})).unwrap()[0]["revision"],
            5
        );
    }

    /// Check wire types before persistence, especially in public metadata fields.
    #[test]
    fn malformed_fields_are_never_projected_or_audited() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        for (key, bad) in [
            ("name", json!("bad")),
            ("name", json!("A".repeat(65))),
            ("description", json!({"value":"fixture-canary"})),
            ("description", json!("a".repeat(513))),
            ("project", json!("x/y")),
            ("project", json!("")),
            ("mode", json!({"trusted": null})),
            ("mode", json!("protected")),
            ("method", json!("PUT")),
            ("url", json!("http://example.invalid")),
            ("url", json!("https://example.invalid")),
            ("uids", json!([4294967296u64])),
            ("uids", json!(vec![1; 65])),
            ("uids", json!(["42"])),
            ("expires_at", json!(1.5)),
            ("domains", json!(["*.com"])),
            ("domains", Value::Null),
            ("body", json!(1)),
            ("value", json!("")),
            ("value", json!("a\nb")),
            ("value", json!("x".repeat(8193))),
            ("revision", json!(1)),
        ] {
            let mut request = put();
            request[key] = bad;
            assert_eq!(vault.apply(1, true, &request), Err(INVALID));
        }
        let mut missing = put();
        missing.as_object_mut().unwrap().remove("expires_at");
        missing["token"] = json!("fixture-canary");
        assert_eq!(vault.apply(1, true, &missing), Err(INVALID));
        assert_eq!(
            vault.apply(1, true, &json!({"op":"get","name":"SERVICE_TOKEN"})),
            Err(INVALID)
        );
        assert_eq!(
            vault.apply(1, true, &json!({"op":"list"})).unwrap(),
            json!([])
        );
        let mut boundary = put();
        boundary["value"] = json!("x".repeat(8192));
        boundary["description"] = json!("a".repeat(512));
        boundary["uids"] = json!((0..64).collect::<Vec<u32>>());
        vault.apply(1, true, &boundary).unwrap();
        for bad in [
            json!({"op":"grant","name":"SERVICE_TOKEN","revision":1,"uids":[-1]}),
            json!({"op":"grant","name":"SERVICE_TOKEN","revision":1,"uids":[],"mode":"trusted"}),
            json!({"op":"rotate","name":"SERVICE_TOKEN","revision":1,"value":"\n"}),
            json!({"op":"rotate","name":"SERVICE_TOKEN","revision":"1","value":"fixture-canary"}),
            json!({"op":"env","name":"SERVICE_TOKEN"}),
        ] {
            assert_eq!(vault.apply(1, true, &bad), Err(INVALID));
        }
        let audit = vault.apply(1, true, &json!({"op":"audit"})).unwrap();
        assert!(!audit.to_string().contains("fixture-canary"));
        assert!(
            audit
                .as_array()
                .unwrap()
                .iter()
                .all(|e| e["ok"] == true || e["name"].is_null())
        );
    }

    /// Successful reads leave no trace and do not rewrite the vault.
    #[test]
    fn successful_reads_are_not_recorded() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        vault.apply(1, true, &put()).unwrap();
        let path = dir.path().join(DATA);
        let before = disk::read(&path).unwrap();
        for (uid, owner, op) in [(1, true, "list"), (42, false, "list"), (1, true, "audit")] {
            vault.apply(uid, owner, &json!({"op":op})).unwrap();
        }
        assert_eq!(disk::read(&path).unwrap(), before);
        let audit = vault.apply(1, true, &json!({"op":"audit"})).unwrap();
        assert_eq!(audit.as_array().unwrap().len(), 1);
        assert_eq!(audit[0]["op"], "put");
    }

    /// Neither use nor refused calls by another peer displace administration, and
    /// both logs keep only their latest records, newest first, across a restart.
    #[test]
    fn audit_logs_are_bounded_separately() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        vault.apply(1, true, &put()).unwrap();
        let event = |at: u64, uid: u32, op: &str| Audit {
            at,
            uid,
            op: op.into(),
            name: Some("SERVICE_TOKEN".into()),
            ok: true,
            ..Audit::default()
        };
        let mut state = vault.load().unwrap();
        for i in 0..2 * MAX_AUDIT as u32 {
            state.record_use(event(u64::from(i), i, "use"));
        }
        assert_eq!((state.audit.len(), state.uses.len()), (1, MAX_AUDIT));
        for i in 0..=MAX_AUDIT as u32 {
            state.record_admin(event(5000, i, "grant"));
        }
        vault.save(&state).unwrap();

        // Refused administration by another peer goes to the log peers can fill.
        let revoke = json!({"op":"revoke","name":"SERVICE_TOKEN","revision":1});
        for name in ["SERVICE_TOKEN", "invalid-canary"] {
            assert!(read(&mut vault, 43, false, name).is_err());
        }
        for _ in 0..2 {
            assert_eq!(vault.apply(42, false, &revoke), Err(FORBIDDEN));
        }
        drop(vault);
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        let audit = vault.apply(1, true, &json!({"op":"audit"})).unwrap();
        let rows = audit.as_array().unwrap();
        assert_eq!(rows.len(), 2 * MAX_AUDIT);
        assert!(
            rows.windows(2)
                .all(|p| p[0]["at"].as_u64() >= p[1]["at"].as_u64())
        );
        assert_eq!(
            rows[0],
            json!({"at":rows[0]["at"],"uid":42,"op":"revoke","name":null,"ok":false,
                "reason":"forbidden","count":2})
        );
        assert_eq!(rows[1]["reason"], "invalid_request");
        assert!(rows[1]["name"].is_null());
        assert_eq!(
            rows[2],
            json!({"at":rows[2]["at"],"uid":43,"op":"run","name":"SERVICE_TOKEN","ok":false,
                "reason":"forbidden","count":1})
        );
        assert_eq!(
            rows[3],
            json!({"at":5000,"uid":MAX_AUDIT,"op":"grant","name":"SERVICE_TOKEN","ok":true})
        );
        assert!(!audit.to_string().contains("canary"));
    }

    /// Identical records within five minutes share one entry at the front, so that
    /// alternating keys cannot flush the log. Later or different ones stay apart.
    #[test]
    fn repeated_use_collapses_into_a_count() {
        let mut state = State::default();
        let mut used = |at: u64, uid: u32, domain: &str| {
            let mut event = Audit::proxied(at, uid, "KEY", domain, None);
            event.name = None;
            state.record_use(event);
            state
                .uses
                .iter()
                .map(|e| (e.at, e.uid, e.domain.clone().unwrap(), e.count.unwrap()))
                .collect::<Vec<_>>()
        };
        let (a, b) = ("a.example".to_owned(), "b.example".to_owned());
        for at in 1000..1100 {
            used(at, 42, &a);
            used(at, 42, &b);
        }
        assert_eq!(
            used(1399, 42, &a),
            [(1399, 42, a.clone(), 101), (1099, 42, b.clone(), 100)]
        );
        used(1400, 43, &a);
        assert_eq!(
            used(1400, 42, &b),
            [
                (1400, 42, b.clone(), 1),
                (1400, 43, a.clone(), 1),
                (1399, 42, a, 101),
                (1099, 42, b, 100)
            ]
        );
    }

    /// The largest possible logs fit both one wire reply and their reserved storage.
    #[test]
    fn full_audit_fits_the_wire_and_the_file() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        let label = "a".repeat(63);
        let domain = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert!(valid_domain(&domain));
        let event = |op: &str| Audit {
            at: u64::MAX,
            uid: u32::MAX,
            op: op.into(),
            name: Some("A".repeat(64)),
            ok: false,
            ..Audit::default()
        };
        let state = State {
            revision: MAX_REVISION,
            entries: Vec::new(),
            audit: (0..MAX_AUDIT).map(|_| event("domains")).collect(),
            uses: (0..MAX_AUDIT)
                .map(|_| Audit {
                    domain: Some(domain.clone()),
                    reason: Some("domain_not_allowed".into()),
                    count: Some(u64::MAX),
                    ..event("use")
                })
                .collect(),
        };
        let stored = serde_json::to_vec(&state).unwrap().len();
        assert!(stored + 4096 < MAX_FILE - MAX_ENTRIES_BYTES);
        vault.save(&state).unwrap();
        let audit = vault.apply(1, true, &json!({"op":"audit"})).unwrap();
        assert_eq!(audit.as_array().unwrap().len(), 2 * MAX_AUDIT);
        assert!(serde_json::to_vec(&audit).unwrap().len() + 32 < 1024 * 1024);
    }

    /// Exercise the lock and authenticated snapshot against actual private files.
    #[test]
    fn encrypted_storage_rejects_reentry_wrong_keys_and_damage() {
        let (dir, key) = fixture();
        let state_dir = dir.path().join("state");
        let mut vault = Vault::open(&state_dir, Some(&key)).unwrap();
        let path = state_dir.join(DATA);
        vault.apply(1, true, &put()).unwrap();
        assert!(Vault::open(&state_dir, Some(&key)).is_err());
        let mut bytes = disk::read(&path).unwrap();
        assert!(
            !bytes
                .windows(b"fixture-canary".len())
                .any(|w| w == b"fixture-canary")
        );
        let snapshot = vault.load().unwrap();
        vault.save(&snapshot).unwrap();
        assert_ne!(
            &bytes[..aead::NONCE_LEN],
            &disk::read(&path).unwrap()[..aead::NONCE_LEN]
        );
        drop(vault);
        disk::write(&key, [18; 32]).unwrap();
        assert!(Vault::open(&state_dir, Some(&key)).is_err());
        disk::write(&key, [17; 32]).unwrap();
        let mut vault = Vault::open(&state_dir, Some(&key)).unwrap();
        bytes[aead::NONCE_LEN] ^= 1;
        disk::write(&path, &bytes).unwrap();
        assert_eq!(
            read(&mut vault, 42, false, "SERVICE_TOKEN"),
            Err(UNAVAILABLE)
        );
        assert_eq!(vault.apply(1, true, &put()), Err(UNAVAILABLE));
        drop(vault);
        assert!(Vault::open(&state_dir, Some(&key)).is_err());
        assert_eq!(disk::read(&path).unwrap(), bytes);
        disk::write(&path, [0; 8]).unwrap();
        assert!(Vault::open(&state_dir, Some(&key)).is_err());
        disk::remove_file(&path).unwrap();
        assert!(Vault::open(&state_dir, Some(&key)).is_err());
    }

    /// Only a still-empty directory may transition directly to passkey storage.
    #[test]
    fn bootstrap_pins_empty_directory_and_rechecks_at_commit() {
        let (dir, master) = fixture();
        let state = dir.path().join("state");
        let vault = Vault::open(&state, None).unwrap();
        assert!(Vault::open(&state, None).is_err());
        assert!(Vault::open(&state, Some(&master)).is_err());
        drop(vault);
        assert_eq!(disk::read_dir(&state).unwrap().count(), 0);
        let mut vault = Vault::open(&state, None).unwrap();
        let mut call = |req: Value| vault.apply(1, true, &req);
        let challenge = call(json!({"op":"vault_init"})).unwrap();
        let proof = call(json!({"op":"vault_pair","code":challenge["code"]})).unwrap();
        let path = state.join(DATA);
        symlink(&master, &path).unwrap();
        let setup = json!({"op":"vault_setup","ticket":proof["ticket"],
            "id":"01".repeat(32),"key":"02".repeat(32),"recovery":"03".repeat(32)});
        assert_eq!(call(setup).err(), Some(UNAVAILABLE));
        assert!(path.is_symlink());
        assert!(!state.join(LOCK).exists());
        drop(vault);
        assert!(Vault::open(&state, None).is_err());
    }

    /// Simulate a destination appearing after the freshness check. The failed
    /// rename must preserve it and release both staging files for a clean retry.
    #[test]
    fn failed_first_rename_allows_retry_and_restart() {
        let (dir, master) = fixture();
        let state = dir.path().join("state");
        let data = state.join(DATA);
        let mut vault = Vault::open(&state, None).unwrap();
        disk::write(&data, b"occupied").unwrap();
        let mode = Mode::Legacy(legacy_key(&master).unwrap());
        let error =
            Vault::replace(&vault.dir, &mut vault.lock, &mode, &State::default()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(vault.lock.is_none());
        assert_eq!(disk::read_dir(&state).unwrap().count(), 1);
        assert_eq!(disk::read(&data).unwrap(), b"occupied");
        disk::remove_file(&data).unwrap();
        drop(vault);
        let mut vault = Vault::open(&state, None).unwrap();
        let mut call = |req: Value| vault.apply(1, true, &req);
        let challenge = call(json!({"op":"vault_init"})).unwrap();
        let proof = call(json!({"op":"vault_pair","code":challenge["code"]})).unwrap();
        call(json!({"op":"vault_setup","ticket":proof["ticket"],
            "id":"01".repeat(32),"key":"02".repeat(32),"recovery":"03".repeat(32)}))
        .unwrap();
        drop(vault);
        let mut vault = Vault::open(&state, None).unwrap();
        assert!(matches!(vault.mode, Mode::Locked));
        vault
            .apply(1, true, &json!({"op":"vault_unlock","key":"03".repeat(32)}))
            .unwrap();
    }

    /// Neither a partial first write nor a missing legacy key permits reinitialization.
    #[test]
    fn missing_key_or_partial_state_never_bootstraps() {
        let (dir, master) = fixture();
        let state = dir.path().join("state");
        drop(Vault::open(&state, Some(&master)).unwrap());
        assert!(Vault::open(&state, None).is_err());
        let data = state.join(DATA);
        let snapshot = disk::read(&data).unwrap();
        disk::remove_file(&data).unwrap();
        assert!(Vault::open(&state, None).is_err());
        assert!(Vault::open(&state, Some(&master)).is_err());
        disk::remove_file(state.join(LOCK)).unwrap();
        disk::write(state.join(".vault-interrupted"), &snapshot).unwrap();
        assert!(Vault::open(&state, None).is_err());
        disk::rename(state.join(".vault-interrupted"), &data).unwrap();
        disk::set_permissions(&data, Permissions::from_mode(0o600)).unwrap();
        assert!(Vault::open(&state, Some(&master)).is_err());
        assert!(!state.join(LOCK).exists());
        assert_eq!(disk::read(data).unwrap(), snapshot);
    }

    /// Migration requires the original marker to remain writable across restart.
    #[test]
    fn migration_requires_original_lock() {
        let (dir, master) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&master)).unwrap();
        let marker = dir.path().join(LOCK);
        let moved = dir.path().join("moved");
        let data = dir.path().join(DATA);
        let legacy = disk::read(&data).unwrap();
        let activate = json!({"op":"vault_activate","id":"01".repeat(32),
            "key":"02".repeat(32),"recovery":"03".repeat(32)});
        disk::rename(&marker, &moved).unwrap();
        assert_eq!(vault.apply(1, true, &activate).err(), Some(UNAVAILABLE));
        File::options()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&marker)
            .unwrap();
        assert_eq!(vault.apply(1, true, &activate).err(), Some(UNAVAILABLE));
        assert_eq!(disk::read(&data).unwrap(), legacy);
        assert!(matches!(vault.mode, Mode::Legacy(_)));
        disk::rename(moved, &marker).unwrap();
        disk::set_permissions(&marker, Permissions::from_mode(0o400)).unwrap();
        assert_eq!(vault.apply(1, true, &activate).err(), Some(UNAVAILABLE));
        assert_eq!(disk::read(&data).unwrap(), legacy);
        assert!(matches!(vault.mode, Mode::Legacy(_)));
        disk::set_permissions(&marker, Permissions::from_mode(0o600)).unwrap();
        vault.apply(1, true, &activate).unwrap();
        drop(vault);
        assert!(matches!(
            Vault::open(dir.path(), None).unwrap().mode,
            Mode::Locked
        ));
    }

    /// Migrate real grants, check both proof modes and exercise lock without restart.
    #[test]
    fn migration_preserves_grants_and_retires_legacy_authority() {
        let (dir, master) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&master)).unwrap();
        let mut hub = json!({"op":"hub","session":null,"request":put()});
        assert_eq!(vault.apply(42, false, &hub), Err(FORBIDDEN));
        vault.apply(1, true, &hub).unwrap();
        hub["request"] = json!({"op":"list"});
        hub["session"] = json!("01".repeat(32));
        assert_eq!(vault.apply(1, true, &hub), Err(FORBIDDEN));
        let path = dir.path().join(DATA);
        let legacy = disk::read(&path).unwrap();
        let mut setup = json!({"op":"vault_activate","id":"01".repeat(32),"key":"02".repeat(32),"recovery":"03".repeat(32)});
        assert_eq!(vault.apply(42, false, &setup), Err(FORBIDDEN));
        for invalid in ["00", "01", "03", "11"] {
            setup["key"] = json!(invalid.repeat(32));
            assert_eq!(vault.apply(1, true, &setup), Err(INVALID));
            assert_eq!(disk::read(&path).unwrap(), legacy);
        }
        setup["key"] = json!("02".repeat(32));
        let first = vault.apply(1, true, &setup).unwrap();
        let bytes = disk::read(&path).unwrap();
        let (key, _) = vault.mode.encryption().unwrap();
        assert!(
            !bytes
                .windows(32)
                .any(|w| w == **key || w == [2; 32] || w == [3; 32])
        );
        assert!(envelope::decrypt(&legacy_key(&master).unwrap(), &[], &mut bytes.clone()).is_err());
        hub["session"] = Value::Null;
        assert_eq!(vault.apply(1, true, &hub), Err(FORBIDDEN));
        hub["session"] = first["session"].clone();
        assert_eq!(vault.apply(1, true, &hub).unwrap()[0]["uids"], json!([42]));
        let token = "SERVICE_TOKEN";
        assert_eq!(
            read(&mut vault, 42, false, token).unwrap(),
            "fixture-canary"
        );
        assert_eq!(read(&mut vault, 43, false, token), Err(FORBIDDEN));
        let unlock = json!({"op":"vault_unlock","key":"03".repeat(32)});
        let second = vault.apply(1, true, &unlock).unwrap();
        let lock = json!({"op":"vault_lock","session":second["session"]});
        assert_eq!(vault.apply(42, false, &lock), Err(FORBIDDEN));
        vault.apply(1, true, &lock).unwrap();
        assert!(Vault::open(dir.path(), Some(&master)).is_err());
        assert_eq!(read(&mut vault, 42, false, token), Err(UNAVAILABLE));
        assert_eq!(vault.apply(1, true, &hub), Err(FORBIDDEN));
        vault.apply(1, true, &unlock).unwrap();
        assert_eq!(vault.apply(1, true, &hub), Err(FORBIDDEN));
        assert_eq!(vault.apply(1, true, &lock), Err(FORBIDDEN));
        assert_eq!(
            vault.apply(1, true, &json!({"op":"vault_unlock","key":"11".repeat(32)})),
            Err(FORBIDDEN)
        );
    }

    /// Neither tab's bearer may become a public ID or a persistent unlock secret.
    #[test]
    fn enrollment_rejects_live_sessions_without_changing_slots() {
        let (dir, master) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&master)).unwrap();
        let mut call = |req: Value| vault.apply(1, true, &req);
        let id = "01".repeat(32);
        let setup =
            json!({"op":"vault_activate","id":id,"key":"02".repeat(32),"recovery":"03".repeat(32)});
        let first = call(setup).unwrap()["session"].take();
        let second =
            call(json!({"op":"vault_unlock","key":"02".repeat(32)})).unwrap()["session"].take();
        let path = dir.path().join(DATA);
        let before = disk::read(&path).unwrap();
        for token in [&first, &second] {
            for req in [
                json!({"op":"vault_add","session":first,"id":token,"key":"05".repeat(32)}),
                json!({"op":"vault_add","session":first,"id":"04".repeat(32),"key":token}),
                json!({"op":"vault_recovery","session":first,"recovery":token}),
            ] {
                assert_eq!(call(req), Err("conflict"));
            }
        }
        assert_eq!(
            call(json!({"op":"vault_recovery","session":first,"recovery":id})),
            Err("conflict")
        );
        assert!(disk::read(path).unwrap() == before);
        for token in [&first, &second] {
            let keys = call(json!({"op":"vault_keys","session":token})).unwrap();
            assert!(keys == json!({"ids":[id]}));
            assert_eq!(
                call(json!({"op":"vault_unlock","key":token})).err(),
                Some(FORBIDDEN)
            );
        }
    }

    /// Proofs stay independent and edits revoke competing sessions only on success.
    #[test]
    fn slot_changes_require_distinct_material_and_revoke_old_proofs() {
        let (dir, master) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&master)).unwrap();
        let mut call = |req: Value| vault.apply(1, true, &req);
        let session = call(json!({"op":"vault_activate","id":"01".repeat(32),"key":"02".repeat(32),"recovery":"03".repeat(32)})).unwrap()["session"].take();
        let unlock = |key: &str| json!({"op":"vault_unlock","key":key.repeat(32)});
        let keys = |auth: &Value| json!({"op":"vault_keys","session":auth});
        let other = call(unlock("03")).unwrap()["session"].take();
        let remove = json!({"op":"vault_remove","session":session,"id":"01".repeat(32)});
        assert_eq!(call(remove.clone()), Err("conflict"));
        let add = |id: &str, key: &str| json!({"op":"vault_add","session":session,"id":id.repeat(32),"key":key.repeat(32)});
        for (id, key) in [
            ("01", "05"),
            ("02", "05"),
            ("03", "05"),
            ("04", "01"),
            ("04", "02"),
            ("04", "03"),
        ] {
            assert_eq!(call(add(id, key)), Err("conflict"));
        }
        call(add("04", "05")).unwrap();
        assert_eq!(
            call(keys(&other)).unwrap(),
            json!({"ids":["01".repeat(32),"04".repeat(32)]})
        );
        call(remove).unwrap();
        assert_eq!(call(keys(&other)), Err(FORBIDDEN));
        assert_eq!(call(unlock("02")), Err(FORBIDDEN));
        let other = call(unlock("05")).unwrap()["session"].take();
        call(json!({"op":"vault_recovery","session":session,"recovery":"06".repeat(32)})).unwrap();
        assert_eq!(call(keys(&other)), Err(FORBIDDEN));
        assert_eq!(call(unlock("03")), Err(FORBIDDEN));
        let other = call(unlock("06")).unwrap()["session"].take();
        call(json!({"op":"vault_logout","session":other})).unwrap();
        assert_eq!(call(keys(&other)), Err(FORBIDDEN));
        for i in 1..8 {
            call(add(&format!("a{i}"), &format!("b{i}"))).unwrap();
        }
        assert_eq!(call(add("a8", "b8")), Err("conflict"));
        assert_eq!(
            call(keys(&session)).unwrap()["ids"]
                .as_array()
                .unwrap()
                .len(),
            8
        );
    }

    /// Authentication covers unused slots, the payload and version, even without master.key.
    #[test]
    fn locked_start_checks_header_and_authenticates_all_slots_on_unlock() {
        let (dir, master) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&master)).unwrap();
        vault.apply(1, true, &json!({"op":"vault_activate","id":"01".repeat(32),"key":"02".repeat(32),"recovery":"03".repeat(32)})).unwrap();
        let path = dir.path().join(DATA);
        let bytes = disk::read(&path).unwrap();
        let (_, header) = vault.mode.encryption().unwrap();
        drop(vault);
        let mut damaged = bytes.clone();
        damaged[b"agent-secrets/v".len()] = b'9';
        disk::write(&path, damaged).unwrap();
        assert!(Vault::open(dir.path(), Some(&master)).is_err());
        disk::remove_file(&master).unwrap();
        disk::write(&path, &bytes).unwrap();
        let mut vault = Vault::open(dir.path(), Some(&master)).unwrap();
        let unlock = json!({"op":"vault_unlock","key":"03".repeat(32)});
        for index in [header.len() - 1, bytes.len() - 1] {
            let mut damaged = bytes.clone();
            damaged[index] ^= 1;
            disk::write(&path, &damaged).unwrap();
            assert_eq!(vault.apply(1, true, &unlock), Err(UNAVAILABLE));
            assert_eq!(vault.apply(1, true, &put()), Err(UNAVAILABLE));
            assert_eq!(disk::read(&path).unwrap(), damaged);
        }
        disk::write(&path, bytes).unwrap();
        let session = vault.apply(1, true, &unlock).unwrap();
        vault.apply(1, true, &hub(&session, put())).unwrap();
    }

    /// Only the vault creates the last directory component, with exact private permissions.
    #[test]
    fn state_directory_creation_and_reopen_reject_aliases_and_special_bits() {
        let (dir, key) = fixture();
        let state = dir.path().join("state");
        drop(Vault::open(&state, Some(&key)).unwrap());
        assert_eq!(disk::metadata(&state).unwrap().mode() & 0o7777, 0o700);
        let alias = dir.path().join("alias");
        symlink(&state, &alias).unwrap();
        assert!(Vault::open(&alias, Some(&key)).is_err());
        disk::set_permissions(&state, Permissions::from_mode(0o1700)).unwrap();
        assert!(Vault::open(&state, Some(&key)).is_err());
    }

    /// Refuse unsafe permissions, aliases and wrongly sized keys.
    #[test]
    fn file_permissions_and_links_are_checked() {
        let (dir, key) = fixture();
        for len in [31, 33] {
            disk::write(&key, vec![17; len]).unwrap();
            assert!(Vault::open(dir.path(), Some(&key)).is_err());
        }
        disk::write(&key, [17; 32]).unwrap();
        disk::set_permissions(&key, Permissions::from_mode(0o640)).unwrap();
        assert!(Vault::open(dir.path(), Some(&key)).is_err());
        disk::set_permissions(&key, Permissions::from_mode(0o600)).unwrap();
        disk::set_permissions(dir.path(), Permissions::from_mode(0o750)).unwrap();
        assert!(Vault::open(dir.path(), Some(&key)).is_err());
        disk::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let alias = dir.path().join("alias");
        symlink(&key, &alias).unwrap();
        assert!(Vault::open(dir.path(), Some(&alias)).is_err());
        drop(Vault::open(dir.path(), Some(&key)).unwrap());
        let data = dir.path().join(DATA);
        disk::set_permissions(&data, Permissions::from_mode(0o644)).unwrap();
        assert!(Vault::open(dir.path(), Some(&key)).is_err());
        disk::set_permissions(&data, Permissions::from_mode(0o600)).unwrap();
        disk::hard_link(&data, dir.path().join("extra")).unwrap();
        assert!(Vault::open(dir.path(), Some(&key)).is_err());
    }
}
