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
use zeroize::{Zeroize, Zeroizing};

const DATA: &str = "vault.bin";
const LOCK: &str = "vault.lock";
const FORMAT: &[u8] = b"agent-secrets/v1";
const MAX_REVISION: u64 = (1 << 53) - 1;
const MAX_AUDIT: usize = 200;
const MAX_ENTRIES_BYTES: usize = 8 * 1024 * 1024;
// Separate space for the bounded audit, envelope, nonce and authentication tag.
const MAX_FILE: usize = MAX_ENTRIES_BYTES + 64 * 1024;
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
}

impl Metadata {
    /// Only trusted, endpoint-free records may be created.
    fn from_put(req: &Value, name: &str, revision: u64) -> Result<Self, &'static str> {
        if !trusted_put(req) {
            return Err(INVALID);
        }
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
            "expires_at": self.expires_at, "revision": self.revision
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

/// Audit fields are independent of request and response payloads.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    at: u64,
    uid: u32,
    op: String,
    name: Option<String>,
    ok: bool,
}

/// The high-water mark survives deletion of the last entry.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    revision: u64,
    entries: Vec<Entry>,
    audit: VecDeque<Audit>,
}

/// Only the value or the grant list can be replaced in place.
enum Change<'a> {
    Rotate(&'a str),
    Grant(Vec<u32>),
    Revoke,
}

impl State {
    /// Records a recognized operation, retaining only validated names and outcomes.
    fn record(&mut self, at: u64, uid: u32, op: &str, name: &str, ok: bool) {
        let name = (valid_name(name)
            && (ok || self.entries.iter().any(|e| e.metadata.name == name)))
        .then(|| name.to_owned());
        self.audit.push_front(Audit {
            at,
            uid,
            op: op.to_owned(),
            name,
            ok,
        });
        self.audit.truncate(MAX_AUDIT);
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
        let metadata: Vec<_> = self.entries.iter().map(|e| &e.metadata).collect();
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

    /// Handle owner controls or audit and persist a data operation before releasing its result.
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
        let fields = match op {
            "list" | "audit" => 1,
            "env" => 2,
            "revoke" => 3,
            "rotate" | "grant" => 4,
            "put" => 10,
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
                "env" => state
                    .access(uid, owner, name, at)
                    .map(|entry| json!({"value": entry.value})),
                _ if !owner => Err(FORBIDDEN),
                "audit" => serde_json::to_value(&state.audit).map_err(unavailable),
                _ => state.mutate(op, name, req),
            }
        };
        if result.is_ok() && matches!(op, "put" | "rotate" | "grant") && !state.fits()? {
            state = self.load()?;
            result = Err(UNAVAILABLE);
        }
        let audit_name = if matches!(result, Err(INVALID)) || (!owner && op != "env") {
            ""
        } else {
            name
        };
        state.record(at, uid, op, audit_name, result.is_ok());
        self.save(&state)?;
        result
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
            "method":null, "uids":[42], "expires_at":null, "value":"fixture-canary"
        })
    }

    /// Enforce UID grants and expiry before releasing a trusted credential.
    #[test]
    fn access_is_per_key() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        let list = json!({"op":"list"});
        let env = json!({"op":"env", "name":"SERVICE_TOKEN"});
        assert_eq!(vault.apply(42, false, &put()), Err(FORBIDDEN));
        assert_eq!(
            vault.apply(1, true, &put()).unwrap(),
            json!({"name":"SERVICE_TOKEN"})
        );
        assert_eq!(vault.apply(1, true, &put()), Err("conflict"));
        assert_eq!(vault.apply(43, false, &env), Err(FORBIDDEN));
        let unknown = json!({"op":"env", "name":"UNKNOWN"});
        assert_eq!(vault.apply(43, false, &unknown), Err(FORBIDDEN));
        assert_eq!(vault.apply(1, true, &unknown), Err("not_found"));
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
                vault.apply(uid, owner, &env).unwrap(),
                json!({"value":"fixture-canary"})
            );
            assert_eq!(
                vault.apply(uid, owner, &json!({"op":"env","name":"OLD"})),
                Err("expired")
            );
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
        let old = json!({"op":"env","name":"OLD"});
        let live = json!({"op":"env","name":"LIVE"});
        let revoke = json!({"op":"revoke","name":"OLD","revision":1});
        let mut create = put();
        create["name"] = json!("OLD");
        let mut vault = Vault::open(dir.path(), Some(&master)).unwrap();
        let rows = vault.apply(1, true, &list).unwrap();
        let mut disabled = legacy["metadata"].clone();
        disabled["url"] = Value::Null;
        disabled["method"] = Value::Null;
        assert_eq!(rows[0], disabled);
        assert!(!rows.to_string().contains("canary"));
        assert_eq!(vault.apply(42, false, &list).unwrap(), json!([rows[1]]));
        assert_eq!(
            vault.apply(42, false, &live).unwrap(),
            json!({"value":"live-canary"})
        );
        for (uid, owner) in [(42, false), (1, true)] {
            assert_eq!(vault.apply(uid, owner, &old), Err(FORBIDDEN));
            let retired = json!({"op":"request","name":"OLD","body":null});
            assert_eq!(vault.apply(uid, owner, &retired), Err(INVALID));
        }
        assert_eq!(vault.apply(1, true, &create), Err("conflict"));
        for request in [
            json!({"op":"grant","name":"OLD","revision":1,"uids":[43]}),
            json!({"op":"rotate","name":"OLD","revision":1,"value":"new-canary"}),
        ] {
            let hub = json!({"op":"hub","session":null,"request":request});
            assert_eq!(vault.apply(1, true, &hub), Err(FORBIDDEN));
        }
        assert_eq!(vault.apply(42, false, &revoke), Err(FORBIDDEN));
        let stale = json!({"op":"revoke","name":"OLD","revision":2});
        assert_eq!(vault.apply(1, true, &stale), Err("conflict"));
        let activate = json!({"op":"vault_activate","id":"01".repeat(32),
            "key":"02".repeat(32),"recovery":"03".repeat(32)});
        vault.apply(1, true, &activate).unwrap();
        drop(vault);

        let mut vault = Vault::open(dir.path(), None).unwrap();
        let unlock = |key: &str| json!({"op":"vault_unlock","key":key.repeat(32)});
        let session = vault.apply(1, true, &unlock("02")).unwrap();
        assert_eq!(
            serde_json::to_value(&vault.load().unwrap().entries[0]).unwrap(),
            legacy
        );
        assert_eq!(vault.apply(42, false, &old), Err(FORBIDDEN));
        let hub = json!({"op":"hub","session":session["session"],"request":revoke});
        vault.apply(1, true, &hub).unwrap();
        drop(vault);

        let mut vault = Vault::open(dir.path(), None).unwrap();
        vault.apply(1, true, &unlock("03")).unwrap();
        assert_eq!(vault.apply(1, true, &list).unwrap(), json!([rows[1]]));
        assert_eq!(vault.apply(1, true, &old), Err("not_found"));
        assert_eq!(
            vault.apply(42, false, &live).unwrap(),
            json!({"value":"live-canary"})
        );
        let audit = vault.apply(1, true, &json!({"op":"audit"})).unwrap();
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
        let env = json!({"op":"env", "name":"SERVICE_TOKEN"});
        assert_eq!(
            vault.apply(42, false, &env).unwrap(),
            json!({"value":" café "})
        );
        let rotate = json!({"op":"rotate","name":"SERVICE_TOKEN","revision":1,"value":" café 2 "});
        vault.apply(1, true, &rotate).unwrap();
        assert_eq!(
            vault.apply(42, false, &env).unwrap(),
            json!({"value":" café 2 "})
        );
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
        let env = json!({"op":"env","name":name});
        assert_eq!(vault.apply(42, false, &env), Err(FORBIDDEN));
        assert_eq!(
            vault.apply(43, false, &env).unwrap(),
            json!({"value":"fixture-canary"})
        );
        assert_eq!(vault.apply(1, true, &grant), Err("conflict"));
        vault.apply(1, true, &rotate).unwrap();
        assert_eq!(
            vault.apply(43, false, &env).unwrap(),
            json!({"value":"new-canary"})
        );
        vault
            .apply(
                1,
                true,
                &json!({"op":"grant","name":name,"revision":3,"uids":[]}),
            )
            .unwrap();
        assert_eq!(vault.apply(43, false, &env), Err(FORBIDDEN));
        assert!(vault.apply(1, true, &env).is_ok());
        vault.apply(1, true, &revoke).unwrap();
        assert_eq!(vault.apply(1, true, &env), Err("not_found"));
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
            json!({"op":"env","name":"SERVICE_TOKEN","uid":42}),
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

    /// Persist only the latest audit events, newest first, across a restart.
    #[test]
    fn audit_is_bounded_and_contains_only_event_metadata() {
        let (dir, key) = fixture();
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        let mut state = State::default();
        for uid in 0..=200 {
            state.record(123, uid, "list", "", true);
        }
        vault.save(&state).unwrap();
        vault.apply(1, true, &put()).unwrap();
        vault
            .apply(
                1,
                true,
                &json!({"op":"grant","name":"SERVICE_TOKEN","revision":1,"uids":[]}),
            )
            .unwrap();
        for name in ["SERVICE_TOKEN", "invalid-canary"] {
            assert!(
                vault
                    .apply(42, false, &json!({"op":"env","name":name}))
                    .is_err()
            );
        }
        drop(vault);
        let mut vault = Vault::open(dir.path(), Some(&key)).unwrap();
        let audit = vault.apply(1, true, &json!({"op":"audit"})).unwrap();
        assert_eq!(audit.as_array().unwrap().len(), MAX_AUDIT);
        assert!(audit[0]["name"].is_null());
        assert_eq!(
            audit[1],
            json!({"at":audit[1]["at"],"uid":42,"op":"env","name":"SERVICE_TOKEN","ok":false})
        );
        assert_eq!(audit[2]["op"], "grant");
        assert_eq!(audit[3]["op"], "put");
        assert_eq!(audit[4]["uid"], 200);
        assert!(!audit.to_string().contains("canary"));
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
            vault.apply(42, false, &json!({"op":"env","name":"SERVICE_TOKEN"})),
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
        let env = json!({"op":"env","name":"SERVICE_TOKEN"});
        assert_eq!(
            vault.apply(42, false, &env).unwrap(),
            json!({"value":"fixture-canary"})
        );
        assert_eq!(vault.apply(43, false, &env), Err(FORBIDDEN));
        let unlock = json!({"op":"vault_unlock","key":"03".repeat(32)});
        let second = vault.apply(1, true, &unlock).unwrap();
        let lock = json!({"op":"vault_lock","session":second["session"]});
        assert_eq!(vault.apply(42, false, &lock), Err(FORBIDDEN));
        vault.apply(1, true, &lock).unwrap();
        assert!(Vault::open(dir.path(), Some(&master)).is_err());
        assert_eq!(vault.apply(42, false, &env), Err(UNAVAILABLE));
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
        vault.apply(1, true, &unlock).unwrap();
        vault.apply(1, true, &put()).unwrap();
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
