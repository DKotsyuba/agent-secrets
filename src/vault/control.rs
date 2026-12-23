//! Owner-only vault control. The daemon holds one mutex across proof checks,
//! snapshot replacement and session changes. No proof enters the audit log.

use super::{
    FORBIDDEN, INVALID, State, UNAVAILABLE, Vault,
    envelope::{self, Key, Slots, random_key},
    field, unavailable,
};
use ring::digest::{self, Digest, SHA256};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fmt::Write,
    time::{Duration, Instant, SystemTime},
};
use zeroize::Zeroizing;

const LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);
const CODE_LIFETIME: Duration = Duration::from_secs(600);
const TICKET_LIFETIME: Duration = Duration::from_secs(900);
const MAX_SESSIONS: usize = 256;

/// The only long-lived secret is the current encryption key. Lock drops it.
pub(super) enum Mode {
    Uninitialized,
    Legacy(Key),
    Locked,
    Open {
        key: Key,
        slots: Slots,
        sessions: VecDeque<Proof>,
    },
}

impl Mode {
    /// Pin the authenticated header while open and refuse access while locked.
    pub(super) fn encryption(&self) -> Result<(&Key, Vec<u8>), &'static str> {
        match self {
            Self::Legacy(key) => Ok((key, Vec::new())),
            Self::Open { key, slots, .. } => Ok((key, slots.header())),
            Self::Uninitialized | Self::Locked => Err(UNAVAILABLE),
        }
    }

    /// Keep bearers distinct from public IDs and unlock keys. Retain only digests.
    fn issue(&mut self) -> Result<Value, &'static str> {
        let Self::Open {
            sessions, slots, ..
        } = self
        else {
            return Err(UNAVAILABLE);
        };
        let raw = random_key()?;
        if slots.contains(&raw) {
            return Err(UNAVAILABLE);
        }
        let token = hex(&*raw)?;
        sessions.push_front(Proof::new(&token));
        sessions.truncate(MAX_SESSIONS);
        let mut reply = json!({"session": null});
        reply["session"] = Value::String(token);
        Ok(reply)
    }

    /// Prune expired sessions and authenticate only a current owner bearer.
    fn authenticate(&mut self, req: &Value) -> Result<Digest, &'static str> {
        let Self::Open { sessions, .. } = self else {
            return Err(FORBIDDEN);
        };
        let token: &str = field(req, "session")?;
        let hash = proof_hash(token);
        sessions.retain(|s| s.live(LIFETIME));
        if !sessions.iter().any(|s| s.hash.as_ref() == hash.as_ref()) {
            return Err(FORBIDDEN);
        }
        Ok(hash)
    }
}

/// Ephemeral proof verifier, never persisted or refreshed on use.
#[derive(Clone)]
pub(super) struct Proof {
    hash: Digest,
    start: Instant,
    issued: SystemTime,
}

impl Proof {
    /// Start an absolute lifetime and retain only the canonical token digest.
    fn new(token: &str) -> Self {
        Self {
            hash: proof_hash(token),
            start: Instant::now(),
            issued: SystemTime::now(),
        }
    }

    /// Check both clocks to bound lifetime across suspend or wall-clock adjustments.
    fn live(&self, lifetime: Duration) -> bool {
        self.start.elapsed() < lifetime && self.issued.elapsed().is_ok_and(|age| age < lifetime)
    }

    /// Compare digests so guesses cannot reveal a matching token prefix.
    fn matches(&self, token: &str) -> bool {
        self.hash.as_ref() == proof_hash(token).as_ref()
    }
}

/// One pending setup at most, always separate from ordinary owner sessions.
pub(super) enum Pairing {
    Code { proof: Proof, attempts: u8 },
    Ticket(Proof),
}

/// Hash the canonical wire spelling for both authentication and alias checks.
fn proof_hash(token: &str) -> Digest {
    digest::digest(&SHA256, token.as_bytes())
}

/// Encode a public ID or freshly issued proof in canonical wire form.
fn hex(bytes: &[u8]) -> Result<String, &'static str> {
    let mut result = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(result, "{byte:02x}").map_err(unavailable)?;
    }
    Ok(result)
}

/// The wire alphabet shared by public IDs, tickets, sessions and secret material.
pub(crate) fn valid_hex(text: &str) -> bool {
    text.len() == 64 && lowercase_hex(text)
}

/// Only the UI groups and normalizes codes. The wire uses exactly 16 digits.
pub(crate) fn valid_code(text: &str) -> bool {
    text.len() == 16 && lowercase_hex(text)
}

/// Accept only canonical lowercase hexadecimal bytes.
fn lowercase_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Restrict Hub to credential administration, excluding runs and nested wrappers.
pub(crate) fn hub_request(req: &Value) -> Result<&Value, &'static str> {
    let inner = req.get("request").ok_or(INVALID)?;
    match inner["op"].as_str() {
        Some("list" | "audit" | "put" | "grant" | "domains" | "rotate" | "revoke") => Ok(inner),
        _ => Err(INVALID),
    }
}

/// Decode exactly one canonical lowercase hex value without intermediate strings.
fn material(req: &Value, name: &str) -> Result<Key, &'static str> {
    let text: &str = field(req, name)?;
    if !valid_hex(text) {
        return Err(INVALID);
    }
    let mut key = Zeroizing::new([0; 32]);
    for (byte, pair) in key.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| INVALID)?, 16)
            .map_err(|_| INVALID)?;
    }
    if *key == [0; 32] && req["op"] != "vault_unlock" {
        return Err(INVALID);
    }
    Ok(key)
}

impl Vault {
    /// Authorize the wrapper before running exactly one allowlisted owner transaction.
    pub(super) fn hub(&mut self, uid: u32, req: &Value) -> Result<Value, &'static str> {
        match req.get("session") {
            Some(Value::Null) if matches!(self.mode, Mode::Legacy(_)) => {}
            Some(Value::String(_)) => {
                self.mode.authenticate(req)?;
            }
            _ => return Err(FORBIDDEN),
        }
        let inner = hub_request(req)?;
        self.operate(uid, true, field(inner, "op")?, inner)
    }

    /// Dispatch validated owner control requests without changing credential grants.
    pub(super) fn control(&mut self, op: &str, req: &Value) -> Result<Value, &'static str> {
        if op == "vault_status" {
            let (mode, locked) = match self.mode {
                Mode::Uninitialized => ("uninitialized", true),
                Mode::Legacy(_) => ("legacy", false),
                Mode::Locked => ("passkey", true),
                Mode::Open { .. } => ("passkey", false),
            };
            return Ok(json!({"mode":mode,"locked":locked}));
        }
        match (&self.mode, op) {
            (Mode::Uninitialized | Mode::Legacy(_), "vault_init") => return self.init(),
            (Mode::Uninitialized | Mode::Legacy(_), "vault_pair") => {
                return self.pair(field(req, "code")?);
            }
            (Mode::Uninitialized | Mode::Legacy(_), "vault_setup") => {
                return self.activate(req, Some(field(req, "ticket")?));
            }
            (Mode::Legacy(_), "vault_activate") => return self.activate(req, None),
            (Mode::Uninitialized | Mode::Legacy(_), _)
            | (_, "vault_init" | "vault_pair" | "vault_setup" | "vault_activate") => {
                return Err("conflict");
            }
            (_, "vault_unlock") => return self.unlock(&material(req, "key")?),
            _ => {}
        }
        let hash = self.mode.authenticate(req)?;
        match op {
            "vault_lock" => {
                self.mode = Mode::Locked;
                self.locks.send_replace(());
            }
            "vault_logout" => {
                if let Mode::Open { sessions, .. } = &mut self.mode {
                    sessions.retain(|s| s.hash.as_ref() != hash.as_ref());
                }
            }
            _ => return self.manage_slots(op, req, hash),
        }
        Ok(json!({"done": true}))
    }

    /// Replace any previous code or ticket with a single local owner challenge.
    fn init(&mut self) -> Result<Value, &'static str> {
        let code = hex(&random_key()?[..8])?;
        self.pairing = Some(Pairing::Code {
            proof: Proof::new(&code),
            attempts: 5,
        });
        let mut reply = json!({"expires_in": CODE_LIFETIME.as_secs()});
        reply["code"] = Value::String(code);
        Ok(reply)
    }

    /// Redeem a live code once. A replay never invalidates the resulting ticket.
    fn pair(&mut self, code: &str) -> Result<Value, &'static str> {
        let Some(Pairing::Code { proof, attempts }) = &mut self.pairing else {
            return Err(FORBIDDEN);
        };
        if !proof.live(CODE_LIFETIME) {
            self.pairing = None;
            return Err(FORBIDDEN);
        }
        if !proof.matches(code) {
            *attempts -= 1;
            if *attempts == 0 {
                self.pairing = None;
            }
            return Err(FORBIDDEN);
        }
        let ticket = hex(&*random_key()?)?;
        self.pairing = Some(Pairing::Ticket(Proof::new(&ticket)));
        let mut reply = json!({"expires_in": TICKET_LIFETIME.as_secs()});
        reply["ticket"] = Value::String(ticket);
        Ok(reply)
    }

    /// Consume a verified setup ticket before attempting a write. Neither setup
    /// nor legacy activation may enroll that proof as public or secret material.
    fn activate(&mut self, req: &Value, token: Option<&str>) -> Result<Value, &'static str> {
        let ticket = match &self.pairing {
            Some(Pairing::Ticket(ticket)) if ticket.live(TICKET_LIFETIME) => Some(ticket),
            _ => None,
        };
        let aliases_ticket = ticket.is_some_and(|ticket| {
            ["id", "key", "recovery"].iter().any(|name| {
                req[*name]
                    .as_str()
                    .is_some_and(|value| ticket.matches(value))
            })
        });
        if let Some(token) = token {
            if !ticket.is_some_and(|ticket| ticket.matches(token)) {
                return Err(FORBIDDEN);
            }
            self.pairing = None;
        }
        if aliases_ticket {
            return Err(INVALID);
        }
        let id = material(req, "id")?;
        let wrapping = material(req, "key")?;
        let recovery = material(req, "recovery")?;
        if id == wrapping
            || id == recovery
            || wrapping == recovery
            || matches!(&self.mode, Mode::Legacy(master) if [&id, &wrapping, &recovery].contains(&master))
        {
            return Err(INVALID);
        }
        let state = match self.mode {
            Mode::Uninitialized if token.is_some() => State::default(),
            Mode::Legacy(_) => self.load()?,
            _ => return Err("conflict"),
        };
        let key = random_key()?;
        let slots = Slots::new(*id, &wrapping, &recovery, &key)?;
        let mut mode = Mode::Open {
            key,
            slots,
            sessions: VecDeque::new(),
        };
        let reply = mode.issue()?;
        self.commit(mode, &state)?;
        Ok(reply)
    }

    /// Recheck all authenticated bytes from disk before issuing a session, even while open.
    fn unlock(&mut self, wrapping: &Key) -> Result<Value, &'static str> {
        let mut bytes = self.read()?;
        let slots = Slots::parse(&bytes)?;
        let header = slots.header();
        let key = slots.unlock(wrapping).ok_or(FORBIDDEN)?;
        envelope::decrypt(&key, &header, &mut bytes)?;
        if let Mode::Open { slots: current, .. } = &self.mode {
            if current.header() != header {
                return Err(UNAVAILABLE);
            }
            return self.mode.issue();
        }
        let mut mode = Mode::Open {
            key,
            slots,
            sessions: VecDeque::new(),
        };
        let reply = mode.issue()?;
        self.mode = mode;
        Ok(reply)
    }

    /// Reject enrollment of any live bearer before staging slot edits and revocations.
    /// Authentication has already pruned expired sessions under the same vault lock.
    fn manage_slots(&mut self, op: &str, req: &Value, hash: Digest) -> Result<Value, &'static str> {
        let Mode::Open {
            key,
            slots,
            sessions,
        } = &self.mode
        else {
            return Err(FORBIDDEN);
        };
        if matches!(op, "vault_add" | "vault_recovery") {
            for value in ["id", "key", "recovery"]
                .iter()
                .filter_map(|name| req[*name].as_str())
            {
                let candidate = proof_hash(value);
                if sessions
                    .iter()
                    .any(|s| s.hash.as_ref() == candidate.as_ref())
                {
                    return Err("conflict");
                }
            }
        }
        let state = self.load()?;
        let mut slots = slots.clone();
        let mut sessions = sessions.clone();
        match op {
            "vault_keys" => {
                let ids = slots
                    .ids()
                    .map(|id| hex(id))
                    .collect::<Result<Vec<_>, _>>()?;
                return Ok(json!({"ids": ids}));
            }
            "vault_add" => {
                slots.enroll(Some(&material(req, "id")?), &material(req, "key")?, key)?
            }
            "vault_remove" => slots.remove(&material(req, "id")?)?,
            "vault_recovery" => slots.enroll(None, &material(req, "recovery")?, key)?,
            _ => return Err(INVALID),
        }
        if op != "vault_add" {
            sessions.retain(|s| s.hash.as_ref() == hash.as_ref());
        }
        self.commit(
            Mode::Open {
                key: key.clone(),
                slots,
                sessions,
            },
            &state,
        )?;
        Ok(json!({"done": true}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simulate expiry on each clock without waiting or refreshing on bad attempts.
    #[test]
    fn setup_proofs_have_absolute_deadlines() -> Result<(), &'static str> {
        let parent = tempfile::tempdir().map_err(unavailable)?;
        let mut vault = Vault::open(&parent.path().join("state"), None)?;
        let code = "ab".repeat(8);
        let ticket = "cd".repeat(32);
        let setup = json!({"op":"vault_setup","ticket":ticket,
            "id":"01".repeat(32),"key":"02".repeat(32),"recovery":"03".repeat(32)});
        for wall in [false, true] {
            let mut challenge = Proof::new(&code);
            let mut bearer = Proof::new(&ticket);
            if wall {
                challenge.issued -= CODE_LIFETIME;
                bearer.issued -= TICKET_LIFETIME;
            } else {
                challenge.start -= CODE_LIFETIME;
                bearer.start -= TICKET_LIFETIME;
            }
            vault.pairing = Some(Pairing::Code {
                proof: challenge,
                attempts: 5,
            });
            assert_eq!(vault.pair(&code).err(), Some(FORBIDDEN));
            vault.pairing = Some(Pairing::Ticket(bearer));
            assert_eq!(vault.apply(1, true, &setup).err(), Some(FORBIDDEN));
        }
        Ok(())
    }

    /// A valid ticket authorizes one setup attempt and cannot become an ID or unwrap key.
    #[test]
    fn setup_rejects_ticket_aliases_and_replay() -> Result<(), &'static str> {
        let parent = tempfile::tempdir().map_err(unavailable)?;
        let mut vault = Vault::open(&parent.path().join("state"), None)?;
        for name in ["id", "key", "recovery"] {
            let challenge = vault.init()?;
            let proof = vault.pair(field(&challenge, "code")?)?;
            let setup = json!({"op":"vault_setup","ticket":proof["ticket"],
                "id":"01".repeat(32),"key":"02".repeat(32),"recovery":"03".repeat(32)});
            let mut alias = setup.clone();
            alias[name] = proof["ticket"].clone();
            assert_eq!(vault.apply(1, true, &alias).err(), Some(INVALID));
            assert_eq!(vault.apply(1, true, &setup).err(), Some(FORBIDDEN));
        }
        Ok(())
    }

    /// Neither a recent use nor wall-clock adjustment can extend a session.
    #[test]
    fn sessions_expire_and_evict_oldest() -> Result<(), &'static str> {
        let key = random_key()?;
        let slots = Slots::new([1; 32], &random_key()?, &random_key()?, &key)?;
        let mut mode = Mode::Open {
            key,
            slots,
            sessions: VecDeque::new(),
        };
        let first = mode.issue()?;
        for _ in 0..MAX_SESSIONS {
            mode.issue()?;
        }
        assert_eq!(mode.authenticate(&first).err(), Some(FORBIDDEN));

        let wall = mode.issue()?;
        let monotonic = mode.issue()?;
        mode.authenticate(&wall)?;
        mode.authenticate(&monotonic)?;
        if let Mode::Open { sessions, .. } = &mut mode {
            sessions[0].start -= LIFETIME;
            sessions[1].issued -= LIFETIME;
        }
        assert_eq!(mode.authenticate(&wall).err(), Some(FORBIDDEN));
        assert_eq!(mode.authenticate(&monotonic).err(), Some(FORBIDDEN));
        Ok(())
    }
}
