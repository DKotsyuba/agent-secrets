//! Owner-only vault control. The daemon holds one mutex across proof checks,
//! snapshot replacement and session changes. No proof enters the audit log.

use super::{
    FORBIDDEN, INVALID, UNAVAILABLE, Vault,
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
const MAX_SESSIONS: usize = 256;

/// The only long-lived secret is the current encryption key. Lock drops it.
pub(super) enum Mode {
    Legacy(Key),
    Locked,
    Open {
        key: Key,
        slots: Slots,
        sessions: VecDeque<Session>,
    },
}

impl Mode {
    /// Pin the authenticated header while open and refuse access while locked.
    pub(super) fn encryption(&self) -> Result<(&Key, Vec<u8>), &'static str> {
        match self {
            Self::Legacy(key) => Ok((key, Vec::new())),
            Self::Open { key, slots, .. } => Ok((key, slots.header())),
            Self::Locked => Err(UNAVAILABLE),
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
        let token = hex(&raw)?;
        sessions.push_front(Session {
            hash: session_hash(&token),
            start: Instant::now(),
            issued: SystemTime::now(),
        });
        sessions.truncate(MAX_SESSIONS);
        let mut reply = json!({"session": null});
        reply["session"] = Value::String(token);
        Ok(reply)
    }

    /// Check both clocks to bound lifetime across suspend or wall-clock adjustments.
    fn authenticate(&mut self, req: &Value) -> Result<Digest, &'static str> {
        let Self::Open { sessions, .. } = self else {
            return Err(FORBIDDEN);
        };
        let token: &str = field(req, "session")?;
        let hash = session_hash(token);
        sessions.retain(|s| {
            s.start.elapsed() < LIFETIME && s.issued.elapsed().is_ok_and(|age| age < LIFETIME)
        });
        if !sessions.iter().any(|s| s.hash.as_ref() == hash.as_ref()) {
            return Err(FORBIDDEN);
        }
        Ok(hash)
    }
}

/// Ephemeral proof verifier, never persisted or refreshed on use.
#[derive(Clone)]
pub(super) struct Session {
    hash: Digest,
    start: Instant,
    issued: SystemTime,
}

/// Hash the canonical wire spelling for both authentication and alias checks.
fn session_hash(token: &str) -> Digest {
    digest::digest(&SHA256, token.as_bytes())
}

/// Encode a fixed-size public ID or newly issued session in canonical wire form.
fn hex(bytes: &[u8; 32]) -> Result<String, &'static str> {
    let mut result = String::with_capacity(64);
    for byte in bytes {
        write!(result, "{byte:02x}").map_err(unavailable)?;
    }
    Ok(result)
}

/// The wire alphabet shared by public IDs, session tokens and secret material.
pub(crate) fn valid_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Restrict Hub to credential administration, excluding raw use and nested wrappers.
pub(crate) fn hub_request(req: &Value) -> Result<&Value, &'static str> {
    let inner = req.get("request").ok_or(INVALID)?;
    match inner["op"].as_str() {
        Some("list" | "audit" | "put" | "grant" | "rotate" | "revoke") => Ok(inner),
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
        self.apply(uid, true, hub_request(req)?)
    }

    /// Dispatch validated owner control requests without changing credential grants.
    pub(super) fn control(&mut self, op: &str, req: &Value) -> Result<Value, &'static str> {
        match op {
            "vault_status" => {
                return Ok(json!({
                    "mode": if matches!(self.mode, Mode::Legacy(_)) { "legacy" } else { "passkey" },
                    "locked": matches!(self.mode, Mode::Locked),
                }));
            }
            "vault_activate" => return self.activate(req),
            _ if matches!(self.mode, Mode::Legacy(_)) => return Err("conflict"),
            "vault_unlock" => return self.unlock(&material(req, "key")?),
            _ => {}
        }
        let hash = self.mode.authenticate(req)?;
        match op {
            "vault_lock" => self.mode = Mode::Locked,
            "vault_logout" => {
                if let Mode::Open { sessions, .. } = &mut self.mode {
                    sessions.retain(|s| s.hash.as_ref() != hash.as_ref());
                }
            }
            _ => return self.manage_slots(op, req, hash),
        }
        Ok(json!({"done": true}))
    }

    /// Authenticate legacy state first, then replace it with a fresh DEK and two wraps.
    fn activate(&mut self, req: &Value) -> Result<Value, &'static str> {
        let Mode::Legacy(master) = &self.mode else {
            return Err("conflict");
        };
        let id = material(req, "id")?;
        let wrapping = material(req, "key")?;
        let recovery = material(req, "recovery")?;
        if id == wrapping
            || id == recovery
            || wrapping == recovery
            || [&id, &wrapping, &recovery].contains(&master)
        {
            return Err(INVALID);
        }
        let state = self.load()?;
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
                let candidate = session_hash(value);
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
                let ids = slots.ids().map(hex).collect::<Result<Vec<_>, _>>()?;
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
