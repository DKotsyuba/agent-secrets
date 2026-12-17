//! The v2 header is the version, a one-byte slot count, then fixed-size
//! (ID, nonce, wrapped DEK, tag) records. The first, all-zero ID denotes
//! recovery. Each wrap authenticates the version and ID. The state AEAD
//! authenticates the entire header, including order and membership.

use super::{FORMAT, State, UNAVAILABLE, unavailable};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

const VERSION: &[u8] = b"agent-secrets/v2";
const MAX_PASSKEYS: usize = 8;
const OVERHEAD: usize = aead::NONCE_LEN + 16;
const SLOT_SIZE: usize = 32 + 32 + OVERHEAD;
const RECOVERY: [u8; 32] = [0; 32];

pub(super) type Key = Zeroizing<[u8; 32]>;

/// Obtain a fresh 256-bit key or capability without a persistent copy.
pub(super) fn random_key() -> Result<Key, &'static str> {
    let mut key = Zeroizing::new([0; 32]);
    SystemRandom::new().fill(&mut *key).map_err(unavailable)?;
    Ok(key)
}

/// Expand the key only for the current AEAD operation.
fn cipher(key: &Key) -> Result<aead::LessSafeKey, &'static str> {
    let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &**key).map_err(unavailable)?;
    Ok(aead::LessSafeKey::new(key))
}

/// Encrypt in place and return the fresh nonce and detached tag.
fn seal(
    key: &Key,
    aad: &[u8],
    data: &mut [u8],
) -> Result<([u8; aead::NONCE_LEN], aead::Tag), &'static str> {
    let mut nonce = [0; aead::NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).map_err(unavailable)?;
    let tag = cipher(key)?
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad),
            data,
        )
        .map_err(unavailable)?;
    Ok((nonce, tag))
}

/// Open a bounded nonce || ciphertext || tag buffer, exposing only authenticated bytes.
fn open<'a>(key: &Key, aad: &[u8], bytes: &'a mut [u8]) -> Result<&'a [u8], &'static str> {
    let (nonce, data) = bytes
        .split_at_mut_checked(aead::NONCE_LEN)
        .ok_or(UNAVAILABLE)?;
    let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(unavailable)?;
    cipher(key)?
        .open_in_place(nonce, aead::Aad::from(aad), data)
        .map(|plain| &*plain)
        .map_err(unavailable)
}

/// Legacy files have no header. Their random nonce begins at offset zero.
fn state_aad(header: &[u8]) -> &[u8] {
    if header.is_empty() { FORMAT } else { header }
}

/// Authenticate the expected header and the full snapshot before deserialization.
pub(super) fn decrypt(key: &Key, header: &[u8], bytes: &mut [u8]) -> Result<State, &'static str> {
    let (actual, body) = bytes
        .split_at_mut_checked(header.len())
        .ok_or(UNAVAILABLE)?;
    if actual != header {
        return Err(UNAVAILABLE);
    }
    let plain = open(key, state_aad(header), body)?;
    serde_json::from_slice(plain).map_err(unavailable)
}

/// Serialize the complete state once and encrypt before any file is created.
pub(super) fn encrypt(
    key: &Key,
    header: &[u8],
    state: &State,
) -> Result<([u8; aead::NONCE_LEN], Zeroizing<Vec<u8>>), &'static str> {
    let mut body = Zeroizing::new(serde_json::to_vec(state).map_err(unavailable)?);
    let (nonce, tag) = seal(key, state_aad(header), &mut body)?;
    body.extend_from_slice(tag.as_ref());
    Ok((nonce, body))
}

/// One independent wrapping of the same vault key. The ID is public.
#[derive(Clone)]
struct Slot {
    id: [u8; 32],
    wrapped: [u8; 32 + OVERHEAD],
}

impl Slot {
    /// Domain-separate recovery and each passkey by its reserved or public ID.
    fn aad(id: &[u8; 32]) -> Vec<u8> {
        [VERSION, id].concat()
    }

    /// Wrap in a temporary buffer that is cleared even on encryption failure.
    fn new(id: [u8; 32], wrapping: &Key, key: &Key) -> Result<Self, &'static str> {
        let mut data = key.clone();
        let (nonce, tag) = seal(wrapping, &Self::aad(&id), &mut *data)?;
        let mut wrapped = [0; 32 + OVERHEAD];
        let (prefix, rest) = wrapped.split_at_mut(aead::NONCE_LEN);
        prefix.copy_from_slice(&nonce);
        rest[..32].copy_from_slice(&*data);
        rest[32..].copy_from_slice(tag.as_ref());
        Ok(Self { id, wrapped })
    }

    /// Try a candidate wrapping key without retaining decrypted slot bytes.
    fn unwrap_key(&self, wrapping: &Key) -> Option<Key> {
        let mut bytes = Zeroizing::new(self.wrapped);
        let plain = open(wrapping, &Self::aad(&self.id), &mut *bytes).ok()?;
        Some(Zeroizing::new(plain.try_into().ok()?))
    }
}

/// A bounded table containing recovery and at least one passkey.
#[derive(Clone)]
pub(super) struct Slots(Vec<Slot>);

impl Slots {
    /// Create both required slots for a newly generated data key.
    pub(super) fn new(
        id: [u8; 32],
        wrapping: &Key,
        recovery: &Key,
        key: &Key,
    ) -> Result<Self, &'static str> {
        Ok(Self(vec![
            Slot::new(RECOVERY, recovery, key)?,
            Slot::new(id, wrapping, key)?,
        ]))
    }

    /// Check framing before unlock. Only authenticated state can validate this table.
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let (&count, rest) = bytes
            .strip_prefix(VERSION)
            .and_then(|b| b.split_first())
            .ok_or(UNAVAILABLE)?;
        let count = usize::from(count);
        if !(2..=MAX_PASSKEYS + 1).contains(&count) || rest.len() <= count * SLOT_SIZE + OVERHEAD {
            return Err(UNAVAILABLE);
        }
        let mut slots = Vec::with_capacity(count);
        for record in rest[..count * SLOT_SIZE].as_chunks::<SLOT_SIZE>().0 {
            let (id, wrapped) = record.split_at(32);
            let id = id.try_into().map_err(unavailable)?;
            if (id == RECOVERY) != slots.is_empty() || slots.iter().any(|slot: &Slot| slot.id == id)
            {
                return Err(UNAVAILABLE);
            }
            slots.push(Slot {
                id,
                wrapped: wrapped.try_into().map_err(unavailable)?,
            });
        }
        Ok(Self(slots))
    }

    /// Encode the exact authenticated prefix of a v2 snapshot.
    pub(super) fn header(&self) -> Vec<u8> {
        let mut bytes = VERSION.to_vec();
        bytes.push(self.0.len() as u8);
        for slot in &self.0 {
            bytes.extend_from_slice(&slot.id);
            bytes.extend_from_slice(&slot.wrapped);
        }
        bytes
    }

    /// List public identifiers in enrollment order, excluding recovery.
    pub(super) fn ids(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.0.iter().skip(1).map(|slot| &slot.id)
    }

    /// Always verify possession, even if a data key is already cached.
    pub(super) fn unlock(&self, wrapping: &Key) -> Option<Key> {
        self.0.iter().find_map(|slot| slot.unwrap_key(wrapping))
    }

    /// Detect public ID and secret reuse without storing wrapping-key fingerprints.
    pub(super) fn contains(&self, candidate: &Key) -> bool {
        self.ids().any(|id| id == &**candidate) || self.unlock(candidate).is_some()
    }

    /// Reject duplicate material and prevent exposing a wrapping key as a public ID.
    pub(super) fn enroll(
        &mut self,
        id: Option<&Key>,
        wrapping: &Key,
        key: &Key,
    ) -> Result<(), &'static str> {
        if self.contains(wrapping) {
            return Err("conflict");
        }
        if let Some(id) = id {
            if id == wrapping {
                return Err(super::INVALID);
            }
            if self.0.len() > MAX_PASSKEYS || self.contains(id) {
                return Err("conflict");
            }
            self.0.push(Slot::new(**id, wrapping, key)?);
        } else {
            self.0[0] = Slot::new(RECOVERY, wrapping, key)?;
        }
        Ok(())
    }

    /// Remove one passkey while preserving recovery and the last passkey.
    pub(super) fn remove(&mut self, id: &Key) -> Result<(), &'static str> {
        let index = self
            .ids()
            .position(|existing| existing == &**id)
            .ok_or("not_found")?;
        if self.0.len() == 2 {
            return Err("conflict");
        }
        self.0.remove(index + 1);
        Ok(())
    }
}
