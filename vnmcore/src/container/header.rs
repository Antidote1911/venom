//! On-disk container header — format version 3.
//!
//! ## Layout (512 bytes)
//!
//! Outer header:
//!   [0..64]    container nonce — random, set at creation and never changed;
//!              bound into the AAD of every recipient slot
//!   [64]       random byte
//!   [65]       kdf_profile_id (0=interactive, 1=sensitive)
//!   [66]       num_password_slots (u8 — max MAX_PASSWORD_SLOTS)
//!   [67]       random byte (key slots are not counted in clear)
//!   [68..512]  seal(K_master, cipher, AAD_OUTER || raw[0..68], body)
//!
//! The plaintext prefix [0..68] is part of the AAD: changing any of it makes
//! the header fail to decrypt.
//!
//! Hidden header (nothing in clear — indistinguishable from random bytes):
//!   [0..64]    Argon2id salt; the low bit of byte 0 is the KDF profile
//!   [64..68]   random bytes
//!   [68..512]  seal(K_hidden, cipher, AAD_HIDDEN || raw[0..68], body),
//!              K_hidden = Argon2id(hidden password, salt)
//!
//! The sealed block always fills [68..512]: body_len = 444 - seal_overhead.
//!
//! ## Header body plaintext
//!
//!   [0..4]    magic "VNM3"
//!   [4..8]    version u32 LE = 3
//!   [8..16]   data_area_offset u64 LE
//!   [16..24]  outer: total number of data slots (whole file capacity)
//!             hidden: number of hidden data slots
//!   [24..32]  hidden_start u64 LE (outer: 0; hidden: first slot of the hidden volume)
//!   [32..40]  root_slot u64 LE
//!   [40..48]  created_at u64 LE
//!   [48..112] label [u8; 64]
//!   [112..128] container_id [u8; 16]
//!   [128]     key_slot_mask u8 — bit j set = key slot j in use (outer only)
//!   [129..]   zero
//!
//! ## Header positions (file tail is always 1024 bytes)
//!
//!   Outer primary:  byte 0             Outer backup:  EOF - 1024
//!   Hidden primary: EOF - 512          Hidden backup: byte 512
//!   (both hidden positions hold random bytes when there is no hidden volume)
//!
//! ## Recipient area (immediately after HEADER_REGION_SIZE = 1024)
//!
//!   [1024 .. 1024 + MAX_PASSWORD_SLOTS * PW_SLOT_SIZE]   password slots
//!   [... .. ... + MAX_KEY_SLOTS * KEY_SLOT_SIZE]          ML-KEM slots
//!   DATA_AREA_OFFSET = 1024 + RECIPIENT_AREA_SIZE         first data slot

use rand::RngCore;

use crate::{Result, VnmError};
use crate::container::{CipherAlgorithm, kdf_params_for_profile};
use crate::crypto::{seal, open, seal_overhead, derive_key};
use crate::locked_memory::LockedMemory;

pub const HEADER_SIZE:        usize = 512;
pub const HEADER_REGION_SIZE: u64   = 1024;
pub const SLOT_SIZE:          usize = 32_768;

// Recipient area constants (fixed layout — no need to move data when adding/removing recipients)
pub const MAX_PASSWORD_SLOTS: usize = 8;
pub const MAX_KEY_SLOTS:      usize = 8;
pub const PW_SLOT_SIZE:       usize = super::recipient::PW_SLOT_SIZE;   // 168
pub const KEY_SLOT_SIZE:      usize = super::recipient::KEY_SLOT_SIZE;  // 1735
pub const RECIPIENT_AREA_SIZE: usize = MAX_PASSWORD_SLOTS * PW_SLOT_SIZE + MAX_KEY_SLOTS * KEY_SLOT_SIZE;
// = 8 * 168 + 8 * 1735 = 1344 + 13880 = 15224

/// Byte offset where slot 0 starts.
pub const DATA_AREA_OFFSET: u64 = HEADER_REGION_SIZE + RECIPIENT_AREA_SIZE as u64;
// = 1024 + 15224 = 16248

/// Bytes after the last data slot: outer backup header + hidden primary header.
pub const TAIL_SIZE: u64 = 1024;

pub const MAGIC:          &[u8; 4] = b"VNM3";
pub const FORMAT_VERSION: u32      = 3;

const SALT_LEN:     usize = 64;
const BODY_OFFSET:  usize = 68;   // after salt(64) + cipher(1) + profile(1) + n_pw(1) + n_key(1) = 68
/// Available bytes for the encrypted block inside the 512-byte header.
/// HEADER_SIZE - BODY_OFFSET = 512 - 68 = 444 bytes.
pub(crate) const BODY_AVAILABLE: usize = HEADER_SIZE - BODY_OFFSET;

/// Plaintext body length for a given cipher: the sealed body fills
/// BODY_AVAILABLE exactly.
pub(crate) fn body_len(cipher: CipherAlgorithm) -> usize {
    BODY_AVAILABLE - seal_overhead(cipher)
    // Triple:         444 - (55+48) = 341
    // XChaCha20:      444 - (24+16) = 404
    // DeoxysII:       444 - (15+16) = 413
    // Serpent256-EAX: 444 - (16+16) = 412
}

const AAD_OUTER:  &[u8] = b"vnm:header:outer:v3";
const AAD_HIDDEN: &[u8] = b"vnm:header:hidden:v3";

/// Header AAD: domain label followed by the whole plaintext prefix.
fn header_aad(label: &[u8], raw: &[u8; HEADER_SIZE]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(label.len() + BODY_OFFSET);
    aad.extend_from_slice(label);
    aad.extend_from_slice(&raw[..BODY_OFFSET]);
    aad
}

/// All ciphers, in the order they are probed when opening.
pub const ALL_CIPHERS: &[CipherAlgorithm] = &[
    CipherAlgorithm::XChaCha20Poly1305,
    CipherAlgorithm::DeoxysII256,
    CipherAlgorithm::Serpent256,
    CipherAlgorithm::Triple,
];

/// Decoded header metadata.
#[derive(Clone)]
pub struct HeaderPayload {
    pub cipher:            CipherAlgorithm,
    pub kdf_profile:       u8,
    pub num_password_slots: u8,
    /// Bit j set = key slot j holds a recipient (outer volume only).
    pub key_slot_mask:     u8,
    /// Outer: the container nonce (header bytes 0..64).  Hidden: the salt.
    pub nonce:             [u8; 64],
    /// outer: outer-only slot count; hidden: hidden slot count.
    pub outer_slots:       u64,
    /// outer: 0; hidden: first slot index of the hidden volume.
    pub hidden_start:      u64,
    pub root_slot:         u64,
    pub created_at:        u64,
    pub label:             [u8; 64],
    /// Unique container identifier used for anti-rollback tracking.
    /// All-zeros means "old container without rollback support".
    pub container_id:      [u8; 16],
}

fn encode_body(payload: &HeaderPayload) -> Vec<u8> {
    let mut body = vec![0u8; body_len(payload.cipher)];
    body[0..4].copy_from_slice(MAGIC);
    body[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    body[8..16].copy_from_slice(&DATA_AREA_OFFSET.to_le_bytes());
    body[16..24].copy_from_slice(&payload.outer_slots.to_le_bytes());
    body[24..32].copy_from_slice(&payload.hidden_start.to_le_bytes());
    body[32..40].copy_from_slice(&payload.root_slot.to_le_bytes());
    body[40..48].copy_from_slice(&payload.created_at.to_le_bytes());
    body[48..112].copy_from_slice(&payload.label);
    body[112..128].copy_from_slice(&payload.container_id);
    body[128] = payload.key_slot_mask;
    body
}

/// Encode + encrypt the outer header with K_master.  `payload.nonce` is
/// written as the container nonce.
pub fn encode_header(payload: &HeaderPayload, k_master: &[u8; 32]) -> Result<[u8; HEADER_SIZE]> {
    let mut buf = [0u8; HEADER_SIZE];
    rand::thread_rng().fill_bytes(&mut buf[..BODY_OFFSET]);
    buf[..SALT_LEN].copy_from_slice(&payload.nonce);
    buf[65] = payload.kdf_profile;
    buf[66] = payload.num_password_slots;

    let aad = header_aad(AAD_OUTER, &buf);
    let enc = seal(k_master, payload.cipher, &aad, &encode_body(payload))?;
    debug_assert_eq!(enc.len(), BODY_AVAILABLE);
    buf[BODY_OFFSET..].copy_from_slice(&enc);
    Ok(buf)
}

/// Encode the hidden header: a fresh salt (its low bit carries the KDF
/// profile), K_hidden = Argon2id(password, salt), sealed body.
/// Returns the header and K_hidden, which is also the hidden volume's master key.
pub fn encode_hidden_header(
    payload: &HeaderPayload, password: &[u8],
) -> Result<([u8; HEADER_SIZE], LockedMemory<[u8; 32]>)> {
    let mut buf = [0u8; HEADER_SIZE];
    rand::thread_rng().fill_bytes(&mut buf[..BODY_OFFSET]);
    buf[0] = (buf[0] & !1) | (payload.kdf_profile & 1);

    let key = derive_hidden_key(&buf, password)?;
    let aad = header_aad(AAD_HIDDEN, &buf);
    let enc = seal(&key, payload.cipher, &aad, &encode_body(payload))?;
    debug_assert_eq!(enc.len(), BODY_AVAILABLE);
    buf[BODY_OFFSET..].copy_from_slice(&enc);
    Ok((buf, key))
}

/// K_hidden = Argon2id(password, raw[0..64]), profile = low bit of raw[0].
pub fn derive_hidden_key(raw: &[u8; HEADER_SIZE], password: &[u8]) -> Result<LockedMemory<[u8; 32]>> {
    let mut kdf = kdf_params_for_profile(if raw[0] & 1 == 1 { "sensitive" } else { "interactive" });
    kdf.salt = hex::encode(&raw[0..SALT_LEN]);
    let dk  = derive_key(password, &kdf)?;
    let src = dk.as_bytes();
    if src.len() != 32 { return Err(VnmError::KdfError("unexpected key length".into())); }
    let mut lm = LockedMemory::new([0u8; 32]);
    lm.copy_from_slice(src);
    Ok(lm)
}

/// True if `raw` looks like a format-1 header (plaintext "VNMB" marker at
/// offset 68).  Formats 1 and 2 are no longer supported; a format-2
/// container is recognised from its recipient slots (see `recipient`).
pub fn is_v1_header(raw: &[u8; HEADER_SIZE]) -> bool {
    &raw[BODY_OFFSET..BODY_OFFSET + 4] == b"VNMB"
}

/// Decrypt a 512-byte header with its key (K_master for the outer header,
/// K_hidden for the hidden one).
pub fn decode_header(
    raw:       &[u8; HEADER_SIZE],
    key:       &[u8; 32],
    cipher:    CipherAlgorithm,
    is_hidden: bool,
) -> Result<HeaderPayload> {
    let (kdf_profile, num_pw) = if is_hidden { (raw[0] & 1, 1) } else { (raw[65], raw[66]) };

    let aad  = header_aad(if is_hidden { AAD_HIDDEN } else { AAD_OUTER }, raw);
    let body = open(key, cipher, &aad, &raw[BODY_OFFSET..BODY_OFFSET + BODY_AVAILABLE])
        .map_err(|_| VnmError::AuthenticationFailed)?;

    if body.len() < 129 { return Err(VnmError::InvalidFormat("header body too short".into())); }
    if &body[0..4] != MAGIC { return Err(VnmError::AuthenticationFailed); }
    let version = u32::from_le_bytes(body[4..8].try_into().unwrap());
    if version != FORMAT_VERSION {
        return Err(VnmError::InvalidFormat(format!("unsupported format version {version}")));
    }

    let outer_slots  = u64::from_le_bytes(body[16..24].try_into().unwrap());
    let hidden_start = u64::from_le_bytes(body[24..32].try_into().unwrap());
    let root_slot    = u64::from_le_bytes(body[32..40].try_into().unwrap());
    let created_at   = u64::from_le_bytes(body[40..48].try_into().unwrap());
    let mut label        = [0u8; 64];
    label.copy_from_slice(&body[48..112]);
    let mut container_id = [0u8; 16];
    container_id.copy_from_slice(&body[112..128]);

    let mut nonce = [0u8; 64];
    nonce.copy_from_slice(&raw[..SALT_LEN]);

    Ok(HeaderPayload { cipher, kdf_profile, num_password_slots: num_pw, key_slot_mask: body[128],
        nonce, outer_slots, hidden_start, root_slot, created_at, label, container_id })
}

/// Read the outer header's plaintext fields: kdf_profile, password slot count.  The cipher is never stored in clear: it is discovered by
/// trying all supported ciphers.
/// They are authenticated only once the header is decrypted (they are in its AAD).
pub fn read_header_plaintext(raw: &[u8; HEADER_SIZE]) -> (u8, u8) {
    (raw[65], raw[66]) // kdf_profile, num_password_slots
}

/// The outer header's container nonce (bytes 0..64).
pub fn container_nonce(raw: &[u8; HEADER_SIZE]) -> [u8; 64] {
    let mut n = [0u8; 64];
    n.copy_from_slice(&raw[..SALT_LEN]);
    n
}

/// Hardcoded Argon2id parameters per profile ID.
pub fn kdf_params_for_profile_id(profile_id: u8) -> crate::container::KdfParams {
    kdf_params_for_profile(
        if profile_id == 1 { "sensitive" } else { "interactive" }
    )
}
