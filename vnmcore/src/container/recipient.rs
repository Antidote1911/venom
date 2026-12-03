//! On-disk recipient slots — each stores K_master encrypted for one credential.
//!
//! Encrypted parts are sealed blocks (no plaintext marker) and unused bytes
//! are random, so a slot carries no recognisable structure.
//!
//! ## Password slot
//!
//! Password slots always use Triple encryption (strongest protection).
//!
//!   [0..32]   salt        — Argon2id salt, unique per slot
//!   [32]      kdf_profile — 0=interactive, 1=sensitive
//!   [33..33+E] sealed K_master   AAD: b"vnm:pw:v3" || container nonce || index
//!
//!   E = sealed_32(Triple) = 55+32+48 = 135  →  PW_SLOT_SIZE = 168
//!
//!   Other ciphers for reference:
//!     XChaCha20:      24+32+16 = 72
//!     DeoxysII:       15+32+16 = 63
//!     Serpent256-EAX: 16+32+16 = 64
//!
//! ## Hybrid key slot — X25519 + ML-KEM-1024
//!
//! No plaintext fingerprint: all slots tried blindly (recipient anonymity).
//!
//!   [0..32]      x25519_eph_pk [u8; 32]
//!   [32..1600]   mlkem_ct      [u8; 1568]
//!   [1600..1600+E] sealed K_master (container cipher)
//!                  AAD: b"vnm:key:v3" || container nonce || index
//!   [1600+E..KEY_SLOT_SIZE] random padding
//!
//!   KEY_SLOT_SIZE = 32 + 1568 + 135 = 1735 (Triple max)

use crate::{Result, VnmError};
use zeroize::Zeroizing;
use crate::container::CipherAlgorithm;
use crate::container::kdf_params_for_profile_id;
use crate::crypto::{derive_key, seal, open_into_32, seal_overhead, SEAL_OVERHEAD_MAX};
use crate::crypto::hybrid_kem::{HybridPublicKey, HybridPrivateKey, encapsulate, decapsulate};
use crate::crypto::hybrid_kem::X25519_PK_SIZE;
use crate::crypto::kem::CT_SIZE;
use crate::locked_memory::LockedMemory;

/// Maximum sealed 32-byte payload across all supported ciphers.
/// Triple = 55 (3 nonces) + 32 (plaintext) + 48 (3 tags) = 135
const SEALED_32_MAX: usize = SEAL_OVERHEAD_MAX + 32;

/// Sealed-32 size for a specific cipher.
fn sealed_32(cipher: CipherAlgorithm) -> usize {
    seal_overhead(cipher) + 32
}

pub const PW_SLOT_SIZE:  usize = 32 + 1 + SEALED_32_MAX;                    // 168
pub const KEY_SLOT_SIZE: usize = X25519_PK_SIZE + CT_SIZE + SEALED_32_MAX;  // 1735

const AAD_PW:  &[u8] = b"vnm:pw:v3";
const AAD_KEY: &[u8] = b"vnm:key:v3";
/// Format-2 labels, only used to recognise an old container and say so.
const AAD_PW_V2:  &[u8] = b"vnm:pw:v1";
const AAD_KEY_V2: &[u8] = b"vnm:key:v1";

/// Slot AAD: label || container nonce (outer header bytes 0..64) || slot
/// index.  A slot copied to another container or to another index no
/// longer decrypts.
fn slot_aad(label: &[u8], nonce: &[u8; 64], index: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(label.len() + 65);
    aad.extend_from_slice(label);
    aad.extend_from_slice(nonce);
    aad.push(index as u8);
    aad
}

fn legacy_error() -> VnmError {
    VnmError::InvalidFormat("format v2 container: no longer supported, copy its files into a new container".into())
}

/// Ciphers tried in order during blind decryption of key slots.
const ALL_CIPHERS: &[CipherAlgorithm] = &[
    CipherAlgorithm::XChaCha20Poly1305,
    CipherAlgorithm::DeoxysII256,
    CipherAlgorithm::Serpent256,
    CipherAlgorithm::Triple,
];

/// Try to open the sealed K_master at `enc_base` with every cipher and every
/// candidate nonce.  `Ok(None)`: not this credential.  `Err`: a format-2 slot.
fn open_k_master(
    key: &[u8; 32], slot: &[u8], enc_base: usize, label: &[u8], legacy_label: &[u8],
    nonces: &[[u8; 64]], index: usize,
) -> Result<Option<(LockedMemory<[u8; 32]>, CipherAlgorithm)>> {
    for &cipher in ALL_CIPHERS {
        let enc = &slot[enc_base..enc_base + sealed_32(cipher)];
        for nonce in nonces {
            let mut lm = LockedMemory::new([0u8; 32]);
            if open_into_32(key, cipher, &slot_aad(label, nonce, index), enc, &mut lm).is_ok() {
                return Ok(Some((lm, cipher)));
            }
        }
        let mut lm = LockedMemory::new([0u8; 32]);
        if open_into_32(key, cipher, legacy_label, enc, &mut lm).is_ok() {
            return Err(legacy_error());
        }
    }
    Ok(None)
}

// ── Password slot ─────────────────────────────────────────────────────────────

/// Encode password slot `index` of the container whose nonce is `nonce`.
pub fn encode_password_slot(
    k_master: &[u8; 32], password: &[u8], kdf_profile: u8, nonce: &[u8; 64], index: usize,
) -> Result<[u8; PW_SLOT_SIZE]> {
    let mut buf = [0u8; PW_SLOT_SIZE];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut buf); // padding stays random
    buf[32] = kdf_profile;
    let mut kdf = kdf_params_for_profile_id(kdf_profile);
    kdf.salt = hex::encode(&buf[0..32]);
    let dk  = derive_key(password, &kdf)?;
    let key = Zeroizing::new(dk.as_array_32().ok_or_else(|| VnmError::KdfError("unexpected key length".into()))?);
    let enc = seal(&key, CipherAlgorithm::Triple, &slot_aad(AAD_PW, nonce, index), k_master)?;
    buf[33..33 + enc.len()].copy_from_slice(&enc);
    Ok(buf)
}

/// Attempt to decrypt K_master from password slot `index` without knowing
/// the cipher.  Argon2id runs **once**; then each cipher (and each candidate
/// container nonce, normally one) is tried with a cheap AEAD check.
///
/// `Err(InvalidFormat)` if the password opens a format-2 slot.
pub fn try_password_slot(
    slot: &[u8; PW_SLOT_SIZE], password: &[u8], nonces: &[[u8; 64]], index: usize,
) -> Result<Option<(LockedMemory<[u8; 32]>, CipherAlgorithm)>> {
    let mut kdf = kdf_params_for_profile_id(slot[32]);
    kdf.salt = hex::encode(&slot[0..32]);
    let Ok(dk) = derive_key(password, &kdf) else { return Ok(None) };
    let Some(key) = dk.as_array_32().map(Zeroizing::new) else { return Ok(None) };
    open_k_master(&key, slot, 33, AAD_PW, AAD_PW_V2, nonces, index)
}

// ── Hybrid key slot (X25519 + ML-KEM-1024) ───────────────────────────────────

/// Encode key slot `index` of the container whose nonce is `nonce`.
pub fn encode_key_slot(
    k_master: &[u8; 32], recipient: &HybridPublicKey, cipher: CipherAlgorithm,
    nonce: &[u8; 64], index: usize,
) -> Result<[u8; KEY_SLOT_SIZE]> {
    let mut buf = [0u8; KEY_SLOT_SIZE];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut buf); // padding stays random
    let ct = encapsulate(recipient)?;
    buf[0..X25519_PK_SIZE].copy_from_slice(&ct.x25519_eph_pk);
    buf[X25519_PK_SIZE..X25519_PK_SIZE + CT_SIZE].copy_from_slice(&ct.mlkem_ct);
    let enc = seal(&ct.shared_secret, cipher, &slot_aad(AAD_KEY, nonce, index), k_master)?;
    let enc_start = X25519_PK_SIZE + CT_SIZE;
    buf[enc_start..enc_start + enc.len()].copy_from_slice(&enc);
    Ok(buf)
}

/// Attempt to decrypt K_master from key slot `index` without knowing the
/// cipher.  Decapsulation runs **once**, then every cipher is tried.
///
/// `Err(InvalidFormat)` if the key opens a format-2 slot.
pub fn try_key_slot(
    slot: &[u8; KEY_SLOT_SIZE], private: &HybridPrivateKey, nonces: &[[u8; 64]], index: usize,
) -> Result<Option<(LockedMemory<[u8; 32]>, CipherAlgorithm)>> {
    let x25519_eph_pk: &[u8; X25519_PK_SIZE] = slot[0..X25519_PK_SIZE].try_into().unwrap();
    let mlkem_ct:      &[u8; CT_SIZE]         = slot[X25519_PK_SIZE..X25519_PK_SIZE + CT_SIZE].try_into().unwrap();
    let Ok(shared) = decapsulate(private, x25519_eph_pk, mlkem_ct) else { return Ok(None) };
    open_k_master(&shared, slot, X25519_PK_SIZE + CT_SIZE, AAD_KEY, AAD_KEY_V2, nonces, index)
}
