//! Format v3 recipient binding.

use vnmcore::container::{CipherAlgorithm, HEADER_REGION_SIZE, PW_SLOT_SIZE};
use vnmcore::error::VnmError;
use vnmcore::fs::container::{HiddenVolumeOptions, OpenCredential, VnmContainer};
use vnmcore::hybrid_generate;

const MB: u64 = 1024 * 1024;

fn tmp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("vnm_rcp_{name}_{}.vnm", std::process::id()))
}

fn create(name: &str, hidden: bool) -> std::path::PathBuf {
    let path = tmp(name);
    let _ = std::fs::remove_file(&path);
    let h = hidden.then_some(HiddenVolumeOptions {
        password: b"hidden", size_bytes: MB, label: None, kdf_profile: "interactive",
    });
    VnmContainer::create(&path, b"alice", 8 * MB, CipherAlgorithm::XChaCha20Poly1305,
        "interactive", None, h).unwrap();
    path
}

fn pw(p: &'static [u8]) -> OpenCredential<'static> { OpenCredential::Password(p) }

/// A password slot copied from another container does not open this one.
#[test]
fn password_slot_is_bound_to_its_container() {
    let a = create("bind_a", false);
    let b = tmp("bind_b");
    let _ = std::fs::remove_file(&b);
    VnmContainer::create(&b, b"bob", 8 * MB, CipherAlgorithm::XChaCha20Poly1305, "interactive", None, None).unwrap();
    let off = HEADER_REGION_SIZE as usize;
    let slot_a = std::fs::read(&a).unwrap()[off..off + PW_SLOT_SIZE].to_vec();
    let mut raw_b = std::fs::read(&b).unwrap();
    raw_b[off..off + PW_SLOT_SIZE].copy_from_slice(&slot_a);
    std::fs::write(&b, &raw_b).unwrap();
    assert!(matches!(VnmContainer::open(&b, pw(b"alice")), Err(VnmError::AuthenticationFailed)));
    std::fs::remove_file(&a).ok();
    std::fs::remove_file(&b).ok();
}

/// A password slot moved to another index does not open.
#[test]
fn password_slot_is_bound_to_its_index() {
    let a = create("bind_idx", false);
    let c = VnmContainer::open(&a, pw(b"alice")).unwrap();
    c.add_password_recipient(b"bob").unwrap();
    drop(c);
    let off = HEADER_REGION_SIZE as usize;
    let mut raw = std::fs::read(&a).unwrap();
    let (s0, s1) = raw[off..off + 2 * PW_SLOT_SIZE].split_at_mut(PW_SLOT_SIZE);
    s0.swap_with_slice(s1);
    std::fs::write(&a, &raw).unwrap();
    assert!(VnmContainer::open(&a, pw(b"alice")).is_err());
    assert!(VnmContainer::open(&a, pw(b"bob")).is_err());
    std::fs::remove_file(&a).ok();
}

/// Changing a plaintext header field (password slot count) breaks the header.
#[test]
fn plaintext_header_fields_are_authenticated() {
    let a = create("auth_hdr", false);
    let mut raw = std::fs::read(&a).unwrap();
    raw[66] = 2; // claims two password slots
    let len = raw.len();
    raw[len - 1024 + 66] = 2; // same in the backup
    std::fs::write(&a, &raw).unwrap();
    assert!(VnmContainer::open(&a, pw(b"alice")).is_err());
    std::fs::remove_file(&a).ok();
}

/// Key recipients: removal leaves the other slots in place, and a freed slot
/// is reused.
#[test]
fn key_recipients_add_remove_without_moving() {
    let a = create("keys", false);
    let (k1, k2, k3) = (hybrid_generate(), hybrid_generate(), hybrid_generate());
    let c = VnmContainer::open(&a, pw(b"alice")).unwrap();
    c.add_key_recipient(&k1.public).unwrap();
    c.add_key_recipient(&k2.public).unwrap();
    c.remove_key_recipient(0).unwrap();
    let keys: Vec<usize> = c.list_recipients().unwrap().iter().filter(|r| r.is_key).map(|r| r.slot_index).collect();
    assert_eq!(keys, vec![1]);
    c.add_key_recipient(&k3.public).unwrap(); // reuses slot 0
    drop(c);
    assert!(VnmContainer::open(&a, OpenCredential::PrivateKey(&k1)).is_err());
    VnmContainer::open(&a, OpenCredential::PrivateKey(&k2)).unwrap();
    VnmContainer::open(&a, OpenCredential::PrivateKey(&k3)).unwrap();
    std::fs::remove_file(&a).ok();
}
