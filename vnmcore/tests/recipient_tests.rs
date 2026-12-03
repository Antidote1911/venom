//! Format v3 recipient binding and master key rotation.

use vnmcore::container::{CipherAlgorithm, HEADER_REGION_SIZE, PW_SLOT_SIZE};
use vnmcore::error::VnmError;
use vnmcore::fs::container::{HiddenVolumeOptions, OpenCredential, Recipient, VnmContainer};
use vnmcore::hybrid_generate;
use vnmcore::storage::vault_fs::{DirEntry, FileDataBlock};
use vnmcore::storage::{NodeKind, VaultNode};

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

fn put(c: &VnmContainer, name: &str, data: &[u8]) {
    let node = VaultNode::FileData(FileDataBlock { kind: NodeKind::FileData, data: data.to_vec() });
    let slot = c.write_node(&node).unwrap();
    c.dir_add(c.root_slot(), DirEntry { name: name.into(), slot, kind: NodeKind::FileData }).unwrap();
    c.flush().unwrap();
}

fn get(c: &VnmContainer, name: &str) -> Vec<u8> {
    let e = c.dir_entries(c.root_slot()).unwrap().into_iter().find(|e| e.name == name).unwrap();
    match c.read_node(e.slot).unwrap() { VaultNode::FileData(d) => d.data, _ => panic!() }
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

#[test]
fn rotation_revokes_and_keeps_data_and_hidden_volume() {
    let a = create("rotate", true);
    let bob_key = hybrid_generate();
    let carol_key = hybrid_generate();
    {
        let c = VnmContainer::open(&a, pw(b"alice")).unwrap();
        put(&c, "doc", b"outer data");
        c.add_password_recipient(b"bob").unwrap();
        c.add_key_recipient(&carol_key.public).unwrap();
        let h = VnmContainer::open(&a, pw(b"hidden")).unwrap();
        put(&h, "secret", b"hidden data");
    }
    let old_slot0 = {
        let off = HEADER_REGION_SIZE as usize;
        std::fs::read(&a).unwrap()[off..off + PW_SLOT_SIZE].to_vec()
    };

    // Keep alice and a new key for bob; carol and bob's password are revoked.
    let c = VnmContainer::open(&a, pw(b"alice")).unwrap();
    c.rotate_master_key(&[Recipient::Password(b"alice"), Recipient::PublicKey(&bob_key.public)]).unwrap();

    assert!(!a.with_file_name(format!(".{}.rotate.tmp", a.file_name().unwrap().to_string_lossy())).exists());
    let c = VnmContainer::open(&a, pw(b"alice")).unwrap();
    assert_eq!(get(&c, "doc"), b"outer data");
    let r = c.list_recipients().unwrap();
    assert_eq!(r.iter().filter(|r| !r.is_key).count(), 1);
    assert_eq!(r.iter().filter(|r| r.is_key).count(), 1);
    drop(c);
    VnmContainer::open(&a, OpenCredential::PrivateKey(&bob_key)).unwrap();
    assert!(VnmContainer::open(&a, pw(b"bob")).is_err());
    assert!(VnmContainer::open(&a, OpenCredential::PrivateKey(&carol_key)).is_err());

    // Putting the old slot back (old K_master wrapped for alice) does not work.
    let mut raw = std::fs::read(&a).unwrap();
    let off = HEADER_REGION_SIZE as usize;
    let new_slot0 = raw[off..off + PW_SLOT_SIZE].to_vec();
    raw[off..off + PW_SLOT_SIZE].copy_from_slice(&old_slot0);
    std::fs::write(&a, &raw).unwrap();
    assert!(VnmContainer::open(&a, pw(b"alice")).is_err());
    raw[off..off + PW_SLOT_SIZE].copy_from_slice(&new_slot0);
    std::fs::write(&a, &raw).unwrap();

    let h = VnmContainer::open(&a, pw(b"hidden")).unwrap();
    assert_eq!(get(&h, "secret"), b"hidden data");
    std::fs::remove_file(&a).ok();
}

#[test]
fn rotation_refuses_empty_recipient_list_and_hidden_volume() {
    let a = create("rotate_bad", true);
    let c = VnmContainer::open(&a, pw(b"alice")).unwrap();
    assert!(c.rotate_master_key(&[]).is_err());
    VnmContainer::open(&a, pw(b"alice")).unwrap();
    let h = VnmContainer::open(&a, pw(b"hidden")).unwrap();
    assert!(h.rotate_master_key(&[Recipient::Password(b"x")]).is_err());
    std::fs::remove_file(&a).ok();
}
