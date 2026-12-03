//! Hidden-volume deniability: without the hidden password, a container with a
//! hidden volume must look exactly like one without.

use vnmcore::container::{CipherAlgorithm, DATA_AREA_OFFSET, SLOT_SIZE, TAIL_SIZE};
use vnmcore::error::VnmError;
use vnmcore::fs::container::{HiddenVolumeOptions, OpenCredential, VnmContainer};
use vnmcore::storage::vault_fs::{DirEntry, FileDataBlock};
use vnmcore::storage::{NodeKind, VaultNode};

const MB: u64 = 1024 * 1024;

fn tmp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("vnm_den_{name}_{}.vnm", std::process::id()))
}

fn create(name: &str, size: u64, hidden: bool, cipher: CipherAlgorithm) -> std::path::PathBuf {
    let path = tmp(name);
    let _ = std::fs::remove_file(&path);
    let h = hidden.then(|| HiddenVolumeOptions {
        password: b"hidden-pass", size_bytes: 2 * MB, label: Some("H".into()), kdf_profile: "interactive",
    });
    VnmContainer::create(&path, b"outer-pass", size, cipher, "interactive", Some("O".into()), h).unwrap();
    path
}

/// Store a small file in the volume's root and flush.
fn put_file(c: &VnmContainer, name: &str, data: &[u8]) {
    let node = VaultNode::FileData(FileDataBlock { kind: NodeKind::FileData, data: data.to_vec() });
    let slot = c.write_node(&node).unwrap();
    c.dir_add(c.root_slot(), DirEntry { name: name.into(), slot, kind: NodeKind::FileData }).unwrap();
    c.flush().unwrap();
}

fn get_file(c: &VnmContainer, name: &str) -> Vec<u8> {
    let e = c.dir_entries(c.root_slot()).unwrap().into_iter().find(|e| e.name == name).unwrap();
    match c.read_node(e.slot).unwrap() { VaultNode::FileData(d) => d.data, _ => panic!() }
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &b in bytes { counts[b as usize] += 1; }
    let n = bytes.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / n; -p * p.log2() }).sum()
}

#[test]
fn file_size_does_not_depend_on_hidden_volume() {
    for cipher in [CipherAlgorithm::XChaCha20Poly1305, CipherAlgorithm::Triple] {
        let a = create("size_plain", 8 * MB, false, cipher);
        let b = create("size_hidden", 8 * MB, true, cipher);
        assert_eq!(std::fs::metadata(&a).unwrap().len(), std::fs::metadata(&b).unwrap().len());
        std::fs::remove_file(&a).ok();
        std::fs::remove_file(&b).ok();
    }
}

#[test]
fn outer_volume_claims_full_capacity() {
    let a = create("cap_plain", 8 * MB, false, CipherAlgorithm::XChaCha20Poly1305);
    let b = create("cap_hidden", 8 * MB, true, CipherAlgorithm::XChaCha20Poly1305);
    let ca = VnmContainer::open(&a, OpenCredential::Password(b"outer-pass")).unwrap();
    let cb = VnmContainer::open(&b, OpenCredential::Password(b"outer-pass")).unwrap();
    let file_size = std::fs::metadata(&b).unwrap().len();
    let total = (file_size - DATA_AREA_OFFSET - TAIL_SIZE) / SLOT_SIZE as u64;
    assert_eq!(ca.outer_slots, total);
    assert_eq!(cb.outer_slots, total);
    assert_eq!(ca.store.free.lock().unwrap().len(), cb.store.free.lock().unwrap().len());
    std::fs::remove_file(&a).ok();
    std::fs::remove_file(&b).ok();
}

#[test]
fn no_plaintext_marker_anywhere() {
    let path = create("marker", 8 * MB, true, CipherAlgorithm::Triple);
    {
        let o = VnmContainer::open(&path, OpenCredential::Password(b"outer-pass")).unwrap();
        put_file(&o, "o.txt", b"outer data");
        let h = VnmContainer::open(&path, OpenCredential::Password(b"hidden-pass")).unwrap();
        put_file(&h, "h.txt", b"hidden data");
    }
    let raw = std::fs::read(&path).unwrap();
    for marker in [b"VNMB".as_slice(), b"VNM1", b"VNM2", b"VNM3"] {
        assert!(raw.windows(4).all(|w| w != marker), "found {:?} in clear", std::str::from_utf8(marker));
    }
    std::fs::remove_file(&path).ok();
}

/// Every data slot — used by either volume or free — looks like random bytes.
#[test]
fn used_slots_look_like_free_slots() {
    let path = create("entropy", 8 * MB, true, CipherAlgorithm::XChaCha20Poly1305);
    {
        let o = VnmContainer::open(&path, OpenCredential::Password(b"outer-pass")).unwrap();
        put_file(&o, "zeros", &vec![0u8; 20_000]);
        let h = VnmContainer::open(&path, OpenCredential::Password(b"hidden-pass")).unwrap();
        put_file(&h, "zeros", &vec![0u8; 20_000]);
    }
    let raw = std::fs::read(&path).unwrap();
    let data = &raw[DATA_AREA_OFFSET as usize..raw.len() - TAIL_SIZE as usize];
    for (i, slot) in data.chunks(SLOT_SIZE).enumerate() {
        let e = shannon_entropy(slot);
        assert!(e > 7.98, "slot {i} entropy {e:.4} — distinguishable from random");
    }
    for (name, range) in [("hidden backup", 512..1024), ("hidden primary", raw.len() - 512..raw.len())] {
        let e = shannon_entropy(&raw[range]);
        assert!(e > 7.4, "{name} entropy {e:.4}");
    }
    std::fs::remove_file(&path).ok();
}

#[test]
fn protected_mode_keeps_hidden_volume_intact() {
    let path = create("protect", 8 * MB, true, CipherAlgorithm::XChaCha20Poly1305);
    {
        let h = VnmContainer::open(&path, OpenCredential::Password(b"hidden-pass")).unwrap();
        put_file(&h, "secret", b"hidden payload");
    }
    {
        // Fill the outer volume completely.
        let o = VnmContainer::open_protected(&path, OpenCredential::Password(b"outer-pass"), b"hidden-pass").unwrap();
        let node = VaultNode::FileData(FileDataBlock { kind: NodeKind::FileData, data: vec![7u8; 30_000] });
        let mut n = 0;
        loop {
            match o.write_node(&node) {
                Ok(_) => n += 1,
                Err(VnmError::NoSpaceLeft) => break,
                Err(e) => panic!("{e}"),
            }
        }
        assert!(n > 100, "outer volume should hold data, got {n} slots");
        o.flush().unwrap();
    }
    let h = VnmContainer::open(&path, OpenCredential::Password(b"hidden-pass")).unwrap();
    assert_eq!(get_file(&h, "secret"), b"hidden payload");
    drop(h);

    // The reservation is not persisted: an unprotected reopen sees the hidden
    // slots as free, exactly like free space.
    let o = VnmContainer::open(&path, OpenCredential::Password(b"outer-pass")).unwrap();
    assert!(o.store.free.lock().unwrap().len() >= 64, "hidden slots must read as free");
    std::fs::remove_file(&path).ok();
}

#[test]
fn protected_mode_rejects_wrong_hidden_password() {
    let path = create("protect_wrong", 8 * MB, true, CipherAlgorithm::XChaCha20Poly1305);
    let r = VnmContainer::open_protected(&path, OpenCredential::Password(b"outer-pass"), b"nope");
    assert!(matches!(r, Err(VnmError::HiddenVolumeNotFound)));
    let r = VnmContainer::open_protected(&path, OpenCredential::Password(b"hidden-pass"), b"hidden-pass");
    assert!(matches!(r, Err(VnmError::AuthenticationFailed)), "hidden password must not open the outer volume");
    std::fs::remove_file(&path).ok();
}

#[test]
fn protected_mode_detects_already_overwritten_hidden_volume() {
    let path = create("overwritten", 8 * MB, true, CipherAlgorithm::XChaCha20Poly1305);
    {
        let o = VnmContainer::open(&path, OpenCredential::Password(b"outer-pass")).unwrap();
        let node = VaultNode::FileData(FileDataBlock { kind: NodeKind::FileData, data: vec![1u8; 100] });
        while o.write_node(&node).is_ok() {}
        o.flush().unwrap();
    }
    let r = VnmContainer::open_protected(&path, OpenCredential::Password(b"outer-pass"), b"hidden-pass");
    assert!(matches!(r, Err(VnmError::CorruptedSlot(..))));
    std::fs::remove_file(&path).ok();
}

#[test]
fn v1_container_is_rejected_with_clear_error() {
    let path = tmp("v1");
    let mut raw = vec![0u8; 4 * MB as usize];
    raw[68..72].copy_from_slice(b"VNMB");
    std::fs::write(&path, &raw).unwrap();
    let r = VnmContainer::open(&path, OpenCredential::Password(b"x"));
    assert!(matches!(r, Err(VnmError::InvalidFormat(_))));
    std::fs::remove_file(&path).ok();
}
