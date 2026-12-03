//! Crash consistency and incremental Merkle tree.

use vnmcore::container::{CipherAlgorithm, DATA_AREA_OFFSET, SLOT_SIZE};
use vnmcore::error::VnmError;
use vnmcore::fs::container::{OpenCredential, VnmContainer};
use vnmcore::storage::merkle::compute_merkle_root;
use vnmcore::storage::vault_fs::{DirEntry, FileDataBlock};
use vnmcore::storage::{NodeKind, VaultNode};

const MB: u64 = 1024 * 1024;
const PW: OpenCredential<'static> = OpenCredential::Password(b"pw");

fn tmp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("vnm_rob_{name}_{}.vnm", std::process::id()))
}

fn create(name: &str) -> (std::path::PathBuf, VnmContainer) {
    let path = tmp(name);
    let _ = std::fs::remove_file(&path);
    let c = VnmContainer::create(&path, b"pw", 8 * MB, CipherAlgorithm::XChaCha20Poly1305,
        "interactive", None, None).unwrap();
    (path, c)
}

fn put(c: &VnmContainer, name: &str, byte: u8) -> u64 {
    let node = VaultNode::FileData(FileDataBlock { kind: NodeKind::FileData, data: vec![byte; 1000] });
    let slot = c.write_node(&node).unwrap();
    c.dir_add(c.root_slot(), DirEntry { name: name.into(), slot, kind: NodeKind::FileData }).unwrap();
    slot
}

fn get(c: &VnmContainer, name: &str) -> Option<u8> {
    let e = c.dir_entries(c.root_slot()).unwrap().into_iter().find(|e| e.name == name)?;
    match c.read_node(e.slot).unwrap() { VaultNode::FileData(d) => Some(d.data[0]), _ => None }
}

/// The incremental root (from in-memory leaves) equals a full recompute
/// from disk, after writes, rewrites and frees.
#[test]
fn incremental_merkle_root_matches_full_recompute() {
    let (path, c) = create("merkle_inc");
    let mut slots = vec![];
    for i in 0..40 { slots.push(put(&c, &format!("f{i}"), i as u8)); }
    c.flush().unwrap();
    for i in (0..40).step_by(3) {
        c.update_node(slots[i], &VaultNode::FileData(FileDataBlock { kind: NodeKind::FileData, data: vec![9; 50] })).unwrap();
    }
    for i in (1..40).step_by(4) {
        c.dir_remove(c.root_slot(), |e| e.name == format!("f{i}")).unwrap();
        c.free_node(slots[i]).unwrap();
    }
    c.flush().unwrap();

    let free: std::collections::HashSet<u64> = c.store.free.lock().unwrap().iter().copied().collect();
    let used: Vec<u64> = (c.store.slot_start..c.store.slot_limit)
        .filter(|s| *s != 0 && !free.contains(s)).collect();
    let mut f = std::fs::File::open(&path).unwrap();
    let full = compute_merkle_root(&mut f, &used).unwrap();
    assert_ne!(full, [0u8; 32]);
    assert_eq!(c.store.merkle_root(), full, "incremental root differs from full recompute");
    drop(c);

    // Opening verifies the stored root against a full recompute from disk.
    VnmContainer::open(&path, PW).unwrap();
    std::fs::remove_file(&path).ok();
}

/// Writes after the last checkpoint, then a crash: the normal open refuses
/// (stored root no longer matches), open_recover repairs, data written before
/// the crash and reachable from the root is kept.
#[test]
fn crash_after_writes_is_recoverable() {
    let (path, c) = create("crash");
    put(&c, "before", 1);
    c.flush().unwrap();
    put(&c, "after", 2); // rewrites the root directory slot in place
    drop(c); // crash: no flush

    assert!(matches!(VnmContainer::open(&path, PW), Err(VnmError::MerkleIntegrityFailure)));
    let c = VnmContainer::open_recover(&path, PW).unwrap();
    assert_eq!(get(&c, "before"), Some(1));
    assert_eq!(get(&c, "after"), Some(2));
    let free_after_recover = c.store.free.lock().unwrap().len();
    drop(c);

    // Repaired state was persisted: a normal open now works and agrees.
    let c = VnmContainer::open(&path, PW).unwrap();
    assert_eq!(c.store.free.lock().unwrap().len(), free_after_recover);
    assert_eq!(get(&c, "after"), Some(2));
    std::fs::remove_file(&path).ok();
}

/// A torn allocation block must not make every slot look free.
#[test]
fn torn_allocation_block_is_detected_and_rebuilt() {
    let (path, c) = create("torn");
    for i in 0..10 { put(&c, &format!("f{i}"), i as u8); }
    c.flush().unwrap();
    let used_before = c.store.slot_limit - c.store.slot_start - 1 - c.store.free.lock().unwrap().len() as u64;
    drop(c);

    // Simulate a torn write: half of slot 0 overwritten.
    let mut raw = std::fs::read(&path).unwrap();
    let off = DATA_AREA_OFFSET as usize;
    for b in &mut raw[off..off + SLOT_SIZE / 2] { *b ^= 0x5a; }
    std::fs::write(&path, &raw).unwrap();

    assert!(matches!(VnmContainer::open(&path, PW), Err(VnmError::AllocationBlockCorrupted)));
    let c = VnmContainer::open_recover(&path, PW).unwrap();
    let used_after = c.store.slot_limit - c.store.slot_start - 1 - c.store.free.lock().unwrap().len() as u64;
    assert_eq!(used_after, used_before);
    for i in 0..10 { assert_eq!(get(&c, &format!("f{i}")), Some(i as u8)); }
    drop(c);
    VnmContainer::open(&path, PW).unwrap();
    std::fs::remove_file(&path).ok();
}

/// A checkpoint (no fsync) is enough for a normal open after a crash of
/// the process.
#[test]
fn checkpoint_keeps_volume_openable_after_crash() {
    let (path, c) = create("checkpoint");
    put(&c, "a", 1);
    c.flush().unwrap();
    put(&c, "b", 2);
    c.checkpoint().unwrap();
    drop(c); // crash right after the checkpoint
    let c = VnmContainer::open(&path, PW).unwrap();
    assert_eq!(get(&c, "b"), Some(2));
    std::fs::remove_file(&path).ok();
}
