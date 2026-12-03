//! BLAKE3 Merkle tree over the raw encrypted slot bytes.
//!
//! ## Why raw encrypted bytes?
//!
//! Each slot's ciphertext already carries an AEAD tag — modifications are caught
//! individually by `SlotStore::read()`. The Merkle tree adds a **global**
//! guarantee: the set of used slots (identity + content) matches the state at
//! last close, which also catches an old copy of a slot put back in place
//! (still a valid AEAD block) and slots dropped from the volume.
//!
//! ## Cost
//!
//! Mounting reads and hashes every used slot once: O(data).  After that the
//! leaves stay in memory (`SlotStore`), a write updates its leaf from the
//! bytes it just wrote, and the root is rebuilt from the leaves without any
//! disk read: O(number of used slots) 64-byte hashes.
//!
//! ## Tree construction
//!
//! Leaves cover the used data slots sorted ascending by index:
//!   `leaf = BLAKE3_derive_key("venom:merkle:leaf:v1", slot_index_le8 || raw_slot_32kb)`
//!
//! Pairs of adjacent nodes are combined bottom-up:
//!   `node = BLAKE3_derive_key("venom:merkle:node:v1", left[32] || right[32])`
//!
//! An odd node at any level is carried up unchanged (same as Bitcoin/RFC 6962).

use std::io::{Read, Seek, SeekFrom};
use crate::container::{DATA_AREA_OFFSET, SLOT_SIZE};

const LEAF_CTX: &str = "venom:merkle:leaf:v1";
const NODE_CTX: &str = "venom:merkle:node:v1";

/// Leaf hash of one slot: `BLAKE3_derive_key(LEAF_CTX, slot_index_le8 || raw_slot)`.
pub fn leaf_hash(slot: u64, raw: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(LEAF_CTX);
    h.update(&slot.to_le_bytes());
    h.update(raw);
    *h.finalize().as_bytes()
}

/// Read one slot from the file and return its leaf hash.
pub fn read_leaf<F: Read + Seek>(file: &mut F, slot: u64) -> std::io::Result<[u8; 32]> {
    let mut raw = vec![0u8; SLOT_SIZE];
    file.seek(SeekFrom::Start(DATA_AREA_OFFSET + slot * SLOT_SIZE as u64))?;
    file.read_exact(&mut raw)?;
    Ok(leaf_hash(slot, &raw))
}

/// Merkle root over leaves given in ascending slot order.
/// Returns `[0u8; 32]` for no leaves.
pub fn root_from_leaves(mut level: Vec<[u8; 32]>) -> [u8; 32] {
    if level.is_empty() { return [0u8; 32]; }
    // Build tree bottom-up; odd node at each level is carried up unchanged.
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if let [l, r] = pair {
                let mut h = blake3::Hasher::new_derive_key(NODE_CTX);
                h.update(l);
                h.update(r);
                next.push(*h.finalize().as_bytes());
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

/// Compute the BLAKE3 Merkle root over `used_slots` (sorted ascending),
/// reading every slot from the file.
pub fn compute_merkle_root<F: Read + Seek>(
    file: &mut F,
    used_slots: &[u64],
) -> std::io::Result<[u8; 32]> {
    let leaves = used_slots.iter().map(|&s| read_leaf(file, s)).collect::<std::io::Result<Vec<_>>>()?;
    Ok(root_from_leaves(leaves))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference implementation (the previous one), to pin the root format.
    fn reference_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.is_empty() { return [0u8; 32]; }
        let mut v = leaves.to_vec();
        while v.len() > 1 {
            let mut next = vec![];
            let mut i = 0;
            while i < v.len() {
                if i + 1 < v.len() {
                    let mut h = blake3::Hasher::new_derive_key(NODE_CTX);
                    h.update(&v[i]); h.update(&v[i + 1]);
                    next.push(*h.finalize().as_bytes()); i += 2;
                } else { next.push(v[i]); i += 1; }
            }
            v = next;
        }
        v[0]
    }

    #[test]
    fn root_matches_reference_for_all_small_sizes() {
        for n in 0..40u64 {
            let leaves: Vec<[u8; 32]> = (0..n).map(|i| leaf_hash(i, &[i as u8; 64])).collect();
            assert_eq!(root_from_leaves(leaves.clone()), reference_root(&leaves), "n = {n}");
        }
    }
}
