//! Slot-based block store backed by a single container file.
//!
//! The file layout is:
//!
//!   [0..HEADER_REGION_SIZE]     Two 512-byte headers (outer + hidden)
//!   [HEADER_REGION_SIZE..]      Data area: slots 0..total_slots
//!
//! Slot addresses within a volume:
//!   Outer: slots [0..outer_limit)   — slot 0 = outer allocation block
//!   Hidden: slots [outer_limit..total_slots)  — last slot = hidden alloc block
//!
//! Free lists are kept in memory and persisted to the allocation block on flush.
//!
//! ## Slot format
//!
//! A slot is one sealed block of exactly SLOT_SIZE bytes:
//!   seal(slot_key, cipher, aad = slot index, len u32 LE || plaintext || zero padding)
//! Nothing is in clear, so a used slot cannot be told apart from a free
//! (random) one.
//!
//! ## Allocation block format (has_generation = true)
//!
//!   [0..8]   n: u64 LE — total slot count
//!   [8..16]  generation: u64 LE — anti-rollback counter
//!   [16..48] merkle_root: [u8; 32] — BLAKE3 Merkle root over used slots
//!            All-zero root means "not yet computed"; verification is skipped.
//!   [48..]   bitmap: bit i = 1 → slot (slot_start + i) is FREE
//!
//! Legacy format (has_generation = false):
//!   [0..8]   n: u64 LE
//!   [8..]    bitmap

use std::io::{Read, Seek, SeekFrom, Write};
use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rand::RngCore;
use crate::locked_memory::LockedMemory;

use crate::{Result, VnmError};
use crate::container::{CipherAlgorithm, DATA_AREA_OFFSET, SLOT_SIZE};
use crate::crypto::{open, seal, seal_overhead};
use crate::storage::merkle::{leaf_hash, read_leaf, root_from_leaves};

/// Maximum plaintext bytes that fit in one slot, whatever the cipher.
/// SLOT_SIZE minus the encrypted 4-byte length minus the worst-case sealed
/// overhead (Triple: 103 bytes; single ciphers: 31 to 40).
pub const SLOT_PAYLOAD_CAPACITY: usize = SLOT_SIZE - 4 - crate::crypto::SEAL_OVERHEAD_MAX;

/// Byte size of the generation + merkle prefix in the alloc block (has_generation = true).
const ALLOC_HEADER_LEN: usize = 8 + 8 + 32; // n + gen + merkle_root

pub struct SlotStore {
    file:        Mutex<std::fs::File>,
    master_key:  LockedMemory<[u8; 32]>,
    cipher:      CipherAlgorithm,
    pub slot_start: u64,
    pub slot_limit: u64,
    alloc_slot:  u64,
    pub free:    Mutex<Vec<u64>>,
    generation:  AtomicU64,
    has_generation: bool,
    /// Cached Merkle root — updated by `update_merkle_root()`, included in alloc block by `save_free_list()`.
    cached_merkle_root: Mutex<[u8; 32]>,
    /// Set whenever a slot is written or wiped; cleared after `update_merkle_root()`.
    merkle_dirty: AtomicBool,
    /// Merkle leaf of every data slot written or verified this session,
    /// keyed by slot index (the alloc slot is never a leaf).
    leaves: Mutex<BTreeMap<u64, [u8; 32]>>,
    /// Slots that must never be allocated nor counted as used, and that are
    /// persisted as free: the hidden volume, in protected mode.  In memory only.
    reserved: Mutex<Option<(u64, u64)>>,
}

impl SlotStore {
    pub fn new(
        file: std::fs::File,
        master_key: LockedMemory<[u8; 32]>,
        cipher: CipherAlgorithm,
        slot_start: u64,
        slot_limit: u64,
        alloc_slot: u64,
        has_generation: bool,
    ) -> Self {
        Self {
            file: Mutex::new(file),
            master_key,
            cipher,
            slot_start,
            slot_limit,
            alloc_slot,
            free: Mutex::new(vec![]),
            generation: AtomicU64::new(0),
            has_generation,
            cached_merkle_root: Mutex::new([0u8; 32]),
            merkle_dirty: AtomicBool::new(false),
            leaves: Mutex::new(BTreeMap::new()),
            reserved: Mutex::new(None),
        }
    }

    // ── Slot I/O ─────────────────────────────────────────────────────────────

    fn slot_offset(slot: u64) -> u64 {
        DATA_AREA_OFFSET + slot * SLOT_SIZE as u64
    }

    /// Derive a slot-specific 32-byte key from K_master and the slot index.
    ///
    /// Using a per-slot key means that a cipher-level compromise of one slot's
    /// key does not expose K_master or any other slot's key.
    /// The slot index is also kept as AEAD AAD for an independent binding layer.
    fn derive_slot_key(&self, slot: u64) -> zeroize::Zeroizing<[u8; 32]> {
        let mut ikm = zeroize::Zeroizing::new([0u8; 40]); // K_master(32) || slot_index_le8(8)
        ikm[..32].copy_from_slice(&*self.master_key);
        ikm[32..].copy_from_slice(&slot.to_le_bytes());
        zeroize::Zeroizing::new(blake3::derive_key("venom:slot:v1", &*ikm))
    }

    /// Encrypt `plaintext` and write it to `slot`.
    pub fn write(&self, slot: u64, plaintext: &[u8]) -> Result<()> {
        let inner_len = SLOT_SIZE - seal_overhead(self.cipher);
        if 4 + plaintext.len() > inner_len {
            return Err(VnmError::Serialization("plaintext too large for one slot".into()));
        }
        let mut inner = zeroize::Zeroizing::new(vec![0u8; inner_len]);
        inner[0..4].copy_from_slice(&(plaintext.len() as u32).to_le_bytes());
        inner[4..4 + plaintext.len()].copy_from_slice(plaintext);

        let slot_key = self.derive_slot_key(slot);
        let aad      = slot.to_le_bytes();
        let buf = seal(&slot_key, self.cipher, &aad, &inner)?;
        debug_assert_eq!(buf.len(), SLOT_SIZE);

        {
            let mut f = self.file.lock().unwrap();
            f.seek(SeekFrom::Start(Self::slot_offset(slot)))?;
            f.write_all(&buf)?;
        }
        if slot != self.alloc_slot {
            self.leaves.lock().unwrap().insert(slot, leaf_hash(slot, &buf));
        }
        self.merkle_dirty.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Read and decrypt `slot`. Returns decrypted plaintext.
    pub fn read(&self, slot: u64) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; SLOT_SIZE];
        {
            let mut f = self.file.lock().unwrap();
            f.seek(SeekFrom::Start(Self::slot_offset(slot)))?;
            f.read_exact(&mut buf)?;
        }

        let slot_key = self.derive_slot_key(slot);
        let aad      = slot.to_le_bytes();
        let mut inner = open(&slot_key, self.cipher, &aad, &buf)
            .map_err(|_| VnmError::CorruptedSlot(slot, "authentication failed".into()))?;
        let len = u32::from_le_bytes(inner[0..4].try_into().unwrap()) as usize;
        if 4 + len > inner.len() {
            return Err(VnmError::CorruptedSlot(slot, "invalid length".into()));
        }
        inner.truncate(4 + len);
        inner.drain(..4);
        Ok(inner)
    }

    /// Overwrite `slot` with random bytes (called on free for forward secrecy).
    pub fn wipe(&self, slot: u64) -> Result<()> {
        let mut buf = vec![0u8; SLOT_SIZE];
        rand::thread_rng().fill_bytes(&mut buf);
        {
            let mut f = self.file.lock().unwrap();
            f.seek(SeekFrom::Start(Self::slot_offset(slot)))?;
            f.write_all(&buf)?;
        }
        self.leaves.lock().unwrap().remove(&slot);
        self.merkle_dirty.store(true, Ordering::Relaxed);
        Ok(())
    }

    // ── Allocation ────────────────────────────────────────────────────────────

    /// Protected mode: take `[start, end)` out of the free list for this
    /// session, without ever recording it as used on disk.
    pub fn reserve_range(&self, start: u64, end: u64) {
        self.free.lock().unwrap().retain(|&s| s < start || s >= end);
        *self.reserved.lock().unwrap() = Some((start, end));
    }

    fn is_reserved(&self, slot: u64) -> bool {
        matches!(*self.reserved.lock().unwrap(), Some((a, b)) if slot >= a && slot < b)
    }

    pub fn alloc(&self) -> Result<u64> {
        let mut free = self.free.lock().unwrap();
        free.pop().ok_or(VnmError::NoSpaceLeft)
    }

    /// Wipe `slot` and return it to the free list.  The slot is freed even
    /// if the wipe fails (it is no longer referenced), but the error is
    /// returned: its old ciphertext may still be on disk.
    pub fn free_slot(&self, slot: u64) -> Result<()> {
        let wiped = self.wipe(slot);
        self.leaves.lock().unwrap().remove(&slot);
        let mut free = self.free.lock().unwrap();
        let pos = free.partition_point(|&s| s > slot);
        free.insert(pos, slot);
        wiped
    }

    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    // ── Merkle helpers ────────────────────────────────────────────────────────

    /// Return sorted ascending list of used data slots (excluding the alloc slot).
    pub(crate) fn used_slots(&self) -> Vec<u64> {
        let free_set: std::collections::HashSet<u64> = self.free.lock().unwrap().iter().copied().collect();
        (self.slot_start..self.slot_limit)
            .filter(|&s| s != self.alloc_slot && !free_set.contains(&s) && !self.is_reserved(s))
            .collect()
    }

    /// Leaves of all used slots, in slot order.  Leaves already in memory are
    /// reused; a used slot without one (never written nor verified this
    /// session) is read from disk.  Stale leaves are dropped.
    fn current_leaves(&self) -> Result<Vec<[u8; 32]>> {
        let used = self.used_slots();
        let used_set: HashSet<u64> = used.iter().copied().collect();
        let mut leaves = self.leaves.lock().unwrap();
        leaves.retain(|s, _| used_set.contains(s));
        let mut out = Vec::with_capacity(used.len());
        for slot in used {
            let leaf = match leaves.get(&slot) {
                Some(l) => *l,
                None => {
                    let l = read_leaf(&mut *self.file.lock().unwrap(), slot)?;
                    leaves.insert(slot, l);
                    l
                }
            };
            out.push(leaf);
        }
        Ok(out)
    }

    /// Recompute the Merkle root from the in-memory leaves (no disk read for
    /// slots written or verified this session) and cache it.
    pub fn update_merkle_root(&self) -> Result<()> {
        let root = root_from_leaves(self.current_leaves()?);
        *self.cached_merkle_root.lock().unwrap() = root;
        self.merkle_dirty.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// The Merkle root as last computed (what the next save will store).
    pub fn merkle_root(&self) -> [u8; 32] {
        *self.cached_merkle_root.lock().unwrap()
    }

    /// Returns true if `merkle_dirty` is set (a slot was written or wiped since last update).
    pub fn is_merkle_dirty(&self) -> bool {
        self.merkle_dirty.load(Ordering::Relaxed)
    }

    // ── Free list persistence ─────────────────────────────────────────────────

    /// Load the allocation state from disk into the in-memory free list,
    /// read every used slot once to fill the Merkle leaves, and check the
    /// stored root.
    ///
    /// An unreadable allocation block (e.g. torn write during a power cut)
    /// returns `AllocationBlockCorrupted`: treating every slot as free would
    /// let the next writes destroy the data.  `VnmContainer::open_recover`
    /// rebuilds it from the directory tree.
    pub fn load_free_list(&self) -> Result<()> {
        let min_len = if self.has_generation { ALLOC_HEADER_LEN } else { 8 };
        match self.read(self.alloc_slot) {
            Ok(data) if data.len() >= min_len => {
                let n = u64::from_le_bytes(data[0..8].try_into().unwrap()) as usize;

                let (gen, stored_root, bitmap) = if self.has_generation {
                    let g = u64::from_le_bytes(data[8..16].try_into().unwrap());
                    let root: [u8; 32] = data[16..48].try_into().unwrap();
                    (g, root, &data[48..])
                } else {
                    (0u64, [0u8; 32], &data[8..])
                };

                self.generation.store(gen, Ordering::Relaxed);
                *self.cached_merkle_root.lock().unwrap() = stored_root;

                // Rebuild free list from bitmap
                let mut list: Vec<u64> = Vec::new();
                for i in 0..n {
                    if bitmap.get(i / 8).map(|b| (b >> (i % 8)) & 1 == 1).unwrap_or(false) {
                        list.push(self.slot_start + i as u64);
                    }
                }
                list.sort_unstable_by(|a, b| b.cmp(a));
                *self.free.lock().unwrap() = list;

                // Fill the leaves (reads every used slot once) and verify the
                // stored root if there is one (zero = never computed).
                let computed = root_from_leaves(self.current_leaves()?);
                if self.has_generation && stored_root != [0u8; 32] && computed != stored_root {
                    return Err(VnmError::MerkleIntegrityFailure);
                }
                *self.cached_merkle_root.lock().unwrap() = computed;
            }
            _ => return Err(VnmError::AllocationBlockCorrupted),
        }
        Ok(())
    }

    /// Recovery: rebuild the free list from the set of slots actually in use
    /// (found by walking the directory tree), compute a fresh Merkle root,
    /// and continue the generation from `generation`.
    pub fn recover_allocation(&self, used: &HashSet<u64>, generation: u64) -> Result<()> {
        let mut list: Vec<u64> = (self.slot_start..self.slot_limit)
            .filter(|s| *s != self.alloc_slot && !used.contains(s))
            .collect();
        list.sort_unstable_by(|a, b| b.cmp(a));
        *self.free.lock().unwrap() = list;
        self.generation.store(generation, Ordering::Relaxed);
        self.update_merkle_root()
    }

    /// Persist the in-memory free list, generation counter, and cached Merkle root.
    pub fn save_free_list(&self) -> Result<()> {
        let free = self.free.lock().unwrap();
        let n    = (self.slot_limit - self.slot_start) as usize;
        let mut bitmap = vec![0u8; n.div_ceil(8)];
        for &slot in free.iter() {
            let i = (slot - self.slot_start) as usize;
            bitmap[i / 8] |= 1 << (i % 8);
        }
        // Reserved slots are written as free: the on-disk bitmap must look
        // the same whether or not the volume was opened in protected mode.
        if let Some((a, b)) = *self.reserved.lock().unwrap() {
            for slot in a.max(self.slot_start)..b.min(self.slot_limit) {
                let i = (slot - self.slot_start) as usize;
                bitmap[i / 8] |= 1 << (i % 8);
            }
        }
        let new_gen = if self.has_generation {
            self.generation.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            0
        };

        let mut data = Vec::with_capacity(ALLOC_HEADER_LEN + bitmap.len());
        data.extend_from_slice(&(n as u64).to_le_bytes());
        if self.has_generation {
            data.extend_from_slice(&new_gen.to_le_bytes());
            data.extend_from_slice(self.cached_merkle_root.lock().unwrap().as_ref());
        }
        data.extend_from_slice(&bitmap);
        drop(free);
        self.write(self.alloc_slot, &data)
    }

    pub fn rebuild_free_list(&self) {
        let mut list: Vec<u64> = (self.slot_start..self.slot_limit)
            .filter(|&s| s != self.alloc_slot)
            .collect();
        list.sort_unstable_by(|a, b| b.cmp(a));
        *self.free.lock().unwrap() = list;
    }

    /// Push written data to the storage device (fsync of data + size).
    pub fn sync(&self) -> Result<()> {
        let f = self.file.lock().unwrap();
        (&*f).flush()?;
        f.sync_data()?;
        Ok(())
    }
}
