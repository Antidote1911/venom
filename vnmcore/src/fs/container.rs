//! VnmContainer — single-file encrypted container (format v2) with
//! multi-recipient support and an optional hidden volume.
//!
//! ## Open flow
//!
//!   1. Read outer header (512 B at offset 0) → get cipher, kdf_profile, slot counts
//!   2. Read recipient area (at HEADER_REGION_SIZE): password slots then ML-KEM slots
//!   3. Try each slot with the provided credential → obtain K_master
//!   4. Decrypt header body with K_master → get metadata (outer_slots, root_slot, …)
//!   5. Access data via SlotStore
//!
//! ## File layout
//!
//!   [0..512]                   Outer header
//!   [512..1024]                Hidden header backup, or random bytes
//!   [1024..1024+RECIPIENT_AREA] Recipient slots (fixed size, unused = random bytes)
//!   [DATA_AREA_OFFSET..]       Data slots (32 KB each)
//!   [end-1024..end-512]        Outer header backup
//!   [end-512..end]             Hidden header, or random bytes
//!
//! ## Hidden volume (plausible deniability)
//!
//! The file size and the outer header are the same with or without a hidden
//! volume: the outer volume always claims every data slot, and the hidden
//! volume lives in the top slots, which the outer volume sees as free space.
//! Slots, headers and recipient slots carry no plaintext marker, so nothing
//! tells hidden data apart from random free space.
//!
//! Writing to the outer volume can therefore overwrite the hidden one.
//! `open_protected` opens the outer volume with the hidden password too and
//! keeps the hidden slots out of the allocator for that session.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use std::fs::OpenOptions;
use std::io::{Read, Write, Seek, SeekFrom};

use rand::RngCore;
use crate::locked_memory::LockedMemory;

use crate::{Result, VnmError};
use crate::rollback::RollbackState;
use crate::container::{
    CipherAlgorithm,
    HEADER_REGION_SIZE, SLOT_SIZE, DATA_AREA_OFFSET, TAIL_SIZE, ALL_CIPHERS,
    MAX_PASSWORD_SLOTS, MAX_KEY_SLOTS, PW_SLOT_SIZE, KEY_SLOT_SIZE,
    encode_header, encode_hidden_header, decode_header, derive_hidden_key, is_v1_header,
    read_header_plaintext, container_nonce,
    encode_password_slot, try_password_slot,
    encode_key_slot, try_key_slot,
};
use crate::crypto::hybrid_kem::{HybridPublicKey, HybridPrivateKey};
use crate::storage::{SlotStore, VaultNode, NodeKind};
use crate::storage::vault_fs::{DirEntry, DirectoryBlock, DIR_BLOCK_BUDGET};
use crate::container::header::HeaderPayload;

const OUTER_ALLOC_SLOT: u64 = 0;
const OUTER_ROOT_SLOT:  u64 = 1;

/// File must be at least this large.
pub const MIN_SIZE: u64 = DATA_AREA_OFFSET + 16 * SLOT_SIZE as u64 + TAIL_SIZE;

/// Options for the hidden volume.
pub struct HiddenVolumeOptions<'a> {
    pub password:    &'a [u8],
    pub size_bytes:  u64,
    pub label:       Option<String>,
    pub kdf_profile: &'a str,
}

/// Credential used to open a container.
pub enum OpenCredential<'a> {
    /// Password (tries all password slots).
    Password(&'a [u8]),
    /// Hybrid private key (X25519 + ML-KEM-1024, tries all key slots).
    PrivateKey(&'a HybridPrivateKey),
}

/// A recipient kept by `rotate_master_key`.
pub enum Recipient<'a> {
    Password(&'a [u8]),
    PublicKey(&'a HybridPublicKey),
}

/// Summary of one recipient slot (for display in the GUI).
pub struct RecipientInfo {
    pub is_key:     bool,
    pub slot_index: usize,
}

/// A mounted Venom container.
pub struct VnmContainer {
    pub store:       SlotStore,
    pub root_slot:   u64,
    pub is_hidden:   bool,
    pub cipher:      CipherAlgorithm,
    pub outer_slots: u64,
    pub outer_limit: u64,   // = outer_slots for outer vol; = hidden_start for hidden vol
    pub label:       Option<String>,
    pub created_at:  u64,
    k_master:        LockedMemory<[u8; 32]>,
    path:            PathBuf,
    /// Anti-rollback identifier (all-zeros for pre-rollback containers).
    pub container_id: [u8; 16],
}

impl VnmContainer {
    // ── Create ────────────────────────────────────────────────────────────────

    pub fn create(
        path:            impl AsRef<Path>,
        outer_password:  &[u8],
        total_size_bytes: u64,
        cipher:          CipherAlgorithm,
        kdf_profile:     &str,
        label:           Option<String>,
        hidden:          Option<HiddenVolumeOptions<'_>>,
    ) -> Result<Self> {
        let path = path.as_ref();
        if path.exists() {
            return Err(VnmError::ContainerAlreadyExists(path.display().to_string()));
        }
        if total_size_bytes < MIN_SIZE {
            return Err(VnmError::SizeTooSmall(MIN_SIZE));
        }

        // Slot counts.  The layout (and so the file size) does not depend on
        // whether a hidden volume exists: the outer volume claims every slot,
        // the hidden one takes the top `hidden_slots`.
        let usable_for_data = total_size_bytes.saturating_sub(DATA_AREA_OFFSET + TAIL_SIZE);
        let total_slots     = usable_for_data / SLOT_SIZE as u64;

        let hidden_slots = match &hidden {
            None    => 0u64,
            Some(h) => {
                let h_slots = h.size_bytes.div_ceil(SLOT_SIZE as u64).max(2);
                if total_slots.saturating_sub(h_slots) < 2 { return Err(VnmError::SizeTooSmall(MIN_SIZE)); }
                h_slots
            }
        };
        let outer_slots = total_slots;

        let file_size = DATA_AREA_OFFSET + total_slots * SLOT_SIZE as u64 + TAIL_SIZE;

        // 1. Create + fill with random bytes (deniability)
        { std::fs::File::create(path)?.set_len(file_size)?; }
        {
            let mut f   = OpenOptions::new().write(true).open(path)?;
            let mut rng = rand::thread_rng();
            let mut buf = vec![0u8; 65536];
            let mut done = 0u64;
            while done < file_size {
                rng.fill_bytes(&mut buf);
                let n = ((file_size - done) as usize).min(buf.len());
                f.write_all(&buf[..n])?;
                done += n as u64;
            }
        }

        let now          = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let k_outer      = new_k_master();
        let kdf_id       = if kdf_profile == "sensitive" { 1u8 } else { 0u8 };
        let mut outer_container_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut outer_container_id);

        // 2. Hidden volume (if requested): top `hidden_slots` slots.
        if let Some(ref h) = hidden {
            let hid_start  = total_slots - hidden_slots;
            let hid_kdf_id = if h.kdf_profile == "sensitive" { 1u8 } else { 0u8 };
            let mut hid_lbl = [0u8; 64];
            if let Some(ref s) = h.label {
                let b = s.as_bytes(); hid_lbl[..b.len().min(64)].copy_from_slice(&b[..b.len().min(64)]);
            }
            let mut hid_container_id = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut hid_container_id);

            let hid_payload = HeaderPayload {
                cipher, kdf_profile: hid_kdf_id,
                num_password_slots: 1, key_slot_mask: 0, nonce: [0u8; 64],
                outer_slots: hidden_slots, hidden_start: hid_start,
                root_slot: hid_start + 1, created_at: now, label: hid_lbl,
                container_id: hid_container_id,
            };
            // K_hidden = Argon2id(password, header salt) is both the header key
            // and the hidden volume's master key.
            let (hid_hdr, k_hidden) = encode_hidden_header(&hid_payload, h.password)?;
            write_bytes_at(path, file_size - 512, &hid_hdr)?; // hidden primary (EOF-512)
            write_bytes_at(path, 512,             &hid_hdr)?; // hidden backup  ([512..1024])

            let hid_alloc = hid_start + hidden_slots - 1;
            let hid_store = open_store(path, k_hidden, cipher, hid_start, hid_start + hidden_slots, hid_alloc, true)?;
            hid_store.rebuild_free_list();
            { hid_store.free.lock().unwrap().retain(|&s| s != hid_start + 1); }
            write_empty_dir(&hid_store, hid_start + 1)?;
            hid_store.save_free_list()?;
        }

        // 3. Write outer header
        let mut lbl = [0u8; 64];
        if let Some(ref s) = label {
            let b = s.as_bytes(); lbl[..b.len().min(64)].copy_from_slice(&b[..b.len().min(64)]);
        }
        // An empty outer_password means "key-only access" — no password slot is created.
        let has_password = !outer_password.is_empty();
        let mut nonce = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut nonce);
        let outer_payload = HeaderPayload {
            cipher, kdf_profile: kdf_id,
            num_password_slots: u8::from(has_password), key_slot_mask: 0, nonce,
            outer_slots, hidden_start: 0,
            root_slot: OUTER_ROOT_SLOT, created_at: now, label: lbl,
            container_id: outer_container_id,
        };
        let outer_hdr = encode_header(&outer_payload, &k_outer)?;
        write_bytes_at(path, 0, &outer_hdr)?;                       // outer primary (offset 0)
        write_bytes_at(path, file_size - TAIL_SIZE, &outer_hdr)?;  // outer backup  (EOF-1024)

        // 4. Write password recipient slot (only when a password is provided)
        if has_password {
            let pw_slot = encode_password_slot(&k_outer, outer_password, kdf_id, &nonce, 0)?;
            write_recipient_slot(path, 0, &pw_slot)?;
        }
        // Remaining slots stay as random bytes (already filled in step 1)

        // 5. Init outer slot store (clone k_outer: one copy for the store, one for k_master)
        let outer_store = open_store(path, k_outer.clone(), cipher, 0, outer_slots, OUTER_ALLOC_SLOT, true)?;
        outer_store.rebuild_free_list();
        { outer_store.free.lock().unwrap().retain(|&s| s != OUTER_ROOT_SLOT); }
        write_empty_dir(&outer_store, OUTER_ROOT_SLOT)?;
        outer_store.save_free_list()?;

        // Establish rollback baseline for new container (generation = 0 after first save_free_list)
        RollbackState::load()?.update(&outer_container_id, outer_store.current_generation())?;

        Ok(VnmContainer {
            store:        outer_store,
            root_slot:    OUTER_ROOT_SLOT,
            is_hidden:    false,
            cipher,
            outer_slots,
            outer_limit:  outer_slots,
            label,
            created_at:   now,
            k_master:     k_outer,
            path:         path.to_path_buf(),
            container_id: outer_container_id,
        })
    }

    // ── Open ──────────────────────────────────────────────────────────────────

    pub fn open(path: impl AsRef<Path>, credential: OpenCredential<'_>) -> Result<Self> {
        Self::open_inner(path.as_ref(), credential, false)
    }

    /// Like `open`, but repairs the volume after a crash instead of failing
    /// when the allocation block is unreadable (torn write) or the Merkle
    /// root no longer matches (writes after the last checkpoint): the
    /// allocation is rebuilt from the directory tree — every slot reachable
    /// from the root is kept, everything else becomes free — the Merkle root
    /// is recomputed and the repaired state is written back immediately.
    ///
    /// This accepts the volume as it is on disk: a slot replaced by an
    /// attacker would also be accepted (its AEAD still has to verify).  Use
    /// it only after a crash, never as the normal way to open.
    pub fn open_recover(path: impl AsRef<Path>, credential: OpenCredential<'_>) -> Result<Self> {
        Self::open_inner(path.as_ref(), credential, true)
    }

    fn open_inner(path: &Path, credential: OpenCredential<'_>, recover: bool) -> Result<Self> {
        if !path.exists() { return Err(VnmError::ContainerNotFound(path.display().to_string())); }
        let file_size = std::fs::metadata(path)?.len();

        let raw_0 = read_512_at(path, 0).unwrap_or([0u8; 512]);
        if is_v1_header(&raw_0) {
            return Err(VnmError::InvalidFormat(
                "format v1 container: no longer supported, copy its files into a new container".into()));
        }

        if let Some(c) = Self::try_open_outer(path, file_size, &raw_0, &credential, recover)? {
            return Ok(c);
        }
        if let OpenCredential::Password(pw) = &credential {
            if let Some(c) = Self::try_open_hidden(path, file_size, pw, recover)? {
                return Ok(c);
            }
        }
        Err(VnmError::AuthenticationFailed)
    }

    /// Open the outer volume in protected mode: `hidden_password` unlocks the
    /// hidden volume's header, and its slots are kept out of the outer
    /// allocator for this session, so writes to the outer volume cannot
    /// overwrite it.  Nothing about the reservation is written to disk.
    ///
    /// Fails with `AuthenticationFailed` if `credential` does not open the
    /// outer volume, and with `HiddenVolumeNotFound` if `hidden_password`
    /// does not open a hidden volume.
    pub fn open_protected(
        path: impl AsRef<Path>, credential: OpenCredential<'_>, hidden_password: &[u8],
    ) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() { return Err(VnmError::ContainerNotFound(path.display().to_string())); }
        let file_size = std::fs::metadata(path)?.len();
        let raw_0 = read_512_at(path, 0)?;
        if is_v1_header(&raw_0) {
            return Err(VnmError::InvalidFormat("format v1 container: no longer supported".into()));
        }
        let outer = Self::try_open_outer(path, file_size, &raw_0, &credential, false)?
            .ok_or(VnmError::AuthenticationFailed)?;
        let (_, meta) = find_hidden_header(path, file_size, hidden_password)
            .ok_or(VnmError::HiddenVolumeNotFound)?;
        let (start, end) = (meta.hidden_start, meta.hidden_start + meta.outer_slots);

        // The hidden volume must not hold slots the outer volume already uses.
        {
            let free: std::collections::HashSet<u64> =
                outer.store.free.lock().unwrap().iter().copied().collect();
            if let Some(clash) = (start..end).find(|s| !free.contains(s)) {
                return Err(VnmError::CorruptedSlot(clash,
                    "hidden volume slot already used by the outer volume (overwritten)".into()));
            }
        }
        outer.store.reserve_range(start, end);
        Ok(outer)
    }

    fn try_open_outer(
        path: &Path, file_size: u64, raw_0: &[u8; 512], credential: &OpenCredential<'_>,
        recover: bool,
    ) -> Result<Option<Self>> {
        let backup_off = file_size.saturating_sub(TAIL_SIZE);

        // The password slot count and the container nonce come from the
        // primary header; if the backup's prefix differs (one copy damaged),
        // its values are tried too.  They are authenticated when the header
        // is decrypted.
        let backup = read_512_at(path, backup_off).ok();
        let mut nonces = vec![container_nonce(raw_0)];
        let mut n_pw = read_header_plaintext(raw_0).1;
        if let Some(b) = &backup {
            if container_nonce(b) != nonces[0] { nonces.push(container_nonce(b)); }
            n_pw = n_pw.max(read_header_plaintext(b).1);
        }
        let n_pw = n_pw.min(MAX_PASSWORD_SLOTS as u8);

        // K_master comes from a recipient slot; the container cipher is then
        // found by probing every cipher against the header (password slots
        // always use Triple whatever the container cipher).
        let k_outer = match credential {
            OpenCredential::Password(pw)      => try_pw_slots(path, pw, n_pw, &nonces)?,
            OpenCredential::PrivateKey(priv_) => try_key_slots(path, priv_, &nonces)?,
        };
        let Some((k, _)) = k_outer else { return Ok(None) };

        for off in [0u64, backup_off] {
            let Ok(raw) = read_512_at(path, off) else { continue };
            for &cipher in ALL_CIPHERS {
                let Ok(meta) = decode_header(&raw, &k, cipher, false) else { continue };
                let has_gen = meta.container_id != [0u8; 16];
                let store = open_store(path, k.clone(), meta.cipher, 0, meta.outer_slots, OUTER_ALLOC_SLOT, has_gen)?;
                let loaded = store.load_free_list();
                return Ok(Some(VnmContainer {
                    root_slot:    meta.root_slot,
                    is_hidden:    false,
                    cipher:       meta.cipher,
                    outer_slots:  meta.outer_slots,
                    outer_limit:  meta.outer_slots,
                    label:        label_from(meta.label),
                    created_at:   meta.created_at,
                    k_master:     k,
                    store,
                    path:         path.to_path_buf(),
                    container_id: meta.container_id,
                }.finish_load(loaded, recover)?));
            }
        }
        Ok(None)
    }

    /// Second half of opening a volume: rollback check after a successful
    /// allocation load, or repair from the tree when allowed.
    fn finish_load(self, loaded: Result<()>, recover: bool) -> Result<Self> {
        match loaded {
            Ok(()) => {
                if self.container_id != [0u8; 16] {
                    RollbackState::load()?.check(&self.container_id, self.store.current_generation())?;
                }
            }
            Err(VnmError::AllocationBlockCorrupted | VnmError::MerkleIntegrityFailure) if recover => {
                self.rebuild_allocation()?
            }
            Err(e) => return Err(e),
        }
        Ok(self)
    }

    /// Rebuild the allocation block from the slots reachable from the root,
    /// then persist it.
    fn rebuild_allocation(&self) -> Result<()> {
        let mut used = std::collections::HashSet::new();
        self.collect_used(self.root_slot, &mut used);
        let generation = RollbackState::load()?.last_generation(&self.container_id).unwrap_or(0)
            .max(self.store.current_generation());
        self.store.recover_allocation(&used, generation)?;
        self.flush()
    }

    /// Mark `slot` and everything reachable from it as used.  Unreadable
    /// slots are kept as used (never handed out again) but not followed.
    fn collect_used(&self, slot: u64, used: &mut std::collections::HashSet<u64>) {
        if slot < self.store.slot_start || slot >= self.store.slot_limit || !used.insert(slot) {
            return;
        }
        match self.read_node(slot) {
            Ok(VaultNode::Directory(d)) => {
                for e in &d.entries { self.collect_used(e.slot, used); }
                if let Some(n) = d.next { self.collect_used(n, used); }
            }
            Ok(VaultNode::File(f)) => {
                for &id in &f.data_slots { self.collect_used(id, used); }
                if let Some(n) = f.index_chain { self.collect_used(n, used); }
            }
            Ok(VaultNode::FileIndex(fi)) => {
                for &id in &fi.slot_ids { self.collect_used(id, used); }
                if let Some(n) = fi.next_index { self.collect_used(n, used); }
            }
            Ok(VaultNode::FileData(_)) | Err(_) => {}
        }
    }

    fn try_open_hidden(path: &Path, file_size: u64, pw: &[u8], recover: bool) -> Result<Option<Self>> {
        let Some((k, meta)) = find_hidden_header(path, file_size, pw) else { return Ok(None) };
        let hid_start = meta.hidden_start;
        let hid_end   = hid_start + meta.outer_slots;
        let has_gen   = meta.container_id != [0u8; 16];
        let store = open_store(path, k.clone(), meta.cipher, hid_start, hid_end, hid_end - 1, has_gen)?;
        let loaded = store.load_free_list();
        Ok(Some(VnmContainer {
            root_slot:    meta.root_slot,
            is_hidden:    true,
            cipher:       meta.cipher,
            outer_slots:  meta.outer_slots,
            outer_limit:  hid_start,
            label:        label_from(meta.label),
            created_at:   meta.created_at,
            k_master:     k,
            store,
            path:         path.to_path_buf(),
            container_id: meta.container_id,
        }.finish_load(loaded, recover)?))
    }

    // ── Recipients ────────────────────────────────────────────────────────────

    /// List all recipient slots (password and ML-KEM).
    pub fn list_recipients(&self) -> Result<Vec<RecipientInfo>> {
        let meta = self.outer_header()?;
        let mut out: Vec<RecipientInfo> = (0..meta.num_password_slots as usize)
            .map(|i| RecipientInfo { is_key: false, slot_index: i })
            .collect();
        out.extend((0..MAX_KEY_SLOTS)
            .filter(|j| meta.key_slot_mask & (1 << j) != 0)
            .map(|j| RecipientInfo { is_key: true, slot_index: j }));
        Ok(out)
    }

    /// Decrypt the outer header (primary copy) with this volume's K_master.
    fn outer_header(&self) -> Result<HeaderPayload> {
        if self.is_hidden {
            return Err(VnmError::InvalidFormat("the hidden volume has no recipients".into()));
        }
        decode_header(&read_512_at(&self.path, 0)?, &self.k_master, self.cipher, false)
    }

    /// Add a new password recipient.
    pub fn add_password_recipient(&self, new_password: &[u8]) -> Result<()> {
        let meta = self.outer_header()?;
        let i = meta.num_password_slots as usize;
        if i >= MAX_PASSWORD_SLOTS {
            return Err(VnmError::InvalidFormat("max password recipients reached".into()));
        }
        let slot = encode_password_slot(&self.k_master, new_password, meta.kdf_profile, &meta.nonce, i)?;
        write_recipient_slot(&self.path, i, &slot)?;
        write_outer_header(&self.path, &self.k_master,
            &HeaderPayload { num_password_slots: meta.num_password_slots + 1, ..meta })
    }

    /// Add a new hybrid (X25519 + ML-KEM) recipient using their public key.
    pub fn add_key_recipient(&self, recipient: &HybridPublicKey) -> Result<()> {
        let meta = self.outer_header()?;
        let j = (0..MAX_KEY_SLOTS).find(|j| meta.key_slot_mask & (1 << j) == 0)
            .ok_or_else(|| VnmError::InvalidFormat("max key recipients reached".into()))?;
        let slot = encode_key_slot(&self.k_master, recipient, self.cipher, &meta.nonce, j)?;
        write_key_slot_raw(&self.path, j, &slot)?;
        write_outer_header(&self.path, &self.k_master,
            &HeaderPayload { key_slot_mask: meta.key_slot_mask | (1 << j), ..meta })
    }

    /// Remove the key recipient in slot `slot_index` (from `list_recipients`).
    ///
    /// The slot is overwritten with random bytes; other slots do not move
    /// (they are bound to their index).  Whoever already extracted K_master
    /// keeps access: use `rotate_master_key` to revoke for real.
    pub fn remove_key_recipient(&self, slot_index: usize) -> Result<()> {
        let meta = self.outer_header()?;
        if slot_index >= MAX_KEY_SLOTS || meta.key_slot_mask & (1 << slot_index) == 0 {
            return Err(VnmError::InvalidFormat("no key recipient in this slot".into()));
        }
        let mut random_slot = [0u8; KEY_SLOT_SIZE];
        rand::thread_rng().fill_bytes(&mut random_slot);
        write_key_slot_raw(&self.path, slot_index, &random_slot)?;
        write_outer_header(&self.path, &self.k_master,
            &HeaderPayload { key_slot_mask: meta.key_slot_mask & !(1 << slot_index), ..meta })
    }

    /// Revoke every recipient not in `keep`, for real: generate a new
    /// K_master, re-encrypt every used slot with it, and rewrite the
    /// recipient area with only the recipients in `keep` (the container does
    /// not store passwords or public keys, so they must be given again).
    ///
    /// Crash-safe: the work is done on a copy next to the container, which
    /// replaces it atomically (rename) once complete and synced.  Needs free
    /// disk space for one more copy of the container.  The hidden volume, if
    /// any, is copied untouched.  The container must not be mounted.
    ///
    /// A revoked recipient who kept a copy of the old file can still read the
    /// data it contained; they cannot read anything written after rotation.
    pub fn rotate_master_key(self, keep: &[Recipient<'_>]) -> Result<()> {
        let meta = self.outer_header()?;
        let n_pw  = keep.iter().filter(|r| matches!(r, Recipient::Password(_))).count();
        let n_key = keep.len() - n_pw;
        if keep.is_empty() {
            return Err(VnmError::InvalidFormat("rotation must keep at least one recipient".into()));
        }
        if n_pw > MAX_PASSWORD_SLOTS || n_key > MAX_KEY_SLOTS {
            return Err(VnmError::InvalidFormat("too many recipients".into()));
        }
        self.flush()?;

        let tmp = rotation_tmp_path(&self.path);
        let _ = std::fs::remove_file(&tmp);
        let new_gen = match self.write_rotated_copy(&tmp, &meta, keep) {
            Ok(g) => g,
            Err(e) => { let _ = std::fs::remove_file(&tmp); return Err(e); }
        };
        let (path, container_id) = (self.path.clone(), self.container_id);
        drop(self); // release the old file before replacing it
        std::fs::rename(&tmp, &path)?;
        if let Some(dir) = path.parent() {
            if let Ok(d) = std::fs::File::open(if dir.as_os_str().is_empty() { Path::new(".") } else { dir }) {
                let _ = d.sync_all();
            }
        }
        // Only now: before the rename the old file (older generation) must
        // still be accepted.
        if container_id != [0u8; 16] {
            RollbackState::load()?.update(&container_id, new_gen)?;
        }
        Ok(())
    }

    /// Build the rotated copy at `tmp`; returns its generation.
    fn write_rotated_copy(&self, tmp: &Path, meta: &HeaderPayload, keep: &[Recipient<'_>]) -> Result<u64> {
        std::fs::copy(&self.path, tmp)?;
        let k_new = new_k_master();
        let has_gen = self.container_id != [0u8; 16];
        let store = open_store(tmp, k_new.clone(), self.cipher, 0, self.outer_slots, OUTER_ALLOC_SLOT, has_gen)?;

        // Re-encrypt every used slot in place in the copy.
        let used = self.store.used_slots();
        for &slot in &used {
            let plain = zeroize::Zeroizing::new(self.store.read(slot)?);
            store.write(slot, &plain)?;
        }
        let used_set: std::collections::HashSet<u64> = used.into_iter().collect();
        store.recover_allocation(&used_set, self.store.current_generation())?;
        store.save_free_list()?;

        // Fresh recipient area: random bytes, then the kept recipients,
        // bound to a fresh container nonce.
        let mut nonce = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut nonce);
        let mut area = vec![0u8; MAX_PASSWORD_SLOTS * PW_SLOT_SIZE + MAX_KEY_SLOTS * KEY_SLOT_SIZE];
        rand::thread_rng().fill_bytes(&mut area);
        write_bytes_at(tmp, HEADER_REGION_SIZE, &area)?;
        let (mut i, mut j) = (0usize, 0usize);
        for r in keep {
            match r {
                Recipient::Password(pw) => {
                    let slot = encode_password_slot(&k_new, pw, meta.kdf_profile, &nonce, i)?;
                    write_recipient_slot(tmp, i, &slot)?;
                    i += 1;
                }
                Recipient::PublicKey(pk) => {
                    let slot = encode_key_slot(&k_new, pk, self.cipher, &nonce, j)?;
                    write_key_slot_raw(tmp, j, &slot)?;
                    j += 1;
                }
            }
        }
        let payload = HeaderPayload {
            num_password_slots: i as u8,
            key_slot_mask: ((1u16 << j) - 1) as u8,
            nonce,
            ..meta.clone()
        };
        write_outer_header(tmp, &k_new, &payload)?;
        store.sync()?;
        let new_gen = store.current_generation();
        drop(store);
        std::fs::File::open(tmp)?.sync_all()?;
        Ok(new_gen)
    }

    // ── Node I/O ──────────────────────────────────────────────────────────────

    pub fn read_node(&self, slot: u64) -> Result<VaultNode> {
        let data = self.store.read(slot)?;
        rmp_serde::from_slice(&data).map_err(|e| VnmError::Serialization(e.to_string()))
    }
    pub fn write_node(&self, node: &VaultNode) -> Result<u64> {
        let slot    = self.store.alloc()?;
        let payload = rmp_serde::to_vec_named(node).map_err(|e| VnmError::Serialization(e.to_string()))?;
        self.store.write(slot, &payload)?;
        Ok(slot)
    }
    pub fn update_node(&self, slot: u64, node: &VaultNode) -> Result<()> {
        let payload = rmp_serde::to_vec_named(node).map_err(|e| VnmError::Serialization(e.to_string()))?;
        self.store.write(slot, &payload)
    }
    /// Free `slot` (wiped with random bytes).  An error means the wipe failed;
    /// the slot is freed anyway.
    pub fn free_node(&self, slot: u64) -> Result<()> { self.store.free_slot(slot) }

    // ── Directories (chain of DirectoryBlocks) ────────────────────────────────

    /// Read every block of the directory whose first block is at `slot`.
    fn dir_chain(&self, slot: u64) -> Result<Vec<(u64, DirectoryBlock)>> {
        let mut chain = Vec::new();
        let mut seen  = std::collections::HashSet::new();
        let mut cur   = Some(slot);
        while let Some(s) = cur {
            if !seen.insert(s) {
                return Err(VnmError::CorruptedSlot(s, "directory chain loops".into()));
            }
            match self.read_node(s)? {
                VaultNode::Directory(d) => { cur = d.next; chain.push((s, d)); }
                _ if s == slot => return Err(VnmError::NotADirectory(s)),
                _ => return Err(VnmError::CorruptedSlot(s, "expected directory block".into())),
            }
        }
        Ok(chain)
    }

    /// All entries of the directory at `slot`, across its whole chain.
    pub fn dir_entries(&self, slot: u64) -> Result<Vec<DirEntry>> {
        Ok(self.dir_chain(slot)?.into_iter().flat_map(|(_, d)| d.entries).collect())
    }

    /// Append `entry` to the directory at `slot`.  Does not check for
    /// duplicates: the caller decides how names compare.
    pub fn dir_add(&self, slot: u64, entry: DirEntry) -> Result<()> {
        let mut chain = self.dir_chain(slot)?;
        let (last_slot, last) = chain.last_mut().expect("chain has a first block");
        last.entries.push(entry);
        if dir_block_size(last)? <= DIR_BLOCK_BUDGET {
            return self.update_node(*last_slot, &VaultNode::Directory(last.clone()));
        }
        // Last block is full: move the entry to a new block linked after it.
        let entry = last.entries.pop().unwrap();
        let new_block = DirectoryBlock { kind: NodeKind::Directory, entries: vec![entry], next: None };
        let new_slot = self.write_node(&VaultNode::Directory(new_block))?;
        last.next = Some(new_slot);
        if let Err(e) = self.update_node(*last_slot, &VaultNode::Directory(last.clone())) {
            let _ = self.free_node(new_slot);
            return Err(e);
        }
        Ok(())
    }

    /// Remove the first entry matching `pred` from the directory at `slot`.
    /// A block other than the first that becomes empty is unlinked and freed.
    pub fn dir_remove(&self, slot: u64, pred: impl Fn(&DirEntry) -> bool) -> Result<Option<DirEntry>> {
        let mut chain = self.dir_chain(slot)?;
        for i in 0..chain.len() {
            let Some(pos) = chain[i].1.entries.iter().position(&pred) else { continue };
            let removed = chain[i].1.entries.remove(pos);
            if chain[i].1.entries.is_empty() && i > 0 {
                let (empty_slot, empty) = chain.remove(i);
                let (prev_slot, prev)   = &mut chain[i - 1];
                prev.next = empty.next;
                self.update_node(*prev_slot, &VaultNode::Directory(prev.clone()))?;
                self.free_node(empty_slot)?;
            } else {
                let (s, d) = &chain[i];
                self.update_node(*s, &VaultNode::Directory(d.clone()))?;
            }
            return Ok(Some(removed));
        }
        Ok(None)
    }

    /// Free every block of the directory at `slot`, the first one included.
    pub fn dir_free(&self, slot: u64) -> Result<()> {
        let mut res = Ok(());
        for (s, _) in self.dir_chain(slot)? {
            if let Err(e) = self.free_node(s) { res = Err(e); }
        }
        res
    }
    pub fn root_slot(&self) -> u64 { self.root_slot }
    pub fn path(&self) -> &Path { &self.path }

    /// Persist the volume state: Merkle root, allocation bitmap, generation.
    ///
    /// The allocation block is the commit point, so the order is: data slots
    /// reach the disk (fsync), then the allocation block is written, then
    /// fsync again.  A power cut before the second fsync leaves either the
    /// old or the new allocation block, or a torn one, which is detected at
    /// the next mount (`AllocationBlockCorrupted`) and repaired by
    /// `open_recover`.
    pub fn flush(&self) -> Result<()> {
        self.persist(true)
    }

    /// Same as `flush` without the fsyncs: the state is in the kernel page
    /// cache, so it survives a crash of this process (not a power cut).
    /// Cheap enough to call after each file close.
    pub fn checkpoint(&self) -> Result<()> {
        self.persist(false)
    }

    fn persist(&self, durable: bool) -> Result<()> {
        // Root from in-memory leaves: no disk read for slots written this session.
        if self.store.is_merkle_dirty() {
            self.store.update_merkle_root()?;
        }
        if durable { self.store.sync()?; }
        self.store.save_free_list()?;
        if durable { self.store.sync()?; }
        // Persist updated generation to anti-rollback state (no-op for legacy containers)
        if self.container_id != [0u8; 16] {
            RollbackState::load()?.update(&self.container_id, self.store.current_generation())?;
        }
        Ok(())
    }

    /// Reset the anti-rollback baseline for this container.
    ///
    /// Call this after a deliberate restore from backup, so the next mount
    /// accepts the restored (lower) generation without raising an error.
    pub fn reset_rollback_state(&self) -> Result<()> {
        if self.container_id == [0u8; 16] { return Ok(()); }
        RollbackState::load()?.reset(&self.container_id)
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Generate a fresh random K_master directly into a locked heap allocation.
/// The random bytes are never placed on the stack — zeros are initialised
/// first (not sensitive), then overwritten in place with random data.
fn new_k_master() -> LockedMemory<[u8; 32]> {
    let mut lm = LockedMemory::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut *lm);
    lm
}

fn open_store(path: &Path, k: LockedMemory<[u8; 32]>, c: CipherAlgorithm, s: u64, l: u64, a: u64, has_gen: bool) -> Result<SlotStore> {
    let f = OpenOptions::new().read(true).write(true).open(path)?;
    Ok(SlotStore::new(f, k, c, s, l, a, has_gen))
}

fn write_bytes_at(path: &Path, offset: u64, data: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new().write(true).open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    f.write_all(data)?;
    Ok(())
}

fn read_512_at(path: &Path, offset: u64) -> Result<[u8; 512]> {
    let mut f   = std::fs::File::open(path)?;
    let mut buf = [0u8; 512];
    f.seek(SeekFrom::Start(offset))?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_empty_dir(store: &SlotStore, slot: u64) -> Result<()> {
    let node = VaultNode::Directory(DirectoryBlock::empty());
    let data = rmp_serde::to_vec_named(&node).map_err(|e| VnmError::Serialization(e.to_string()))?;
    store.write(slot, &data)
}

fn dir_block_size(block: &DirectoryBlock) -> Result<usize> {
    rmp_serde::to_vec_named(&VaultNode::Directory(block.clone()))
        .map(|v| v.len())
        .map_err(|e| VnmError::Serialization(e.to_string()))
}

/// `dir/.name.rotate.tmp` next to the container (same filesystem, so the
/// final rename is atomic).
fn rotation_tmp_path(path: &Path) -> PathBuf {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    path.with_file_name(format!(".{name}.rotate.tmp"))
}

fn label_from(raw: [u8; 64]) -> Option<String> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(64);
    if end == 0 { None } else { String::from_utf8(raw[..end].to_vec()).ok() }
}

/// Byte offset of password slot `i` in the file.
fn pw_slot_offset(i: usize) -> u64 {
    HEADER_REGION_SIZE + (i * PW_SLOT_SIZE) as u64
}

/// Byte offset of ML-KEM key slot `j` in the file.
fn key_slot_offset(j: usize) -> u64 {
    HEADER_REGION_SIZE + (MAX_PASSWORD_SLOTS * PW_SLOT_SIZE + j * KEY_SLOT_SIZE) as u64
}

fn write_recipient_slot(path: &Path, i: usize, slot: &[u8; PW_SLOT_SIZE]) -> Result<()> {
    write_bytes_at(path, pw_slot_offset(i), slot)
}

fn read_key_slot_raw(path: &Path, j: usize) -> Result<[u8; KEY_SLOT_SIZE]> {
    let mut f   = std::fs::File::open(path)?;
    let mut buf = [0u8; KEY_SLOT_SIZE];
    f.seek(SeekFrom::Start(key_slot_offset(j)))?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_key_slot_raw(path: &Path, j: usize, slot: &[u8; KEY_SLOT_SIZE]) -> Result<()> {
    write_bytes_at(path, key_slot_offset(j), slot)
}

/// Try the first `n` password slots.  Returns (K_master locked, cipher) on success.
fn try_pw_slots(path: &Path, pw: &[u8], n: u8, nonces: &[[u8; 64]]) -> Result<Option<(LockedMemory<[u8; 32]>, CipherAlgorithm)>> {
    for i in 0..n as usize {
        let slot = read_pw_slot_raw(path, i)?;
        if let Some(result) = try_password_slot(&slot, pw, nonces, i)? { return Ok(Some(result)); }
    }
    Ok(None)
}

fn read_pw_slot_raw(path: &Path, i: usize) -> Result<[u8; PW_SLOT_SIZE]> {
    let mut f   = std::fs::File::open(path)?;
    let mut buf = [0u8; PW_SLOT_SIZE];
    f.seek(SeekFrom::Start(pw_slot_offset(i)))?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Try every key slot (unused ones hold random bytes and simply fail).
fn try_key_slots(path: &Path, private: &HybridPrivateKey, nonces: &[[u8; 64]]) -> Result<Option<(LockedMemory<[u8; 32]>, CipherAlgorithm)>> {
    for j in 0..MAX_KEY_SLOTS {
        let slot = read_key_slot_raw(path, j)?;
        if let Some(result) = try_key_slot(&slot, private, nonces, j)? { return Ok(Some(result)); }
    }
    Ok(None)
}

/// Write the outer header (primary + backup at EOF-1024).
fn write_outer_header(path: &Path, k_master: &[u8; 32], payload: &HeaderPayload) -> Result<()> {
    let hdr = encode_header(payload, k_master)?;
    let file_size = std::fs::metadata(path)?.len();
    write_bytes_at(path, 0, &hdr)?;                         // primary
    write_bytes_at(path, file_size - TAIL_SIZE, &hdr)       // backup (EOF-1024)
}

/// Find the hidden header with `password`: primary at EOF-512, backup at
/// [512..1024].  One Argon2id per distinct header copy (the backup is skipped
/// when identical to the primary), then every cipher is probed.
fn find_hidden_header(path: &Path, file_size: u64, password: &[u8]) -> Option<(LockedMemory<[u8; 32]>, HeaderPayload)> {
    let primary = read_512_at(path, file_size.saturating_sub(512)).ok();
    let backup  = read_512_at(path, 512).ok().filter(|b| Some(b) != primary.as_ref());
    for raw in [primary, backup].into_iter().flatten() {
        let Ok(k) = derive_hidden_key(&raw, password) else { continue };
        for &cipher in ALL_CIPHERS {
            if let Ok(meta) = decode_header(&raw, &k, cipher, true) {
                return Some((k, meta));
            }
        }
    }
    None
}

