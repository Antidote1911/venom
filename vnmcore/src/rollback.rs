//! Anti-rollback state tracking.
//!
//! Each container has a `container_id` (16 random bytes, stored in the AEAD-
//! protected header body) and a monotonically increasing `generation` counter
//! embedded in its allocation block.
//!
//! On every `VnmContainer::flush()`, the generation is incremented on disk and
//! the new value is persisted to a local state file. On the next mount, the
//! current generation is compared to the last-seen value: if it regressed, the
//! container may have been replaced with an older copy (backup replay, cloud
//! sync going backwards, etc.) and the mount is refused.
//!
//! ## State file
//!
//! `<config>/rollback.json` (see `paths::config_dir`, usually
//! `~/.config/venom/`) — JSON object mapping container_id (hex) to the
//! last-seen generation number.
//!
//! Updates are read-modify-write under an exclusive lock on
//! `rollback.json.lock`, written to a temporary file and renamed: two
//! processes updating different containers do not lose each other's entries,
//! and a crash never leaves a half-written file.  A file that exists but
//! cannot be read or parsed is an error (`RollbackStateUnreadable`), not an
//! empty state: silently starting over would disable the protection.
//!
//! Deleting this file or a specific entry is the "force mount" escape hatch
//! for legitimate restore scenarios.
//!
//! ## Limitations
//!
//! - Per-device only: moving the container to another machine loses the baseline.
//! - First mount on a new device establishes a new baseline (no protection until then).
//! - Write failures to the state file are returned as errors; the container
//!   remains readable but the baseline is not updated.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::{Result, VnmError};

pub struct RollbackState {
    path:    PathBuf,
    entries: HashMap<String, u64>,
}

impl RollbackState {
    /// Load the local rollback state.  A missing file is an empty state; an
    /// unreadable or corrupt one is an error.
    pub fn load() -> Result<Self> {
        let path = state_path();
        let entries = read_entries(&path)?;
        Ok(Self { path, entries })
    }

    /// Check whether `current_gen` is consistent with the stored baseline.
    ///
    /// - No entry for this container → Ok (first mount, no baseline yet).
    /// - `current_gen >= stored` → Ok (normal operation or forward progress).
    /// - `current_gen < stored`  → `Err(VnmError::RollbackDetected)`.
    pub fn check(&self, container_id: &[u8; 16], current_gen: u64) -> Result<()> {
        let key = hex::encode(container_id);
        if let Some(&stored) = self.entries.get(&key) {
            if current_gen < stored {
                return Err(VnmError::RollbackDetected {
                    current_gen,
                    expected_gen: stored,
                });
            }
        }
        Ok(())
    }

    /// Last generation seen for this container, if any.
    pub fn last_generation(&self, container_id: &[u8; 16]) -> Option<u64> {
        self.entries.get(&hex::encode(container_id)).copied()
    }

    /// Update the stored generation and persist to disk.
    pub fn update(&mut self, container_id: &[u8; 16], gen: u64) -> Result<()> {
        let key = hex::encode(container_id);
        self.modify(|e| { e.insert(key, gen); })
    }

    /// Remove the baseline for this container.
    ///
    /// Use this to allow mounting a known-good backup or restore without
    /// triggering a rollback error on the next open.
    pub fn reset(&mut self, container_id: &[u8; 16]) -> Result<()> {
        let key = hex::encode(container_id);
        self.modify(|e| { e.remove(&key); })
    }

    /// Locked read-modify-write of the state file.
    fn modify(&mut self, f: impl FnOnce(&mut HashMap<String, u64>)) -> Result<()> {
        let dir = self.path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir)?;
        let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true)
            .open(self.path.with_extension("json.lock"))?;
        lock.lock()?;
        let mut entries = read_entries(&self.path)?; // latest state, under the lock
        f(&mut entries);
        let json = serde_json::to_string_pretty(&entries)
            .map_err(|e| VnmError::Serialization(e.to_string()))?;
        let tmp = self.path.with_extension(format!("json.{}.tmp", std::process::id()));
        let written = (|| -> std::io::Result<()> {
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        })();
        if written.is_err() { let _ = std::fs::remove_file(&tmp); }
        written?;
        self.entries = entries;
        Ok(()) // lock released when `lock` is dropped
    }
}

fn read_entries(path: &Path) -> Result<HashMap<String, u64>> {
    match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s).map_err(|e| VnmError::RollbackStateUnreadable(
            format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
        Err(e) => Err(VnmError::RollbackStateUnreadable(format!("{}: {e}", path.display()))),
    }
}

fn state_path() -> PathBuf {
    crate::paths::config_dir().join("rollback.json")
}
