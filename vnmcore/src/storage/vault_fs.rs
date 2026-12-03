use serde::{Deserialize, Serialize};

/// Bytes of user data per chunk (head inline or continuation slot).
pub const CHUNK_SIZE: usize = 30_000;

/// Max continuation-slot ids stored directly in the head FileBlock before
/// spilling into a FileIndexBlock chain.
///
/// The head already carries up to CHUNK_SIZE bytes of inline data, which
/// leaves about 2.6 KB of the slot payload: 256 ids × 9 bytes (worst-case
/// MessagePack u64) = 2 304 bytes fits with room for the field names.
pub const MAX_DIRECT_SLOTS: usize = 256;

/// Max slot ids per FileIndexBlock: 3 000 × 9 bytes (worst-case MessagePack
/// u64) = 27 KB, under SLOT_PAYLOAD_CAPACITY.
pub const MAX_INDEX_SLOTS: usize = 3_000;

/// Serialized-size budget for one DirectoryBlock, kept under
/// SLOT_PAYLOAD_CAPACITY with a margin for the `next` field.
pub const DIR_BLOCK_BUDGET: usize = super::slot_store::SLOT_PAYLOAD_CAPACITY - 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Directory,
    File,      // head slot: metadata + chunk 0 inline
    FileData,  // continuation chunk
    FileIndex, // overflow slot-id index
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirEntry {
    pub name: String,
    pub slot: u64,
    pub kind: NodeKind,
}

/// One block of a directory.  A directory is a chain of blocks: the first
/// lives at the directory's own slot (its identity), the rest are linked
/// through `next`.  Old single-block directories have no `next` field.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryBlock {
    pub kind:    NodeKind,
    pub entries: Vec<DirEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next:    Option<u64>,
}

impl DirectoryBlock {
    pub fn empty() -> Self {
        Self { kind: NodeKind::Directory, entries: vec![], next: None }
    }
}

/// Head slot of a file.
///
/// Stores file metadata and the ordered index of continuation-slot ids.
/// Chunk 0 data is stored inline in `data`; chunks 1..N live in `data_slots`.
/// For files larger than MAX_DIRECT_SLOTS + 1 chunks the overflow index chains
/// through FileIndexBlock slots via `index_chain`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileBlock {
    pub kind:        NodeKind,    // File
    pub total_size:  u64,
    /// Slot ids for continuation chunks 1, 2, … (chunk 0 is inline in `data`).
    pub data_slots:  Vec<u64>,
    /// First overflow FileIndexBlock slot, or None if all ids fit in data_slots.
    pub index_chain: Option<u64>,
    /// Inline payload for chunk 0 (≤ CHUNK_SIZE bytes).
    #[serde(with = "serde_bytes")]
    pub data:        Vec<u8>,
}

/// Continuation data chunk — stores bytes for one chunk of a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDataBlock {
    pub kind: NodeKind, // FileData
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

/// Overflow index slot for files with more than MAX_DIRECT_SLOTS continuation chunks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileIndexBlock {
    pub kind:       NodeKind, // FileIndex
    pub slot_ids:   Vec<u64>,
    pub next_index: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum VaultNode {
    Directory(DirectoryBlock),
    File(FileBlock),
    FileData(FileDataBlock),
    FileIndex(FileIndexBlock),
}
