# Security Policy

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Send a private report to: **libertykondracki28@outlook.com**

Please include:
- A description of the vulnerability and its impact
- Steps to reproduce or a proof-of-concept
- The affected component (`vnmcore`, `vnmcore-ffi`, `venom` Qt frontend)

You will receive an acknowledgement within **72 hours** and a status update
within **7 days**. We will coordinate a fix and disclosure timeline with you.

---

## Supported Versions

| Version | Supported |
|---------|-----------|
| `master` (latest) | ✓ |
| Older commits | ✗ |

Venom has not yet reached a stable release. All security fixes are applied
to `master`. There are no backport branches.

---

## Security Properties

### Encryption

| Property | Value |
|----------|-------|
| Default cipher | XChaCha20-Poly1305 — 192-bit random nonce (birthday bound 2⁹⁶) |
| Alt cipher — Deoxys-II-256 | 120-bit random nonce (birthday bound 2⁶⁰); CAESAR "defense in depth" finalist |
| Alt cipher — Serpent-256-EAX | 128-bit random nonce; EAX = CTR + OMAC (Serpent-based MAC, no external primitive) |
| Triple cipher | XChaCha20-Poly1305 + Deoxys-II-256 + Serpent-256-EAX — 111 B overhead per slot; three 256-bit subkeys via BLAKE3 `derive_key()`, each layer authenticated independently |
| Password slot protection | **Always Triple** — `K_master` in password slots is wrapped with Triple regardless of the container's data cipher |
| Per-slot key isolation | `slot_key = BLAKE3_derive_key("venom:slot:v1", K_master‖slot_index)` — cipher-level compromise of one slot does not expose K_master or other slot keys |
| Slot integrity | 128-bit AEAD tag per slot (or 48 B for Triple); slot_index in both derived key and AAD (two independent binding layers) |
| Global integrity | BLAKE3 Merkle tree over all encrypted slots; root stored in allocation block; verified at mount time (one read of every used slot) — detects external slot modification, removal, or an old copy of a slot put back. Updated incrementally afterwards, without reading the disk |
| Cipher anonymity | Byte 64 of the header is always `0`; the real cipher is discovered blindly via AEAD probing (all 4 ciphers tried) during open. An observer without the password cannot determine which cipher a container uses. |

Every slot is independently authenticated. Bit-flip attacks and slot-swap
attacks are detected before decryption completes.

### Recipient Slots and Header (format v3)

- Each recipient slot's AAD contains the container nonce (outer header bytes
  0..64, fixed at creation) and the slot index: a slot copied from another
  container, or moved to another index, does not decrypt.
- The outer header's plaintext prefix (nonce, KDF profile, password slot
  count) is part of the header body's AAD: tampering with it makes the header
  fail to decrypt.  The key slot count is no longer in clear (encrypted
  `key_slot_mask`; all 8 key slots are tried).
- Format 2 containers are refused with an explicit error.

### Revocation

Removing a recipient overwrites its slot, but whoever already opened the
container knows `K_master`.  `VnmContainer::rotate_master_key(keep)` revokes
for real: new `K_master`, every used outer slot re-encrypted, recipient area
rewritten with only the listed passwords / public keys and a new container
nonce.  The work is done on a copy that atomically replaces the original.
A revoked recipient who kept a copy of the old file can still read what it
contained, nothing written afterwards.  GUI: Container → Revoke Access.

### Key Memory Protection

The master key (`K_master`) is generated and decrypted directly into
`mlock(2)`-pinned heap pages, preventing the OS from writing it to the
swap file. The memory is also zeroed via `Zeroize` on drop.

- Each locked value has its own page (munlock is per page and not
  reference-counted), marked `MADV_DONTDUMP` on Linux (not in core dumps).
- If `mlock` fails (e.g. `RLIMIT_MEMLOCK`), a warning is printed once on
  stderr and `LockedMemory::is_locked()` returns false.
- Transient secrets are zeroized on drop: Argon2id outputs, per-slot keys,
  Triple subkeys, X25519 / ML-KEM shared secrets and the hybrid key, private
  key scalars (`HybridPrivateKey`), slot plaintext buffers before encryption.
- Qt GUI: password fields are cleared once read, and the `QString` copies and
  UTF-8 buffers passed to the core are overwritten after use (best effort:
  copies made by Qt itself are out of reach).

### Key Files

- Files holding a private key are created with mode 0600 from the start
  (temporary file in the same directory, fsync, rename).
- Passphrase-protected `.key` files (version 2) authenticate their whole
  public header (label, fingerprint, public keys, salt, KDF profile) as AAD.
  Version 1 files are still read.

### Anti-Rollback

Each container carries a monotonically increasing generation counter in its
allocation block. On every `flush()`, the counter is incremented and the new
value is persisted to `<config>/rollback.json` (`$VENOM_CONFIG_DIR`,
`$XDG_CONFIG_HOME/venom`, `~/.config/venom` or `%APPDATA%\venom`). Updates
are locked read-modify-write with an atomic rename; an unreadable state file
is an error (`RollbackStateUnreadable`), not a silent reset. On the next open,
if the container's generation is lower than the stored baseline,
`VnmError::RollbackDetected` is returned — the container may have been
replaced with an older copy (backup replay, cloud sync regression).
`VnmContainer::reset_rollback_state()` resets the baseline for deliberate restores.

### Key Derivation

| Profile | Algorithm | Memory | Iterations | Parallelism |
|---------|-----------|-------:|----------:|------------:|
| `interactive` | Argon2id (RFC 9106) | 64 MiB | 3 | 4 |
| `sensitive`   | Argon2id (RFC 9106) | 256 MiB | 4 | 4 |

Argon2id is memory-hard: GPU farms and ASICs are impractical at these
parameters. The KDF profile is stored as a 1-byte id (0 or 1) — exact
parameters are not exposed.

### Recipient Model

- **Password slots** (max 8): `Argon2id(password, salt) → Triple_AEAD(K_master)`
  Password slots always use Triple encryption for the strongest possible key
  wrapping, independently of which cipher the container data uses.
- **Hybrid key slots** (max 8): `X25519 + ML-KEM-1024 → AEAD(K_master)`
  - Recipient identity is **not exposed** — no plaintext fingerprint in
    slots; all slots are tried blindly on open (recipient anonymity).
  - Post-quantum security: resistant to Shor's algorithm as long as
    ML-KEM-1024 holds; falls back to X25519 security if ML-KEM is broken.

### USB Key Workflow

Private key material can be kept exclusively on a USB drive, never written to the host machine:

- **Generate to USB**: the Key Manager saves `<fingerprint>.key` directly to `<usb>/venom/`
  via `vnm_key_generate_to_dir()` — the local key store is never touched.
- **Mount from USB**: the GUI detects `.key` files on removable volumes via `QStorageInfo`
  and reads them in-place. The path is passed directly to the decryption routine; no copy
  is made on the host disk.
- **Air-gap use case**: take the container to a work machine, insert USB, decrypt, eject —
  no key material ever persists on the work machine.
- **Combined protection**: pair USB key with a passphrase on the `.key` file for two-factor
  security (something you have + something you know).

### Plausible Deniability

What an observer without the hidden password sees is the same whether or
not a hidden volume exists:

- **Same file size** — the layout never depends on the hidden volume (the
  file tail is always 1024 bytes).
- **Same outer header** — the outer volume always claims every data slot;
  the hidden volume lives in the top slots, which the outer volume sees as
  free space, and its allocation bitmap marks them free.
- **No plaintext marker** — data slots, headers and recipient slots are sealed
  blocks (nonce + ciphertext + tag) with no magic, version or length in clear.
  A used slot cannot be told apart from a free slot (random bytes).
- **Hidden header is pure noise** — [0..64] Argon2id salt (its low bit carries
  the KDF profile), [64..68] random, [68..512] sealed body. Its two positions
  (EOF-512 and [512..1024]) hold random bytes when there is no hidden volume.
- The entire file is filled with random bytes at creation, and freed slots
  are overwritten with random bytes.

**Overwrite risk.** Because the outer volume claims the whole capacity, writing
to it can overwrite the hidden volume once its free space at the start of the
file runs out (it allocates from the lowest slot up). `VnmContainer::open_protected`
opens the outer volume with the hidden password as well and keeps the hidden
slots out of the allocator for that session; nothing about it is written to
disk. In the GUI: "Protect hidden volume" in the mount form.

**Limits.**
- After the hidden volume has been mounted, `rollback.json`
  holds one more container id than there are containers: a local trace.
- Format v1 containers (before this change) leaked the hidden volume (file
  size, plaintext markers, outer header slot count) and are no longer opened.

### Forward Secrecy

Freed data slots are immediately overwritten with random bytes before being
returned to the free list. Deleted files leave no recoverable ciphertext.

---

## Known Limitations

| Limitation | Impact |
|------------|--------|
| Hidden volume: single password only | The hidden volume does not support ML-KEM key recipients or multiple passwords. |
| Recovery is manual | After a crash the normal open refuses an inconsistent volume; `VnmContainer::open_recover` repairs it (rebuilds the allocation from the tree, frees orphaned slots) but accepts the on-disk content as is. Not exposed in the GUI yet. |
| Custom filesystem format | A forensic examiner with the key can identify the Venom VaultNode format. Standard filesystems (FAT, ext4) inside the container would offer stronger format deniability. |
| Chunk 0 not written until `close()` | A crash before `close()` may leave write-through chunks on disk that are not referenced in the head slot index. |
| Write atomicity | Slots are rewritten in place: a crash in the middle of a slot write leaves that slot unreadable (the AEAD fails). The volume state is checkpointed on file close (at most every 2 s) and made durable on `fsync` and unmount. |

---

## Cryptographic Dependencies

| Crate | Algorithm | Notes |
|-------|-----------|-------|
| `chacha20poly1305 0.11` | XChaCha20-Poly1305 (192-bit nonce) | RustCrypto, kept up to date |
| `deoxys 0.2` | Deoxys-II-256 AEAD (120-bit nonce) | RustCrypto, standalone cipher + Triple layer 2 |
| `eax 0.6` | EAX mode (CTR + OMAC) | RustCrypto, used with `Serpent256` newtype |
| `serpent 0.6.0` | Serpent block cipher (128-bit blocks, 256-bit key via `Serpent256` newtype) | RustCrypto; used in EAX mode for both standalone cipher and Triple layer 3 |
| `cipher 0.5` | `BlockCipherEncrypt`, `BlockCipherEncClosure` traits | RustCrypto |
| `hybrid-array 0.4` | `Array<u8, U16>` block type, typenum bounds | RustCrypto |
| `ml-kem 0.3` | ML-KEM-1024 (FIPS 203) | RustCrypto, kept up to date |
| `x25519-dalek 3` | X25519 ECDH (`curve25519-dalek 5`; 4.x had RUSTSEC-2026-0620) | kept up to date |
| `argon2 0.5` | Argon2id (RFC 9106) | RustCrypto, kept up to date |
| `blake3 1` | BLAKE3 — hashing, `derive_key()` (Triple subkeys, KEM combiner, per-slot keys), Merkle tree, fingerprints | kept up to date |
| `zeroize` | Memory zeroing on drop | RustCrypto, kept up to date |
| `libc` | `mlock(2)` / `munlock(2)` / `madvise(2)` | Unix only, for K_master swap and core-dump protection |

Dependencies are reviewed on each update. CI runs `cargo audit --deny
warnings` on every push; the only ignored advisory (`paste`, unmaintained,
compile-time only, pulled in by `winfsp`) is justified in `.cargo/audit.toml`.
