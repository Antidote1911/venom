# Venom — Project Status

> Last updated: 2026-12-03

## What is Venom?

Venom is a cryptographic container filesystem written in Rust, inspired by VeraCrypt.
A container is a **single opaque file** (`.vnm`). Its entire content is encrypted —
an attacker who sees the file cannot determine how many files are stored inside, their
names, sizes, or directory structure. The same file can host two independent volumes
(plausible deniability) and can be decrypted by multiple independent recipients,
each with their own credential (password or post-quantum hybrid private key).

### Workspace layout

```
venom/
├── vnmcore/      Core library: crypto, slot store, virtual filesystem, OS drivers
│   ├── src/
│   │   ├── container/   header v3, CipherAlgorithm (4 ciphers), KdfParams, recipient slots
│   │   ├── crypto/      Argon2id KDF, XChaCha20 / Deoxys-II-256 / Serpent-256-EAX / Triple,
│   │   │                hybrid_kem (X25519 + ML-KEM-1024), key file format
│   │   ├── storage/     SlotStore (per-slot BLAKE3 key derivation, BLAKE3 Merkle tree),
│   │   ├── storage/     SlotStore, VaultNode, DirectoryBlock, FileBlock
│   │   └── fs/          VnmContainer API, engine (shared op_* layer), FUSE (Unix), WinFSP (Windows)
│   ├── tests/           56 integration tests
│   └── examples/        mount_test — diagnostic CLI tool
└── venom/        Qt6/C++20 frontend
    └── src/
        ├── backend/     VenomCore (Qt↔FFI bridge), MountWorker
        └── ui/          MainWindow (.ui + .cpp)
```

---

## Done

### Container format — `.vnm` (version 3; see FORMAT.md)

```
[0..512]         Outer header — sealed with K_master
[512..1024]      Hidden header backup (or random bytes)
[1024..2368]     Password recipient area: 8 × 168 B
                   salt(32) + profile(1) + sealed Triple(K_master, 135 B)
                   Password slots always use Triple regardless of container cipher.
[2368..16248]    Hybrid key recipient area: 8 × 1735 B
                   x25519_eph_pk(32) + mlkem_ct(1568) + sealed(K_master, ≤135 B)
[16248..]        Data slots (32 KB each, each one sealed block, no clear field)
[EOF-1024..EOF-512]  Outer header backup
[EOF-512..EOF]   Hidden header primary (or random bytes)
```

Version 1 and 2 containers are no longer opened (v1 leaked the hidden volume; v2 lacked recipient-slot binding).

**Key design**: `K_master` is a random 32-byte key, never derived from a password.
Credentials only serve to decrypt `K_master`. Adding or removing a recipient
**never re-encrypts any data**; `rotate_master_key` does, to revoke for real.

- [x] Slot layout, header format, allocation bitmap, file chain — definitive
- [x] **Format v2** — no plaintext marker anywhere; same file size and outer header with or without a hidden volume; `open_protected` keeps the hidden volume safe while writing to the outer one
- [x] **Format v3** — recipient slots bound to their container and index; plaintext header fields authenticated; key slots tracked by an encrypted mask
- [x] Serialization: MessagePack (`rmp-serde`, named fields) — readable from any language
- [x] Header backup: outer at EOF-1024 (geographic separation), hidden at [512..1024]
- [x] Anti-rollback: monotonic generation counter in allocation block + `<config>/rollback.json` (locked, atomic writes)

### Cipher algorithms

| ID | Algorithm | Notes |
|---:|-----------|-------|
| 0 | XChaCha20-Poly1305 | Default; 192-bit nonce |
| 1 | Deoxys-II-256 | CAESAR finalist; 120-bit nonce |
| 2 | Serpent-256-EAX | EAX = CTR + OMAC; 128-bit nonce |
| 3 | Triple (cascade) | XChaCha20-Poly1305 → Deoxys-II-256 → Serpent-256-EAX |

Password slots always use Triple encryption for `K_master`.
Cipher is never stored in plaintext — discovered by blind AEAD probing on open.

### Security hardening vs VeraCrypt

| Property | VeraCrypt | Venom |
|---|:---:|:---:|
| Per-slot AEAD integrity | ✗ XTS | ✓ |
| Memory-hard KDF (Argon2id) | ✗ PBKDF2 | ✓ |
| Deleted slot wiped | ✗ | ✓ |
| Random nonce per write | ✗ deterministic | ✓ |
| Salt 64 bytes | ✓ | ✓ |
| KDF params hidden | ~ trial | ~ profile ID |
| Hidden volume deniability | ✓ | ✓ |
| Multi-recipient | ✗ | ✓ |
| Post-quantum + classical hybrid | ✗ | ✓ |
| Header backup | ✓ | ✓ outer + hidden |
| Anti-rollback | ✗ | ✓ |
| K_master always Triple-wrapped | ✗ | ✓ password slots |

Full analysis: see `SECURITY.md`.

### Multi-recipient containers — hybrid post-quantum

#### Cryptographic design

Two **fully independent** keypairs — neither derived from the other:

```
X25519     classical ECDH  (fast, universally deployed)
ML-KEM-1024 post-quantum   (NIST FIPS 203, Category 5, ~256-bit PQ security)
```

**Encapsulation** (adding a recipient):
```
x25519_eph_sk = random()
x25519_shared = X25519(x25519_eph_sk, recipient.x25519_pk)
(mlkem_ct, mlkem_ss) = ML-KEM.Encaps(recipient.mlkem_ek)

hybrid_key = BLAKE3_derive_key(
    context  = "venom:hybrid:v1",
    material = x25519_shared  (32 B)
             || mlkem_ss      (32 B)
             || x25519_eph_pk (32 B, ciphertext binding)
             || mlkem_ct      (1568 B, ciphertext binding)
)
```

**Security**: an attacker must break **both** X25519 and ML-KEM-1024 simultaneously.
If quantum computers break X25519 → ML-KEM-1024 still holds.
If ML-KEM-1024 has a classical weakness → X25519 still holds.

- [x] `hybrid_generate()` → `HybridPrivateKey { x25519_sk, x25519_pk, mlkem_seed, mlkem_ek }`
- [x] `hybrid_encapsulate(pub)` → `(x25519_eph_pk, mlkem_ct, hybrid_key)`
- [x] `hybrid_decapsulate(priv, x25519_eph_pk, mlkem_ct)` → `hybrid_key`
- [x] `fingerprint` = `BLAKE3(x25519_pk || mlkem_ek)[0..8]`
- [x] Password slots (up to 8) — independent Argon2id salt per slot, always Triple-encrypted
- [x] Hybrid key slots (up to 8) — blind AEAD probing (all 4 ciphers) on open
- [x] `VnmContainer::open(path, OpenCredential::Password(pw))`
- [x] `VnmContainer::open(path, OpenCredential::PrivateKey(&hybrid_key))`
- [x] `add_key_recipient(&HybridPublicKey)` — no data re-encryption
- [x] `remove_key_recipient(slot_index)` — wipes slot with random bytes (other slots stay in place)
- [x] `rotate_master_key(&[Recipient])` — new `K_master`, data re-encrypted on a copy, atomic replace; only the listed recipients are kept
- [x] `list_recipients()` → type + slot_index per slot

### Hybrid key file format

**`.key`** — complete keypair (two variants, distinguished by `protected` byte):

*Unprotected* (1 785 bytes — relies on file mode 0600, set at creation):
```
b"VKEY" + version u32 + created_at u64 + label[64] + fingerprint[8]
        + x25519_pk[32] + mlkem_ek[1568]   ← PUBLIC, always in plaintext
        + protected=0
        + x25519_sk[32] + mlkem_seed[64]   ← private, plaintext
```

*Passphrase-protected* (1 898 bytes — private scalars encrypted):
```
b"VKEY" + version + created_at + label + fingerprint
        + x25519_pk[32] + mlkem_ek[1568]   ← PUBLIC, always in plaintext
        + protected=1
        + argon2_salt[64] + kdf_profile[1]
        + encrypt_block(                    ← private, XChaCha20-Poly1305 AEAD
            Argon2id(passphrase, salt),
            aad = "vnm:key:protect:v2" || bytes[0..1754]   (v1 files: "vnm:key:protect:v1"),
            x25519_sk[32] || mlkem_seed[64]
          ) = 144 bytes
```

**`.pub`** — public portion only, 1 688 bytes (safe to share freely):
```
b"VPUB" + version u32 + created_at u64 + label[64] + fingerprint[8]
        + x25519_pk[32] + mlkem_ek[1568]
```

### VnmContainer API

```rust
VnmContainer::create(path, password, size, cipher, kdf, label, hidden_opts)
VnmContainer::open(path, OpenCredential::Password(pw))
VnmContainer::open(path, OpenCredential::PrivateKey(&hybrid_key))
container.add_key_recipient(&hybrid_pub)
container.add_password_recipient(&new_password)
container.remove_key_recipient(slot_index)
container.rotate_master_key(&[Recipient::Password(pw), Recipient::PublicKey(&pk)])
container.list_recipients() -> Vec<RecipientInfo>
container.read_node / write_node / update_node / free_node / flush
```

### File system engine (`fs/engine.rs`)

- [x] `VenomFs`: every operation is an `op_*` method returning `Result<T, errno>`,
  shared by both drivers and tested without mounting
- [x] Chunk-level LRU cache, write-through, index chains, checkpoints

### FUSE driver — Linux / macOS (`fs/fuse.rs`)

- [x] Thin `fuser 0.19` `Filesystem` adapter over the engine; `FOPEN_DIRECT_IO`; no libfuse needed to build
- [x] `mount_with(…, on_mounted)`: the callback runs only once the kernel mount succeeded
- [x] `statfs` in slot units (`df` shows the real capacity)
- [x] Forward secrecy: freed slots overwritten; mount options hardened

### WinFSP driver — Windows (`fs/winfsp.rs`)

- [x] Thin `winfsp 0.13` `FileSystemContext` adapter over the same engine
  (paths resolved from the root, case-sensitive names, FILETIME, drive letter or directory)
- [x] `mount_with` / `unmount(mountpoint)`; external dismount detected
- [x] Requires WinFSP installed (https://winfsp.dev); the DLL is delay-loaded
- [x] Compile-checked from Linux:
  `RUSTC_BOOTSTRAP=1 cargo clippy -p vnmcore -p vnmcore-ffi --target x86_64-pc-windows-msvc --no-default-features --features vnmcore-ffi/winfsp-docs`
  (needs `clang-cl`, `llvm-lib` and `CC_x86_64_pc_windows_msvc=clang-cl`
  `AR_x86_64_pc_windows_msvc=llvm-lib`; the `winfsp-docs` feature uses pre-generated
  bindings and must never be used for a real build)
- [ ] **Never run on Windows yet**

### Tests — all passing

| Suite | Count | Covers |
|-------|------:|--------|
| `crypto_tests` | 16 | XChaCha20 / Deoxys-II-256 / Serpent-256-EAX / Triple AEAD, wrong key, AAD binding, tamper, KDF, Triple container create/open |
| `container_tests` | 21 | create/open (all 4 ciphers), wrong password, CRUD, persistence, hidden volume, hybrid KEM, add recipient, multiple recipients, key file passphrase, rollback detection, Merkle verification, Merkle tamper detection |
| `deniability_tests` | 8 | same size / capacity with or without hidden volume, no plaintext marker, slot entropy, protected mode, v1 rejected |
| `recipient_tests` | 6 | slot bound to container and index, authenticated header fields, key slot mask, `rotate_master_key` |
| `robustness_tests` | 4 | incremental Merkle, crash + `open_recover`, torn allocation block, checkpoint |
| `rollback_tests` | 1 | locked concurrent updates, corrupt state file is an error |
| inline (`engine`, `merkle`, `locked_memory`) | 23 (2 ignored: slow) | file system operations, Merkle root format, one page per locked value |

### GUI — Qt6/C++20

#### Vaults tab
- [x] **Unified vault list** — single list showing all containers from `~/Documents/venom/`:
  - Mounted: label, filename, size, cipher, date, `[Open folder]` `[Unmount]` — status `● Mounted` (green)
  - Unmounted: filename, size, `[Mount]` button (pre-fills vault path) — status `○ Not mounted` (grey)
  - Auto-refreshes on mount/unmount/create/tab switch

#### Create tab
- [x] Path auto-filled from label: `~/Documents/venom/<label>.vnm` (live update)
- [x] `[Save as…]` overrides auto-fill; resets to auto after creation
- [x] Parent directory created automatically on create
- [x] `⚠ Key-only container` warning shown when password empty + key recipient selected
- [x] Key recipients: accepts `.key` and `.pub` files; container file cleaned up on recipient error
- [x] **Hidden volume** (optional group): own password + confirmation, size (at most half the container)

#### Mount tab
- [x] Mountpoint auto-filled from vault filename: `~/mnt/venom/<stem>/`
- [x] Mountpoint directory created automatically
- [x] Key list split into two sections: `── Local keys ──` and `── USB: <name> ──`
- [x] **USB keys** detected via `QStorageInfo` on all non-system volumes; `<usb>/venom/*.key` scanned
- [x] `[Refresh USB]` button + `"Insert your Venom USB key and click Refresh"` hint
- [x] USB keys used directly from their path — never copied to local key store
- [x] Public-only `.pub` keys hidden from mount list (can't decrypt)
- [x] Clicking a key in the list is sufficient to mount (no path field to fill manually)
- [x] Opening (KDF) runs on the mount worker thread: the window no longer freezes
- [x] **Protect hidden volume** (protected mode) and **Repair** (`open_recover`) options
- [x] "Mounted" is shown only once the mount succeeded

#### Container menu
- [x] **Revoke access / change master key** — `rotate_master_key` with a new password and/or
  keys from the store; runs on a worker thread

#### Key Manager
- [x] **`Save to:` combo** — local store or any detected USB drive (`venom/` subfolder)
- [x] Generating to USB: key saved to `<usb>/venom/<fingerprint>.key`, never to the local store
- [x] Import dialog shows `*.key *.pub` by default
- [x] Generate auto-saves to `<config>/keys/<fingerprint>.key`

---

## In progress / not started

### Security

- [ ] **Recipient management requires password re-entry** — `K_master` is not kept
  in mount state; adding/removing recipients requires re-opening the container.
- [x] **Crash consistency** — volume state checkpointed on file close (≤ every 2 s), durable on `fsync`/unmount; inconsistent volumes are refused, `open_recover` repairs them from the directory tree
- [ ] **Write atomicity** — slots are rewritten in place: a crash mid-write loses that slot.
- [x] **Global integrity** — BLAKE3 Merkle tree over all encrypted slots; root in allocation block; verified at mount (detects external slot modification/removal); incremental after mount (leaves in memory)
- [ ] **Volume size limit** — bitmap must fit in one slot (≈ 8 GB per volume).
- [x] **Password zeroization** — GUI password fields cleared after use, `QString` / UTF-8 copies overwritten (best effort); transient keys zeroized in the core
- [ ] **Async create** — random-fill + KDF blocks the UI thread.

### GUI

- [ ] Progress bar during container creation
- [ ] Outer safe-fill warning for hidden volumes
- [ ] Tray icon, auto-unmount on idle
- [ ] CLI mode (`venom mount <file.vnm> <mp> --password-stdin`)
- [ ] USB key: show key label/fingerprint in mount list (currently shows filename only)

### FUSE / WinFSP

- [ ] Hard links, symlinks, extended attributes, timestamps, persistent ACLs
- [ ] Large directory cache
- [ ] Windows smoke test; WinFSP error mapping

### Testing & CI

- [x] GitHub Actions CI (`.github/workflows/ci.yml`), passing on every push to `master`:
  - Linux: build, 77 tests (release), clippy `-D warnings`
  - Windows: clippy of the WinFSP driver (pre-generated bindings, does not link)
  - Qt GUI: build from a clean checkout (Ninja)
  - `cargo audit --deny warnings` (one justified ignore in `.cargo/audit.toml`)
- [ ] Property-based tests, FUSE smoke test in CI, benchmarks

### Distribution

- [ ] Release packaging; `CHANGELOG.md`; semantic versioning

---

## Known limitations

1. **Single-process mount (Unix)** — `SIGSEGV` kills the FUSE thread; dirty data lost.
2. **Owner-only mounts** — `AllowOther` removed; other users cannot access mountpoint.
3. **Per-file cache** — up to ~7.7 MB of decrypted chunks per open file (LRU, 256 × 30 KB).
4. **Password copies inside Qt** — fields and our copies are wiped, but Qt may keep internal copies (undo buffer, reallocations).
5. **Plaintext paths in config** — container locations visible in the config directory.
6. **`.goutputstream-*` residues** — fixed with `FOPEN_DIRECT_IO`; clean:
   `find <mp> -name '.goutputstream-*' -delete`.
7. **Hidden volume: protection is opt-in** — mounting the outer volume without "Protect hidden volume" can overwrite it.
8. **WinFSP untested on real hardware** — driver compile-checked for Windows, no live session validated.
9. **Unprotected `.key` files rely on filesystem permissions** — if no passphrase is
   set, file mode 0600 is the only protection. Use the Key Manager to add passphrase
   protection for any key that may be stored on a shared or backed-up volume.
10. **Recipient management requires re-open** — `K_master` not kept in mount state;
    adding/removing recipients requires entering the password again.
11. **Hidden volume trace in `rollback.json`** — mounting the hidden volume stores its
    identifier and generation in the local anti-rollback file.
12. **Debug tests are slow** (~4 min: Argon2id and 40 MB Triple writes unoptimized);
    run `cargo test --release`, as CI does.
