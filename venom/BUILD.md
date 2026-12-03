# Build venom-qt

## Prerequisites

```bash
# Arch Linux
sudo pacman -S qt6-base cmake ninja fuse3

# Ubuntu 24.04+
sudo apt install qt6-base-dev cmake ninja-build fuse3

# Fedora
sudo dnf install qt6-qtbase-devel cmake ninja-build fuse3
```

`fuse3` is needed at run time only (`fusermount3`); no FUSE headers are
needed to build.

## Step 1 — Build the Rust library

```bash
cd /path/to/venom           # workspace root
cargo build --release -p vnmcore-ffi
```

This produces:
- `target/release/libvnmcore_ffi.a`  (static, used by CMake)
- `target/release/libvnmcore_ffi.so` (shared, optional)

## Step 2 — Build the Qt6 application

```bash
cd venom                     # the Qt project, inside the workspace
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

The binary is at `build/venom-qt`.

## Notes

- The CMake target `vnmcore_ffi_build` rebuilds the Rust library automatically
  whenever you run `ninja` (requires `cargo` in PATH).
- `VNMCORE_WORKSPACE` defaults to the parent directory; set it only if the
  Qt project is built from elsewhere.
- Windows (not yet tested): install WinFSP (https://winfsp.dev) and build
  with `--no-default-features` (no FUSE); link `vnmcore_ffi.lib` against
  `ws2_32 userenv bcrypt ntdll`. `vnmcore-ffi/build.rs` delay-loads the
  WinFSP DLL.
- The header is at `vnmcore-ffi/include/vnmcore.h` — include it in any C/C++ project.

## Architecture

```
Qt6 C++20 GUI
      │
      │ calls
      ▼
vnmcore-ffi (cdylib / staticlib)
      │
      │ uses
      ▼
vnmcore (Rust)
  ├── crypto: Argon2id, XChaCha20-Poly1305, Deoxys-II, Serpent-EAX, ML-KEM-1024, X25519
  ├── container: .vnm format v3, hidden volume, multi-recipient
  └── fs: FUSE driver (Unix), WinFSP driver (Windows)
```
