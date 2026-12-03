//! C FFI layer for vnmcore.
//!
//! Exposes vnmcore's API as a C-compatible interface for Qt6/C++ or any other language.
//!
//! ## Memory contract
//! - Handles returned by `vnm_container_*` are caller-owned → must call `vnm_container_free`.
//! - String slices (returned as `*const c_char`) live as long as the handle.
//! - Error strings (via `*mut *mut c_char`) must be freed with `vnm_free_string`.
//!
//! ## Safety contract (every `unsafe` function below)
//! - String arguments are NULL or valid NUL-terminated UTF-8 strings that
//!   stay valid for the duration of the call.
//! - Handle / list arguments are NULL or pointers returned by this library
//!   and not yet freed; `error_out` / `out` pointers are NULL or writable.

use std::ffi::{CStr, CString, c_char, c_void};
use vnmcore::{
    VnmContainer,
    container::CipherAlgorithm,
    fs::container::{HiddenVolumeOptions, OpenCredential, Recipient},
    fp_display,
};
use vnmcore::crypto::key_file::{read_key_file, read_key_file_protected, read_key_public};

// ── Error helpers ─────────────────────────────────────────────────────────────

fn set_error(msg: &str, error_out: *mut *mut c_char) {
    if !error_out.is_null() {
        let s = CString::new(msg).unwrap_or_else(|_| CString::new("error").unwrap());
        unsafe { *error_out = s.into_raw(); }
    }
}

fn clear_error(error_out: *mut *mut c_char) {
    if !error_out.is_null() { unsafe { *error_out = std::ptr::null_mut(); } }
}

/// # Safety
/// `ptr` is NULL or a valid NUL-terminated string that outlives `'a`.
unsafe fn cstr<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() { return None; }
    unsafe { CStr::from_ptr(ptr).to_str().ok() }
}

/// # Safety
/// As `cstr`.
unsafe fn cstr_or(ptr: *const c_char, default: &str) -> &str {
    unsafe { cstr(ptr) }.unwrap_or(default)
}

/// Free a string allocated by vnm_* functions.
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_free_string(s: *mut c_char) {
    if !s.is_null() { unsafe { drop(CString::from_raw(s)); } }
}

// ── Container handle ──────────────────────────────────────────────────────────

pub struct VnmHandle {
    container: VnmContainer,
    label_c:   CString,
    cipher_c:  CString,
}

impl VnmHandle {
    fn boxed(c: VnmContainer) -> *mut Self {
        let label_c  = CString::new(c.label.clone().unwrap_or_default()).unwrap_or_default();
        let cipher_c = CString::new(c.cipher.to_string()).unwrap_or_default();
        Box::into_raw(Box::new(VnmHandle { container: c, label_c, cipher_c }))
    }
}

fn null_with(msg: &str, error_out: *mut *mut c_char) -> *mut VnmHandle {
    set_error(msg, error_out);
    std::ptr::null_mut()
}

fn boxed_or_error(r: vnmcore::Result<VnmContainer>, error_out: *mut *mut c_char) -> *mut VnmHandle {
    match r {
        Ok(c)  => VnmHandle::boxed(c),
        Err(e) => null_with(&e.to_string(), error_out),
    }
}

/// Create a new container.
/// `password` may be `""` for a key-only container.
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_container_create(
    path:        *const c_char,
    password:    *const c_char,
    size_mb:     u64,
    cipher:      u8,
    kdf_profile: u8,
    label:       *const c_char,
    error_out:   *mut *mut c_char,
) -> *mut VnmHandle {
    unsafe {
        vnm_container_create_ex(path, password, size_mb, cipher, kdf_profile, label,
            std::ptr::null(), 0, error_out)
    }
}

/// Create a new container, optionally with a hidden volume.
///
/// `hidden_password` NULL or `""`: no hidden volume.  Otherwise a hidden
/// volume of `hidden_size_mb` MiB is created inside (same KDF profile); it
/// must leave room for the outer volume.  The returned handle opens the
/// outer volume.
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vnm_container_create_ex(
    path:            *const c_char,
    password:        *const c_char,
    size_mb:         u64,
    cipher:          u8,
    kdf_profile:     u8,
    label:           *const c_char,
    hidden_password: *const c_char,
    hidden_size_mb:  u64,
    error_out:       *mut *mut c_char,
) -> *mut VnmHandle {
    clear_error(error_out);
    let Some(path_s) = cstr(path) else { return null_with("null path", error_out); };
    let pw_s     = cstr_or(password, "");
    let hidden_s = cstr_or(hidden_password, "");
    let alg = match cipher {
        1 => CipherAlgorithm::DeoxysII256,
        2 => CipherAlgorithm::Serpent256,
        3 => CipherAlgorithm::Triple,
        _ => CipherAlgorithm::XChaCha20Poly1305,
    };
    let prof    = if kdf_profile == 1 { "sensitive" } else { "interactive" };
    let lbl_opt = cstr(label).filter(|s| !s.is_empty()).map(|s| s.to_string());

    let (Some(size), Some(hidden_size)) = (size_mb.checked_mul(1 << 20), hidden_size_mb.checked_mul(1 << 20)) else {
        return null_with("container size too large", error_out);
    };
    let hidden = (!hidden_s.is_empty()).then_some(HiddenVolumeOptions {
        password: hidden_s.as_bytes(), size_bytes: hidden_size, label: None, kdf_profile: prof,
    });
    boxed_or_error(VnmContainer::create(path_s, pw_s.as_bytes(), size, alg, prof, lbl_opt, hidden), error_out)
}

/// Open with password.
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_container_open_password(
    path: *const c_char, password: *const c_char, error_out: *mut *mut c_char,
) -> *mut VnmHandle {
    unsafe { vnm_container_open_ex(path, password, std::ptr::null(), std::ptr::null(), std::ptr::null(), false, error_out) }
}

/// Open with a hybrid private key (.key file).
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_container_open_key(
    path: *const c_char, key_path: *const c_char, key_passphrase: *const c_char,
    error_out: *mut *mut c_char,
) -> *mut VnmHandle {
    if key_path.is_null() { return null_with("null key_path", error_out); }
    unsafe { vnm_container_open_ex(path, std::ptr::null(), key_path, key_passphrase, std::ptr::null(), false, error_out) }
}

/// Open a container: all options in one call.
///
/// - Credential: `key_path` non-NULL → that `.key` file (with
///   `key_passphrase` if it is protected); otherwise `password`.
/// - `protect_hidden_password` non-NULL and non-empty: protected mode — opens
///   the outer volume while keeping the hidden volume's slots out of reach.
///   Fails if the hidden password is wrong or the hidden volume is already
///   damaged.
/// - `recover`: repair the volume state after a crash (rebuilt from the
///   directory tree).  Not combinable with protected mode.
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_container_open_ex(
    path:                    *const c_char,
    password:                *const c_char,
    key_path:                *const c_char,
    key_passphrase:          *const c_char,
    protect_hidden_password: *const c_char,
    recover:                 bool,
    error_out:               *mut *mut c_char,
) -> *mut VnmHandle {
    clear_error(error_out);
    let Some(p) = cstr(path) else { return null_with("null path", error_out); };
    let protect = cstr_or(protect_hidden_password, "");
    if recover && !protect.is_empty() {
        return null_with("repair and protected mode cannot be combined", error_out);
    }

    let key = match cstr(key_path) {
        None => None,
        Some(kp) => {
            let passphrase = cstr_or(key_passphrase, "");
            let kf = if passphrase.is_empty() {
                read_key_file(std::path::Path::new(kp))
            } else {
                read_key_file_protected(std::path::Path::new(kp), passphrase.as_bytes())
            };
            match kf {
                Ok(kf) => Some(kf),
                Err(e) => return null_with(&e.to_string(), error_out),
            }
        }
    };
    let cred = match &key {
        Some(kf) => OpenCredential::PrivateKey(&kf.key),
        None     => OpenCredential::Password(cstr_or(password, "").as_bytes()),
    };
    let r = if !protect.is_empty() {
        VnmContainer::open_protected(p, cred, protect.as_bytes())
    } else if recover {
        VnmContainer::open_recover(p, cred)
    } else {
        VnmContainer::open(p, cred)
    };
    boxed_or_error(r, error_out)
}

/// Revoke access for real: new master key, data re-encrypted, and only the
/// listed recipients kept (`passwords[0..n_passwords]`, and the public keys
/// of the `.pub` / `.key` files `key_paths[0..n_keys]`).  At least one.
///
/// Consumes `handle` (an opened outer volume, not mounted): do NOT call
/// `vnm_container_free` afterwards, whatever the result.  Needs free disk
/// space for a copy of the container.
///
/// # Safety
/// See the crate-level contract; the arrays hold `n_*` valid strings.
#[no_mangle]
pub unsafe extern "C" fn vnm_container_rotate_master_key(
    handle:      *mut VnmHandle,
    passwords:   *const *const c_char,
    n_passwords: usize,
    key_paths:   *const *const c_char,
    n_keys:      usize,
    error_out:   *mut *mut c_char,
) -> bool {
    clear_error(error_out);
    if handle.is_null() { set_error("null handle", error_out); return false; }
    let owned = unsafe { Box::from_raw(handle) };
    let strings = |arr: *const *const c_char, n: usize| -> Option<Vec<&str>> {
        if n == 0 { return Some(vec![]); }
        if arr.is_null() { return None; }
        unsafe { std::slice::from_raw_parts(arr, n) }.iter().map(|&p| unsafe { cstr(p) }).collect()
    };
    let (Some(pws), Some(kps)) = (strings(passwords, n_passwords), strings(key_paths, n_keys)) else {
        set_error("invalid recipient list", error_out);
        return false;
    };
    let mut keys = Vec::with_capacity(kps.len());
    for kp in kps {
        match public_key_of(std::path::Path::new(kp)) {
            Ok(k)  => keys.push(k),
            Err(e) => { set_error(&format!("{kp}: {e}"), error_out); return false; }
        }
    }
    let mut keep: Vec<Recipient> = pws.iter().map(|p| Recipient::Password(p.as_bytes())).collect();
    keep.extend(keys.iter().map(Recipient::PublicKey));
    match owned.container.rotate_master_key(&keep) {
        Ok(())  => true,
        Err(e)  => { set_error(&e.to_string(), error_out); false }
    }
}

/// Public key from a `.pub` file or the public part of a `.key` file.
fn public_key_of(path: &std::path::Path) -> vnmcore::Result<vnmcore::crypto::hybrid_kem::HybridPublicKey> {
    match vnmcore::read_pub_file(path) {
        Ok(d)  => Ok(d.public),
        Err(_) => read_key_public(path).map(|d| d.public),
    }
}

/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_container_free(h: *mut VnmHandle) {
    if !h.is_null() { unsafe { drop(Box::from_raw(h)); } }
}

/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_container_get_label(h: *const VnmHandle) -> *const c_char {
    if h.is_null() { return std::ptr::null(); }
    unsafe { (*h).label_c.as_ptr() }
}
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_container_get_cipher(h: *const VnmHandle) -> *const c_char {
    if h.is_null() { return std::ptr::null(); }
    unsafe { (*h).cipher_c.as_ptr() }
}
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_container_get_created_at(h: *const VnmHandle) -> u64 {
    if h.is_null() { return 0; }
    unsafe { (*h).container.created_at }
}
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_container_get_is_hidden(h: *const VnmHandle) -> bool {
    if h.is_null() { return false; }
    unsafe { (*h).container.is_hidden }
}

// ── Mount ─────────────────────────────────────────────────────────────────────

pub type VnmMountedCb = extern "C" fn(*const c_char, *const c_char, u64, bool, *mut c_void);
pub type VnmErrorCb   = extern "C" fn(*const c_char, *mut c_void);
pub type VnmGoneCb    = extern "C" fn(*mut c_void);

/// Mount a container — BLOCKS until unmounted. Run from a dedicated thread.
///
/// `on_mounted` is called once the volume is actually mounted; if mounting
/// fails, `on_error` is called instead (and neither `on_mounted` nor
/// `on_gone`).  `on_gone` is called after a normal unmount.
///
/// # Ownership
/// This function takes ownership of `handle` — the caller must NOT call
/// `vnm_container_free` after this returns.  The handle is freed internally.
///
/// # Safety
/// See the crate-level contract; `user_data` is passed back as is.
#[no_mangle]
pub unsafe extern "C" fn vnm_mount_blocking(
    handle:     *mut VnmHandle,
    mountpoint: *const c_char,
    on_mounted: Option<VnmMountedCb>,
    on_error:   Option<VnmErrorCb>,
    on_gone:    Option<VnmGoneCb>,
    user_data:  *mut c_void,
) {
    if handle.is_null() { return; }
    // Consume the Box — this is the single owner from here on.
    let owned = unsafe { Box::from_raw(handle) };
    let report = |msg: String| {
        let msg = CString::new(msg).unwrap_or_default();
        if let Some(cb) = on_error { cb(msg.as_ptr(), user_data); }
    };
    let Some(mp) = (unsafe { cstr(mountpoint) }) else { report("invalid mountpoint".into()); return; };
    let VnmHandle { container, label_c, cipher_c } = *owned;
    let (created_at, is_hidden) = (container.created_at, container.is_hidden);
    let mounted = || {
        if let Some(cb) = on_mounted {
            cb(label_c.as_ptr(), cipher_c.as_ptr(), created_at, is_hidden, user_data);
        }
    };
    let container = std::sync::Arc::new(container);

    #[cfg(all(target_family = "unix", feature = "fuse"))]
    let result = vnmcore::fs::fuse::driver::mount_with(container, mp, mounted);
    #[cfg(target_os = "windows")]
    let result = vnmcore::fs::winfsp::mount_with(container, mp, mounted);
    #[cfg(not(any(all(target_family = "unix", feature = "fuse"), target_os = "windows")))]
    let result: vnmcore::Result<()> = {
        let _ = (container, mp, mounted);
        Err(vnmcore::VnmError::InvalidFormat("mounting not supported on this platform".into()))
    };

    match result {
        Ok(())  => { if let Some(cb) = on_gone { cb(user_data); } }
        Err(e)  => report(format!("mount: {e}")),
    }
}

/// Unmount. Returns true on success.
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_unmount(mountpoint: *const c_char) -> bool {
    let Some(mp) = (unsafe { cstr(mountpoint) }) else { return false; };
    #[cfg(all(target_family = "unix", not(target_os = "macos")))]
    {
        if std::process::Command::new("fusermount3").args(["-u", mp])
            .status().map(|s| s.success()).unwrap_or(false) { return true; }
        std::process::Command::new("fusermount").args(["-u", mp])
            .status().map(|s| s.success()).unwrap_or(false)
    }
    #[cfg(target_os = "macos")]
    { std::process::Command::new("umount").arg(mp).status().map(|s| s.success()).unwrap_or(false) }
    #[cfg(target_os = "windows")]
    { vnmcore::fs::winfsp::unmount(mp) }
}

// ── Recipient management ──────────────────────────────────────────────────────

/// Add a hybrid key recipient using a .pub or .key file.
/// Accepts both public-only (.pub) and full keypair (.key) files.
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_container_add_key_recipient(
    handle: *const VnmHandle, key_path: *const c_char, error_out: *mut *mut c_char,
) -> bool {
    clear_error(error_out);
    if handle.is_null() { return false; }
    let Some(kp) = cstr(key_path) else { return false; };
    let path = std::path::Path::new(kp);

    // Try .pub first, then fall back to reading the public part of a .key file.
    let public_key = match public_key_of(path) {
        Ok(k)  => k,
        Err(e) => { set_error(&e.to_string(), error_out); return false; }
    };

    match unsafe { (*handle).container.add_key_recipient(&public_key) } {
        Ok(_)  => true,
        Err(e) => { set_error(&e.to_string(), error_out); false }
    }
}

// ── Key management ────────────────────────────────────────────────────────────

/// Generate a new hybrid keypair.
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_key_generate(
    key_path: *const c_char, label: *const c_char,
    passphrase: *const c_char, kdf_sensitive: bool,
    error_out: *mut *mut c_char,
) -> bool {
    clear_error(error_out);
    let Some(kp) = cstr(key_path) else { return false; };
    let lbl = cstr_or(label, "");
    let pw  = cstr_or(passphrase, "");
    let profile = if kdf_sensitive { 1u8 } else { 0u8 };
    let key = vnmcore::hybrid_generate();
    let result = if pw.is_empty() {
        vnmcore::write_key_file(std::path::Path::new(kp), &key, lbl)
    } else {
        vnmcore::write_key_file_protected(std::path::Path::new(kp), &key, lbl, pw.as_bytes(), profile)
    };
    match result {
        Ok(_)  => true,
        Err(e) => { set_error(&e.to_string(), error_out); false }
    }
}

/// Generate a keypair into an explicit directory (e.g. a USB drive).
/// Saves to `<dir>/<fingerprint_hex>.key`. Creates the directory if absent.
/// Returns the saved path (free with `vnm_free_string`), or NULL on error.
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_key_generate_to_dir(
    dir:           *const c_char,
    label:         *const c_char,
    passphrase:    *const c_char,
    kdf_sensitive: bool,
    error_out:     *mut *mut c_char,
) -> *mut c_char {
    clear_error(error_out);
    let Some(dir_s) = cstr(dir) else { set_error("null dir", error_out); return std::ptr::null_mut(); };
    let lbl     = cstr_or(label, "");
    let pw      = cstr_or(passphrase, "");
    let profile = if kdf_sensitive { 1u8 } else { 0u8 };

    let keys_dir = std::path::Path::new(dir_s);
    if let Err(e) = std::fs::create_dir_all(keys_dir) {
        set_error(&e.to_string(), error_out);
        return std::ptr::null_mut();
    }
    let key = vnmcore::hybrid_generate();
    let fp_hex: String = key.public.fingerprint().iter().map(|b| format!("{b:02x}")).collect();
    let path = keys_dir.join(format!("{fp_hex}.key"));
    let result = if pw.is_empty() {
        vnmcore::write_key_file(&path, &key, lbl)
    } else {
        vnmcore::write_key_file_protected(&path, &key, lbl, pw.as_bytes(), profile)
    };
    match result {
        Ok(_) => match std::ffi::CString::new(path.to_string_lossy().into_owned()) {
            Ok(cs) => cs.into_raw(),
            Err(e) => { set_error(&e.to_string(), error_out); std::ptr::null_mut() }
        },
        Err(e) => { set_error(&e.to_string(), error_out); std::ptr::null_mut() }
    }
}

/// Directory of the local key store, with a trailing separator.
/// Free with `vnm_free_string`.
#[no_mangle]
pub extern "C" fn vnm_keys_dir() -> *mut c_char {
    let mut dir = vnmcore::paths::keys_dir().to_string_lossy().into_owned();
    dir.push(std::path::MAIN_SEPARATOR);
    CString::new(dir).unwrap_or_default().into_raw()
}

/// Generate a new hybrid keypair and save it automatically to
/// `<config>/keys/<fingerprint_hex>.key` (see `vnmcore::paths::config_dir`).
/// Returns the saved path as a heap-allocated C string (free with `vnm_free_string`),
/// or NULL on error (error set in `error_out`).
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_key_generate_auto(
    label:         *const c_char,
    passphrase:    *const c_char,
    kdf_sensitive: bool,
    error_out:     *mut *mut c_char,
) -> *mut c_char {
    clear_error(error_out);
    let lbl     = cstr_or(label, "");
    let pw      = cstr_or(passphrase, "");
    let profile = if kdf_sensitive { 1u8 } else { 0u8 };

    let keys_dir = vnmcore::paths::keys_dir();
    if let Err(e) = std::fs::create_dir_all(&keys_dir) {
        set_error(&e.to_string(), error_out);
        return std::ptr::null_mut();
    }

    let key = vnmcore::hybrid_generate();
    let fp_hex: String = key.public.fingerprint().iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let path = keys_dir.join(format!("{fp_hex}.key"));

    let result = if pw.is_empty() {
        vnmcore::write_key_file(&path, &key, lbl)
    } else {
        vnmcore::write_key_file_protected(&path, &key, lbl, pw.as_bytes(), profile)
    };

    match result {
        Ok(_) => {
            let s = path.to_string_lossy().into_owned();
            match std::ffi::CString::new(s) {
                Ok(cs) => cs.into_raw(),
                Err(e) => { set_error(&e.to_string(), error_out); std::ptr::null_mut() }
            }
        }
        Err(e) => { set_error(&e.to_string(), error_out); std::ptr::null_mut() }
    }
}

/// Export the public portion of a .key as a .pub file.
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_key_export_pub(
    key_path: *const c_char, pub_path: *const c_char, _key_passphrase: *const c_char,
    error_out: *mut *mut c_char,
) -> bool {
    clear_error(error_out);
    let (Some(kp), Some(pp)) = (cstr(key_path), cstr(pub_path)) else { return false; };
    let pub_data = match read_key_public(std::path::Path::new(kp)) {
        Ok(d)  => d,
        Err(e) => { set_error(&e.to_string(), error_out); return false; }
    };
    match vnmcore::write_pub_file(std::path::Path::new(pp), &pub_data.public, &pub_data.label, pub_data.created_at) {
        Ok(_)  => true,
        Err(e) => { set_error(&e.to_string(), error_out); false }
    }
}

// ── Key store listing ─────────────────────────────────────────────────────────

/// Info for one key entry (FFI-safe, fixed-size).
#[repr(C)]
pub struct VnmKeyInfo {
    pub fingerprint:  [u8; 24],
    pub label:        [u8; 128],
    pub filename:     [u8; 256],  // actual filename in the key store (e.g. "alice.pub")
    pub created_at:   u64,
    pub is_protected: bool,
    pub is_pub_only:  bool,       // true for .pub files (no private key)
}

fn fill(buf: &mut [u8], s: &str) {
    let b = s.as_bytes();
    let n = b.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&b[..n]);
    buf[n] = 0;
}

// (fingerprint, label, filename, created_at, is_protected, is_pub_only)
pub struct VnmKeyList {
    entries: Vec<(String, String, String, u64, bool, bool)>,
}

#[no_mangle]
pub extern "C" fn vnm_keylist_load() -> *mut VnmKeyList {
    let dir  = vnmcore::paths::keys_dir();
    let mut v = vec![];
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for item in rd.flatten() {
            let p = item.path();
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            match p.extension().and_then(|e| e.to_str()) {
                Some("key") => {
                    if let Ok(d) = read_key_public(&p) {
                        v.push((fp_display(&d.public.fingerprint()), d.label, fname, d.created_at, d.is_protected, false));
                    }
                }
                Some("pub") => {
                    if let Ok(d) = vnmcore::read_pub_file(&p) {
                        v.push((fp_display(&d.public.fingerprint()), d.label, fname, d.created_at, false, true));
                    }
                }
                _ => {}
            }
        }
    }
    v.sort_by_key(|e| std::cmp::Reverse(e.3));
    Box::into_raw(Box::new(VnmKeyList { entries: v }))
}

/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_keylist_free(list: *mut VnmKeyList) {
    if !list.is_null() { unsafe { drop(Box::from_raw(list)); } }
}

/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_keylist_count(list: *const VnmKeyList) -> usize {
    if list.is_null() { return 0; }
    unsafe { (*list).entries.len() }
}

/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_keylist_get(list: *const VnmKeyList, i: usize, out: *mut VnmKeyInfo) -> bool {
    if list.is_null() || out.is_null() { return false; }
    let entries = unsafe { &(*list).entries };
    if i >= entries.len() { return false; }
    let (fp, lbl, fname, ts, prot, pub_only) = &entries[i];
    let info = unsafe { &mut *out };
    fill(&mut info.fingerprint, fp);
    fill(&mut info.label, lbl);
    fill(&mut info.filename, fname);
    info.created_at   = *ts;
    info.is_protected = *prot;
    info.is_pub_only  = *pub_only;
    true
}

/// Read public metadata from a .key or .pub file (no passphrase needed).
/// Returns false if the file cannot be read or is not a valid Venom key file.
///
/// # Safety
/// See the crate-level contract.
#[no_mangle]
pub unsafe extern "C" fn vnm_key_read_info(
    key_path: *const c_char,
    info_out:  *mut VnmKeyInfo,
) -> bool {
    if key_path.is_null() || info_out.is_null() { return false; }
    let Some(kp) = cstr(key_path) else { return false; };
    let path = std::path::Path::new(kp);

    // Try .key first (read_key_public), then .pub (read_pub_file)
    let (fp, label, created_at, is_protected, is_pub_only) =
        if let Ok(d) = read_key_public(path) {
            (fp_display(&d.public.fingerprint()), d.label, d.created_at, d.is_protected, false)
        } else if let Ok(d) = vnmcore::read_pub_file(path) {
            (fp_display(&d.public.fingerprint()), d.label, d.created_at, false, true)
        } else {
            return false;
        };

    let info = unsafe { &mut *info_out };
    *info = VnmKeyInfo {
        fingerprint:  [0; 24],
        label:        [0; 128],
        filename:     [0; 256],
        created_at,
        is_protected,
        is_pub_only,
    };
    fill(&mut info.fingerprint, &fp);
    fill(&mut info.label,       &label);
    fill(&mut info.filename,    path.file_name().and_then(|n| n.to_str()).unwrap_or(""));
    true
}
