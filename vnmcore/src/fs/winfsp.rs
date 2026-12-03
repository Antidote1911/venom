//! WinFSP driver (Windows): a thin adapter from the WinFSP user-mode file
//! system API to the shared engine (`fs::engine::VenomFs`), the same engine
//! the FUSE driver uses.  Requires WinFSP to be installed (https://winfsp.dev/).
//!
//! Mount point: a drive letter (`V:`) or a directory that does not exist yet.
//! `mount_with` blocks until `unmount(mountpoint)` is called or the volume is
//! dismounted from outside.
//!
//! WinFSP is path-based, the engine is inode-based: paths are resolved by
//! walking from the root (`VenomFs::op_resolve`).  Names are case-sensitive.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::host::{FileSystemHost, VolumeParams};
use winfsp::{FspError, U16CStr};

use crate::container::SLOT_SIZE;
use crate::fs::container::VnmContainer;
use crate::fs::engine::{
    Stat, VenomFs, EEXIST, EINVAL, EISDIR, ENOENT, ENOTDIR, ENOTEMPTY, ROOT_INO,
};
use crate::VnmError;

// ── Windows constants ─────────────────────────────────────────────────────────

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_ARCHIVE:   u32 = 0x20;
const FILE_DIRECTORY_FILE:      u32 = 0x0000_0001;
/// `FspCleanupDelete`: the file must be deleted when its last handle closes.
const CLEANUP_DELETE:           u32 = 0x01;

const STATUS_OBJECT_NAME_NOT_FOUND:  i32 = 0xC000_0034_u32 as i32;
const STATUS_OBJECT_NAME_COLLISION:  i32 = 0xC000_0035_u32 as i32;
const STATUS_NOT_A_DIRECTORY:        i32 = 0xC000_0103_u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY:    i32 = 0xC000_00BA_u32 as i32;
const STATUS_DIRECTORY_NOT_EMPTY:    i32 = 0xC000_0101_u32 as i32;
const STATUS_INVALID_PARAMETER:      i32 = 0xC000_000D_u32 as i32;
const STATUS_UNEXPECTED_IO_ERROR:    i32 = 0xC000_00E9_u32 as i32;
const STATUS_END_OF_FILE:            i32 = 0xC000_0011_u32 as i32;

/// Seconds between the Windows epoch (1601-01-01) and the Unix epoch.
const WIN_EPOCH_DIFF: u64 = 11_644_473_600;

fn unix_to_win_time(secs: u64) -> u64 {
    (secs + WIN_EPOCH_DIFF) * 10_000_000
}

/// Engine errno → NTSTATUS.
fn nt(errno: i32) -> FspError {
    FspError::NTSTATUS(match errno {
        ENOENT    => STATUS_OBJECT_NAME_NOT_FOUND,
        EEXIST    => STATUS_OBJECT_NAME_COLLISION,
        ENOTDIR   => STATUS_NOT_A_DIRECTORY,
        EISDIR    => STATUS_FILE_IS_A_DIRECTORY,
        ENOTEMPTY => STATUS_DIRECTORY_NOT_EMPTY,
        EINVAL    => STATUS_INVALID_PARAMETER,
        _         => STATUS_UNEXPECTED_IO_ERROR,
    })
}

/// `"\\a\\b"` → (`"\\a"`, `"b"`).
fn split_parent(path: &str) -> (&str, &str) {
    let path = path.trim_end_matches('\\');
    match path.rfind('\\') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None    => ("", path),
    }
}

// ── File context ──────────────────────────────────────────────────────────────

/// One open handle.
pub struct Handle {
    ino:    u64,
    is_dir: bool,
    /// Engine file handle (files only).
    fh:     Option<u64>,
    /// Current path, updated on rename (needed to delete on cleanup).
    path:   Mutex<String>,
    dir_buffer: DirBuffer,
}

// ── VenomWinfsp ───────────────────────────────────────────────────────────────

pub struct VenomWinfsp {
    fs:         Mutex<VenomFs>,
    created_at: u64,
    stop:       Arc<StopSignal>,
}

impl VenomWinfsp {
    fn new(container: Arc<VnmContainer>, stop: Arc<StopSignal>) -> Self {
        let created_at = unix_to_win_time(container.created_at);
        Self { fs: Mutex::new(VenomFs::new(container)), created_at, stop }
    }

    fn fill(&self, info: &mut FileInfo, ino: u64, st: Stat) {
        info.file_attributes  = if st.is_dir { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_ARCHIVE };
        info.file_size        = st.size;
        info.allocation_size  = st.size.div_ceil(4096) * 4096;
        info.creation_time    = self.created_at;
        info.last_access_time = self.created_at;
        info.last_write_time  = self.created_at;
        info.change_time      = self.created_at;
        info.index_number     = ino;
        info.hard_links       = 0;
        info.reparse_tag      = 0;
        info.ea_size          = 0;
    }

    fn handle_info(&self, fs: &VenomFs, h: &Handle, info: &mut FileInfo) -> Result<(), FspError> {
        let st = fs.op_stat(h.ino).map_err(nt)?;
        self.fill(info, h.ino, st);
        Ok(())
    }
}

impl FileSystemContext for VenomWinfsp {
    type FileContext = Handle;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        _security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> winfsp::Result<FileSecurity> {
        let mut fs = self.fs.lock().unwrap();
        let ino = fs.op_resolve(&file_name.to_string_lossy()).map_err(nt)?;
        let st  = fs.op_stat(ino).map_err(nt)?;
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: 0, // no ACLs (persistent_acls = false)
            attributes: if st.is_dir { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_ARCHIVE },
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        _create_options: u32,
        _granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Handle> {
        let path = file_name.to_string_lossy();
        let mut fs = self.fs.lock().unwrap();
        let ino = fs.op_resolve(&path).map_err(nt)?;
        let st  = fs.op_stat(ino).map_err(nt)?;
        let fh  = if st.is_dir { None } else { Some(fs.op_open(ino).map_err(nt)?) };
        self.fill(file_info.as_mut(), ino, st);
        Ok(Handle { ino, is_dir: st.is_dir, fh, path: Mutex::new(path), dir_buffer: DirBuffer::new() })
    }

    fn close(&self, h: Handle) {
        if let Some(fh) = h.fh {
            let _ = self.fs.lock().unwrap().op_release(fh);
        }
    }

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Handle> {
        let path = file_name.to_string_lossy();
        let (parent, name) = split_parent(&path);
        if name.is_empty() { return Err(nt(EINVAL)); }
        let is_dir = create_options & FILE_DIRECTORY_FILE != 0
            || file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0;

        let mut fs = self.fs.lock().unwrap();
        let parent_ino = fs.op_resolve(parent).map_err(nt)?;
        let (ino, fh) = if is_dir {
            (fs.op_mkdir(parent_ino, name).map_err(nt)?.0, None)
        } else {
            let (ino, fh) = fs.op_create(parent_ino, name).map_err(nt)?;
            (ino, Some(fh))
        };
        self.fill(file_info.as_mut(), ino, Stat { is_dir, size: 0 });
        Ok(Handle { ino, is_dir, fh, path: Mutex::new(path), dir_buffer: DirBuffer::new() })
    }

    fn cleanup(&self, h: &Handle, _file_name: Option<&U16CStr>, flags: u32) {
        if flags & CLEANUP_DELETE == 0 { return; }
        let path = h.path.lock().unwrap().clone();
        let (parent, name) = split_parent(&path);
        let mut fs = self.fs.lock().unwrap();
        if let Ok(parent_ino) = fs.op_resolve(parent) {
            let _ = if h.is_dir { fs.op_rmdir(parent_ino, name) } else { fs.op_unlink(parent_ino, name) };
        }
    }

    fn flush(&self, h: Option<&Handle>, file_info: &mut FileInfo) -> winfsp::Result<()> {
        let mut fs = self.fs.lock().unwrap();
        match h {
            Some(h) => {
                if let Some(fh) = h.fh { fs.op_flush(fh).map_err(nt)?; }
                fs.op_checkpoint(true).map_err(nt)?;
                self.handle_info(&fs, h, file_info)
            }
            None => fs.op_checkpoint(true).map_err(nt), // whole volume
        }
    }

    fn get_file_info(&self, h: &Handle, file_info: &mut FileInfo) -> winfsp::Result<()> {
        let fs = self.fs.lock().unwrap();
        self.handle_info(&fs, h, file_info)
    }

    fn get_security(&self, _h: &Handle, _security_descriptor: Option<&mut [c_void]>) -> winfsp::Result<u64> {
        Ok(0) // no ACLs
    }

    fn overwrite(
        &self,
        h: &Handle,
        _file_attributes: u32,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let mut fs = self.fs.lock().unwrap();
        fs.op_setattr_size(h.ino, h.fh, 0).map_err(nt)?;
        self.handle_info(&fs, h, file_info)
    }

    fn read_directory(
        &self,
        h: &Handle,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> winfsp::Result<u32> {
        if !h.is_dir { return Err(nt(ENOTDIR)); }
        // Fill the buffer on the first call of an enumeration; WinFSP sorts it
        // and serves the following calls from it, starting after `marker`.
        if let Ok(lock) = h.dir_buffer.acquire(marker.is_none(), None) {
            let mut fs = self.fs.lock().unwrap();
            let mut entries: Vec<(u64, String, Stat)> = Vec::new();
            if h.ino != ROOT_INO {
                let st = Stat { is_dir: true, size: 0 };
                entries.push((h.ino, ".".into(), st));
                entries.push((h.ino, "..".into(), st));
            }
            for (ino, name, _) in fs.op_readdir(h.ino).map_err(nt)? {
                if let Ok(st) = fs.op_stat(ino) { entries.push((ino, name, st)); }
            }
            drop(fs);
            for (ino, name, st) in entries {
                let mut di: DirInfo = DirInfo::new();
                if di.set_name(name.as_str()).is_err() { continue; } // name too long
                self.fill(di.file_info_mut(), ino, st);
                lock.write(&mut di)?;
            }
        }
        Ok(h.dir_buffer.read(marker, buffer))
    }

    fn rename(
        &self,
        h: &Handle,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> winfsp::Result<()> {
        let old = file_name.to_string_lossy();
        let new = new_file_name.to_string_lossy();
        let (old_parent, old_name) = split_parent(&old);
        let (new_parent, new_name) = split_parent(&new);
        let mut fs = self.fs.lock().unwrap();
        let op = fs.op_resolve(old_parent).map_err(nt)?;
        let np = fs.op_resolve(new_parent).map_err(nt)?;
        if !replace_if_exists && fs.op_lookup(np, new_name).is_ok() {
            return Err(nt(EEXIST));
        }
        fs.op_rename(op, old_name, np, new_name).map_err(nt)?;
        *h.path.lock().unwrap() = new;
        Ok(())
    }

    fn set_basic_info(
        &self,
        h: &Handle,
        _file_attributes: u32,
        _creation_time: u64,
        _last_access_time: u64,
        _last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        // Timestamps and attributes are not stored.
        self.get_file_info(h, file_info)
    }

    fn set_delete(&self, h: &Handle, _file_name: &U16CStr, delete_file: bool) -> winfsp::Result<()> {
        // WinFSP keeps the delete disposition and passes CLEANUP_DELETE to
        // cleanup; only refuse what cannot be deleted.
        if delete_file && h.is_dir {
            let mut fs = self.fs.lock().unwrap();
            if !fs.op_readdir(h.ino).map_err(nt)?.is_empty() {
                return Err(nt(ENOTEMPTY));
            }
        }
        Ok(())
    }

    fn set_file_size(
        &self,
        h: &Handle,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let mut fs = self.fs.lock().unwrap();
        // Allocation size is not tracked; only a smaller allocation truncates.
        let current = fs.op_stat(h.ino).map_err(nt)?.size;
        if !set_allocation_size || new_size < current {
            fs.op_setattr_size(h.ino, h.fh, new_size).map_err(nt)?;
        }
        self.handle_info(&fs, h, file_info)
    }

    fn read(&self, h: &Handle, buffer: &mut [u8], offset: u64) -> winfsp::Result<u32> {
        let fh = h.fh.ok_or(nt(EISDIR))?;
        let mut fs = self.fs.lock().unwrap();
        if offset >= fs.op_stat(h.ino).map_err(nt)?.size {
            return Err(FspError::NTSTATUS(STATUS_END_OF_FILE));
        }
        let data = fs.op_read(h.ino, fh, offset as i64, buffer.len() as u32).map_err(nt)?;
        buffer[..data.len()].copy_from_slice(&data);
        Ok(data.len() as u32)
    }

    fn write(
        &self,
        h: &Handle,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<u32> {
        let fh = h.fh.ok_or(nt(EISDIR))?;
        let mut fs = self.fs.lock().unwrap();
        let size = fs.op_stat(h.ino).map_err(nt)?.size;
        let offset = if write_to_eof { size } else { offset };
        let mut len = buffer.len();
        if constrained_io {
            // Paging I/O: never extend the file.
            if offset >= size { self.handle_info(&fs, h, file_info)?; return Ok(0); }
            len = len.min((size - offset) as usize);
        }
        let n = fs.op_write(h.ino, fh, offset as i64, &buffer[..len]).map_err(nt)?;
        self.handle_info(&fs, h, file_info)?;
        Ok(n)
    }

    fn get_volume_info(&self, out: &mut VolumeInfo) -> winfsp::Result<()> {
        let (total, free) = self.fs.lock().unwrap().op_statfs();
        out.total_size = total * SLOT_SIZE as u64;
        out.free_size  = free * SLOT_SIZE as u64;
        out.set_volume_label("Venom");
        Ok(())
    }

    fn dispatcher_stopped(&self, _normally: bool) {
        // Dismounted from outside: let `mount_with` return.
        self.stop.raise();
    }
}

// ── Mount / unmount ───────────────────────────────────────────────────────────

/// Set once to make `mount_with` stop serving.
#[derive(Default)]
struct StopSignal {
    stopped: Mutex<bool>,
    cv:      Condvar,
}

impl StopSignal {
    fn raise(&self) {
        *self.stopped.lock().unwrap() = true;
        self.cv.notify_all();
    }
    fn wait(&self) {
        let mut s = self.stopped.lock().unwrap();
        while !*s { s = self.cv.wait(s).unwrap(); }
    }
}

/// Mounted volumes of this process, by mount point.
fn mounted() -> &'static Mutex<HashMap<String, Arc<StopSignal>>> {
    static M: OnceLock<Mutex<HashMap<String, Arc<StopSignal>>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

fn fsp(context: &str, e: impl std::fmt::Debug) -> VnmError {
    VnmError::Io(std::io::Error::other(format!("WinFSP {context}: {e:?}")))
}

/// Mount and serve until `unmount(mountpoint)` is called or the volume is
/// dismounted from outside.  `on_mounted` runs once the volume is visible.
pub fn mount_with(container: Arc<VnmContainer>, mountpoint: &str, on_mounted: impl FnOnce()) -> crate::Result<()> {
    winfsp::winfsp_init().map_err(|e| fsp("not installed or not loadable", e))?;

    let mut params = VolumeParams::new();
    params
        .sector_size(512)
        .sectors_per_allocation_unit(8)
        .max_component_length(255)
        .volume_creation_time(unix_to_win_time(container.created_at))
        .volume_serial_number(0x5645_4E4D) // "VENM"
        .file_info_timeout(1000)
        .case_sensitive_search(true)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .persistent_acls(false)
        .post_cleanup_when_modified_only(true)
        .filesystem_name("Venom");

    let stop = Arc::new(StopSignal::default());
    let mut host: FileSystemHost<VenomWinfsp> = FileSystemHost::new(params, VenomWinfsp::new(container, stop.clone()))
        .map_err(|e| fsp("init", e))?;
    host.mount(mountpoint).map_err(|e| fsp("mount", e))?;
    if let Err(e) = host.start() {
        host.unmount();
        return Err(fsp("start", e));
    }
    mounted().lock().unwrap().insert(mountpoint.to_string(), stop.clone());
    on_mounted();

    stop.wait();
    mounted().lock().unwrap().remove(mountpoint);
    host.stop();
    host.unmount();
    Ok(()) // dropping `host` drops the engine, which flushes everything
}

/// Mount and serve until unmounted.
pub fn mount(container: Arc<VnmContainer>, mountpoint: &str) -> crate::Result<()> {
    mount_with(container, mountpoint, || {})
}

/// Ask the volume mounted at `mountpoint` by this process to unmount.
/// Returns false if nothing is mounted there.
pub fn unmount(mountpoint: &str) -> bool {
    match mounted().lock().unwrap().get(mountpoint) {
        Some(stop) => { stop.raise(); true }
        None => false,
    }
}

#[allow(dead_code)]
fn _assert_send_sync() {
    fn check<T: Send + Sync>() {}
    check::<VenomWinfsp>();
    check::<Handle>();
}
