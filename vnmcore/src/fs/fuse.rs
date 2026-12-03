//! FUSE driver (Unix): a thin adapter from `fuser` to the shared engine
//! (`fs::engine::VenomFs`).

#[cfg(feature = "fuse")]
pub mod driver {
    use std::ffi::OsStr;
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use fuser::{
        BsdFileFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags,
        Generation, INodeNo, LockOwner, MountOption, OpenFlags, Owner, RenameFlags, ReplyAttr,
        ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs,
        ReplyWrite, Request, TimeOrNow, WriteFlags,
    };

    use crate::fs::container::VnmContainer;
    use crate::fs::engine::{Stat, VenomFs, EINVAL};
    pub use crate::fs::engine::ROOT_INO;
    use crate::VnmError;

    const TTL: Duration = Duration::from_secs(1);
    const GEN: Generation = Generation(0);

    /// The engine, seen through fuser's `Filesystem` trait.  fuser calls
    /// the trait through `&self`; the session runs one thread, so the lock
    /// is never contended.
    pub struct VenomFuse(Mutex<VenomFs>);

    impl VenomFuse {
        pub fn new(container: Arc<VnmContainer>) -> Self { Self(Mutex::new(VenomFs::new(container))) }
        fn fs(&self) -> MutexGuard<'_, VenomFs> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }
    }

    fn attr(ino: u64, st: Stat) -> FileAttr {
        let ts = UNIX_EPOCH;
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let (kind, perm, nlink) = if st.is_dir { (FileType::Directory, 0o755, 2) } else { (FileType::RegularFile, 0o644, 1) };
        FileAttr { ino: INodeNo(ino), size: st.size, blocks: st.size.div_ceil(512),
            atime: ts, mtime: ts, ctime: ts, crtime: ts,
            kind, perm, nlink, uid, gid, rdev: 0, blksize: 4096, flags: 0 }
    }

    // ── Filesystem trait ──────────────────────────────────────────────────────

    fn utf8(name: &OsStr) -> Result<&str, i32> { name.to_str().ok_or(EINVAL) }
    fn errno(e: i32) -> Errno { Errno::from_i32(e) }

    impl Filesystem for VenomFuse {
        fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
            let mut fs = self.fs();
            let r = utf8(name).and_then(|n| fs.op_lookup(parent.0, n))
                .map(|(ino, node)| attr(ino, fs.stat_of(ino, &node)));
            match r { Ok(a) => reply.entry(&TTL, &a, GEN), Err(e) => reply.error(errno(e)) }
        }

        fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
            match self.fs().op_stat(ino.0) {
                Ok(st) => reply.attr(&TTL, &attr(ino.0, st)),
                Err(e) => reply.error(errno(e)),
            }
        }

        fn setattr(&self, _req: &Request, ino: INodeNo,
            _mode: Option<u32>, _uid: Option<u32>, _gid: Option<u32>, size: Option<u64>,
            _atime: Option<TimeOrNow>, _mtime: Option<TimeOrNow>, _ctime: Option<SystemTime>,
            fh: Option<FileHandle>, _crtime: Option<SystemTime>, _chgtime: Option<SystemTime>,
            _bkuptime: Option<SystemTime>, _flags: Option<BsdFileFlags>, _kill_suid_gid: bool,
            reply: ReplyAttr,
        ) {
            let mut fs = self.fs();
            let r = match size {
                Some(new_size) => fs.op_setattr_size(ino.0, fh.map(|h| h.0), new_size),
                None => Ok(()),
            }.and_then(|_| fs.op_stat(ino.0));
            match r { Ok(st) => reply.attr(&TTL, &attr(ino.0, st)), Err(e) => reply.error(errno(e)) }
        }

        fn readdir(&self, _req: &Request, ino: INodeNo, _fh: FileHandle, offset: u64, mut reply: ReplyDirectory) {
            let dir = match self.fs().op_readdir(ino.0) { Ok(d) => d, Err(e) => { reply.error(errno(e)); return; } };
            let mut entries = vec![
                (ino.0, FileType::Directory, ".".to_string()),
                (ino.0, FileType::Directory, "..".to_string()),
            ];
            for (child, name, is_dir) in dir {
                entries.push((child, if is_dir { FileType::Directory } else { FileType::RegularFile }, name));
            }
            for (i, (child, ft, name)) in entries.iter().enumerate().skip(offset as usize) {
                if reply.add(INodeNo(*child), (i + 1) as u64, *ft, name.as_str()) { break; }
            }
            reply.ok();
        }

        fn mkdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, _mode: u32, _umask: u32, _owner: Owner, reply: ReplyEntry) {
            match utf8(name).and_then(|n| self.fs().op_mkdir(parent.0, n)) {
                Ok((ino, _)) => reply.entry(&TTL, &attr(ino, Stat { is_dir: true, size: 0 }), GEN),
                Err(e)       => reply.error(errno(e)),
            }
        }

        fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
            match utf8(name).and_then(|n| self.fs().op_rmdir(parent.0, n)) {
                Ok(_) => reply.ok(), Err(e) => reply.error(errno(e)),
            }
        }

        fn create(&self, _req: &Request, parent: INodeNo, name: &OsStr, _mode: u32, _umask: u32,
            _flags: i32, _kill_suid_gid: bool, _owner: Owner, reply: ReplyCreate,
        ) {
            match utf8(name).and_then(|n| self.fs().op_create(parent.0, n)) {
                Ok((ino, fh)) => reply.created(&TTL, &attr(ino, Stat { is_dir: false, size: 0 }), GEN,
                    FileHandle(fh), FopenFlags::FOPEN_DIRECT_IO),
                Err(e) => reply.error(errno(e)),
            }
        }

        fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
            match utf8(name).and_then(|n| self.fs().op_unlink(parent.0, n)) {
                Ok(_) => reply.ok(), Err(e) => reply.error(errno(e)),
            }
        }

        fn rename(&self, _req: &Request, parent: INodeNo, name: &OsStr, newparent: INodeNo,
            newname: &OsStr, _flags: RenameFlags, _owner: Option<Owner>, reply: ReplyEmpty,
        ) {
            let r = utf8(name).and_then(|n| utf8(newname).map(|nn| (n, nn)))
                .and_then(|(n, nn)| self.fs().op_rename(parent.0, n, newparent.0, nn));
            match r { Ok(_) => reply.ok(), Err(e) => reply.error(errno(e)) }
        }

        fn open(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, _kill_suid_gid: bool, reply: ReplyOpen) {
            match self.fs().op_open(ino.0) {
                Ok(fh) => reply.opened(FileHandle(fh), FopenFlags::FOPEN_DIRECT_IO),
                Err(e) => reply.error(errno(e)),
            }
        }

        fn release(&self, _req: &Request, _ino: INodeNo, fh: FileHandle, _flags: OpenFlags,
            _lock_owner: Option<LockOwner>, _flush: bool, reply: ReplyEmpty,
        ) {
            let _ = self.fs().op_release(fh.0);
            reply.ok();
        }

        fn flush(&self, _req: &Request, _ino: INodeNo, fh: FileHandle, _lock_owner: LockOwner, reply: ReplyEmpty) {
            match self.fs().op_flush(fh.0) { Ok(_) => reply.ok(), Err(e) => reply.error(errno(e)) }
        }

        fn fsync(&self, _req: &Request, _ino: INodeNo, fh: FileHandle, _datasync: bool, reply: ReplyEmpty) {
            let mut fs = self.fs();
            match fs.op_flush(fh.0).and_then(|_| fs.op_checkpoint(true)) {
                Ok(_)  => reply.ok(),
                Err(e) => reply.error(errno(e)),
            }
        }

        fn read(&self, _req: &Request, ino: INodeNo, fh: FileHandle, offset: u64, size: u32,
            _flags: OpenFlags, _lock_owner: Option<LockOwner>, reply: ReplyData,
        ) {
            let Ok(offset) = i64::try_from(offset) else { reply.error(errno(EINVAL)); return; };
            match self.fs().op_read(ino.0, fh.0, offset, size) {
                Ok(d) => reply.data(&d), Err(e) => reply.error(errno(e)),
            }
        }

        fn write(&self, _req: &Request, ino: INodeNo, fh: FileHandle, offset: u64, data: &[u8],
            _write_flags: WriteFlags, _flags: OpenFlags, _lock_owner: Option<LockOwner>, reply: ReplyWrite,
        ) {
            let Ok(offset) = i64::try_from(offset) else { reply.error(errno(EINVAL)); return; };
            match self.fs().op_write(ino.0, fh.0, offset, data) {
                Ok(n) => reply.written(n), Err(e) => reply.error(errno(e)),
            }
        }

        fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
            let (total, free) = self.fs().op_statfs();
            // Block counts are in units of `frsize`: one block = one slot.
            let bsize = crate::container::SLOT_SIZE as u32;
            reply.statfs(total, free, free, 1 << 20, 1 << 20, bsize, 255, bsize);
        }
    }

    /// Mount and serve until unmounted.  `on_mounted` runs once the kernel
    /// mount has succeeded (before that, errors are returned instead).
    pub fn mount_with(container: Arc<VnmContainer>, mountpoint: &str, on_mounted: impl FnOnce()) -> crate::Result<()> {
        let mut config = Config::default();
        config.mount_options = vec![MountOption::FSName("venom".into())];
        // Session::new performs the kernel mount: an error here means
        // nothing was mounted.
        let session = fuser::Session::new(VenomFuse::new(container), mountpoint, &config)
            .map_err(VnmError::Io)?;
        on_mounted();
        session.run().map_err(VnmError::Io)
    }

    /// Mount and serve until unmounted.
    pub fn mount(container: Arc<VnmContainer>, mountpoint: &str) -> crate::Result<()> {
        mount_with(container, mountpoint, || {})
    }
}
