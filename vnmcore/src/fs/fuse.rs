//! FUSE driver (Unix): a thin adapter from `fuser` to the shared engine
//! (`fs::engine::VenomFs`).

#[cfg(feature = "fuse")]
pub mod driver {
    use std::ffi::OsStr;
    use std::ops::{Deref, DerefMut};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use fuser::{
        FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate,
        ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs,
        ReplyWrite, Request, TimeOrNow,
    };

    use crate::fs::container::VnmContainer;
    use crate::fs::engine::{Stat, VenomFs, EINVAL};
    pub use crate::fs::engine::ROOT_INO;
    use crate::VnmError;

    const TTL: Duration = Duration::from_secs(1);
    const FOPEN_DIRECT_IO: u32 = 1;

    /// The engine, seen through fuser's `Filesystem` trait.
    pub struct VenomFuse(VenomFs);

    impl VenomFuse {
        pub fn new(container: Arc<VnmContainer>) -> Self { Self(VenomFs::new(container)) }
    }
    impl Deref for VenomFuse {
        type Target = VenomFs;
        fn deref(&self) -> &VenomFs { &self.0 }
    }
    impl DerefMut for VenomFuse {
        fn deref_mut(&mut self) -> &mut VenomFs { &mut self.0 }
    }

    fn attr(ino: u64, st: Stat) -> FileAttr {
        let ts = UNIX_EPOCH;
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let (kind, perm, nlink) = if st.is_dir { (FileType::Directory, 0o755, 2) } else { (FileType::RegularFile, 0o644, 1) };
        FileAttr { ino, size: st.size, blocks: st.size.div_ceil(512),
            atime: ts, mtime: ts, ctime: ts, crtime: ts,
            kind, perm, nlink, uid, gid, rdev: 0, blksize: 4096, flags: 0 }
    }

    // ── Filesystem trait ──────────────────────────────────────────────────────

    fn utf8(name: &OsStr) -> Result<&str, i32> { name.to_str().ok_or(EINVAL) }

    impl Filesystem for VenomFuse {
        fn lookup(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEntry) {
            let r = utf8(name).and_then(|n| self.op_lookup(parent, n))
                .map(|(ino, node)| attr(ino, self.stat_of(ino, &node)));
            match r { Ok(a) => reply.entry(&TTL, &a, 0), Err(e) => reply.error(e) }
        }

        fn getattr(&mut self, _req: &Request, ino: u64, reply: ReplyAttr) {
            match self.op_stat(ino) { Ok(st) => reply.attr(&TTL, &attr(ino, st)), Err(e) => reply.error(e) }
        }

        fn setattr(&mut self, _req: &Request, ino: u64,
            _mode: Option<u32>, _uid: Option<u32>, _gid: Option<u32>, size: Option<u64>,
            _atime: Option<TimeOrNow>, _mtime: Option<TimeOrNow>, _ctime: Option<SystemTime>,
            fh: Option<u64>, _crtime: Option<SystemTime>, _chgtime: Option<SystemTime>,
            _bkuptime: Option<SystemTime>, _flags: Option<u32>, reply: ReplyAttr,
        ) {
            let r = match size {
                Some(new_size) => self.op_setattr_size(ino, fh, new_size),
                None => Ok(()),
            }.and_then(|_| self.op_stat(ino));
            match r { Ok(st) => reply.attr(&TTL, &attr(ino, st)), Err(e) => reply.error(e) }
        }

        fn readdir(&mut self, _req: &Request, ino: u64, _fh: u64, offset: i64, mut reply: ReplyDirectory) {
            let dir = match self.op_readdir(ino) { Ok(d) => d, Err(e) => { reply.error(e); return; } };
            let mut entries = vec![
                (ino, FileType::Directory, ".".to_string()),
                (ino, FileType::Directory, "..".to_string()),
            ];
            for (child, name, is_dir) in dir {
                entries.push((child, if is_dir { FileType::Directory } else { FileType::RegularFile }, name));
            }
            for (i, (child, ft, name)) in entries.iter().enumerate().skip(offset as usize) {
                if reply.add(*child, (i + 1) as i64, *ft, name.as_str()) { break; }
            }
            reply.ok();
        }

        fn mkdir(&mut self, _req: &Request, parent: u64, name: &OsStr, _mode: u32, _umask: u32, reply: ReplyEntry) {
            match utf8(name).and_then(|n| self.op_mkdir(parent, n)) {
                Ok((ino, _)) => reply.entry(&TTL, &attr(ino, Stat { is_dir: true, size: 0 }), 0),
                Err(e)       => reply.error(e),
            }
        }

        fn rmdir(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEmpty) {
            match utf8(name).and_then(|n| self.op_rmdir(parent, n)) { Ok(_) => reply.ok(), Err(e) => reply.error(e) }
        }

        fn create(&mut self, _req: &Request, parent: u64, name: &OsStr, _mode: u32, _umask: u32, _flags: i32, reply: ReplyCreate) {
            match utf8(name).and_then(|n| self.op_create(parent, n)) {
                Ok((ino, fh)) => reply.created(&TTL, &attr(ino, Stat { is_dir: false, size: 0 }), 0, fh, FOPEN_DIRECT_IO),
                Err(e)        => reply.error(e),
            }
        }

        fn unlink(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEmpty) {
            match utf8(name).and_then(|n| self.op_unlink(parent, n)) { Ok(_) => reply.ok(), Err(e) => reply.error(e) }
        }

        fn rename(&mut self, _req: &Request, parent: u64, name: &OsStr, newparent: u64, newname: &OsStr, _flags: u32, reply: ReplyEmpty) {
            let r = utf8(name).and_then(|n| utf8(newname).map(|nn| (n, nn)))
                .and_then(|(n, nn)| self.op_rename(parent, n, newparent, nn));
            match r { Ok(_) => reply.ok(), Err(e) => reply.error(e) }
        }

        fn open(&mut self, _req: &Request, ino: u64, _flags: i32, reply: ReplyOpen) {
            match self.op_open(ino) { Ok(fh) => reply.opened(fh, FOPEN_DIRECT_IO), Err(e) => reply.error(e) }
        }

        fn release(&mut self, _req: &Request, _ino: u64, fh: u64, _flags: i32, _lock_owner: Option<u64>, _flush: bool, reply: ReplyEmpty) {
            let _ = self.op_release(fh); reply.ok();
        }

        fn flush(&mut self, _req: &Request, _ino: u64, fh: u64, _lock_owner: u64, reply: ReplyEmpty) {
            match self.op_flush(fh) { Ok(_) => reply.ok(), Err(e) => reply.error(e) }
        }

        fn fsync(&mut self, _req: &Request, _ino: u64, fh: u64, _datasync: bool, reply: ReplyEmpty) {
            match self.op_flush(fh).and_then(|_| self.op_checkpoint(true)) {
                Ok(_)  => reply.ok(),
                Err(e) => reply.error(e),
            }
        }

        fn read(&mut self, _req: &Request, ino: u64, fh: u64, offset: i64, size: u32, _flags: i32, _lock_owner: Option<u64>, reply: ReplyData) {
            match self.op_read(ino, fh, offset, size) { Ok(d) => reply.data(&d), Err(e) => reply.error(e) }
        }

        fn write(&mut self, _req: &Request, ino: u64, fh: u64, offset: i64, data: &[u8], _write_flags: u32, _flags: i32, _lock_owner: Option<u64>, reply: ReplyWrite) {
            match self.op_write(ino, fh, offset, data) { Ok(n) => reply.written(n), Err(e) => reply.error(e) }
        }

        fn statfs(&mut self, _req: &Request, _ino: u64, reply: ReplyStatfs) {
            let (total, free) = self.op_statfs();
            // Block counts are in units of `frsize`: one block = one slot.
            let bsize = crate::container::SLOT_SIZE as u32;
            reply.statfs(total, free, free, 1 << 20, 1 << 20, bsize, 255, bsize);
        }
    }

    /// Mount and serve until unmounted.  `on_mounted` runs once the kernel
    /// mount has succeeded (before that, errors are returned instead).
    pub fn mount_with(container: Arc<VnmContainer>, mountpoint: &str, on_mounted: impl FnOnce()) -> crate::Result<()> {
        let options = vec![MountOption::FSName("venom".into())];
        // Session::new performs the kernel mount: an error here means
        // nothing was mounted.
        let mut session = fuser::Session::new(VenomFuse::new(container), mountpoint.as_ref(), &options)
            .map_err(VnmError::Io)?;
        on_mounted();
        session.run().map_err(VnmError::Io)
    }

    /// Mount and serve until unmounted.
    pub fn mount(container: Arc<VnmContainer>, mountpoint: &str) -> crate::Result<()> {
        mount_with(container, mountpoint, || {})
    }
}
