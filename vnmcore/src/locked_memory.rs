//! Memory locked against OS swapping via `mlock(2)`.
//!
//! `LockedMemory<T>` ensures that sensitive key material kept in memory
//! (K_master, private key scalars) is never written to the swap file by
//! the OS, even under memory pressure.
//!
//! ## Guarantees
//!
//! - **mlock**: the page(s) containing the value are pinned in RAM.
//! - **zeroize on drop**: bytes are overwritten before the allocation is freed.
//! - **munlock on drop**: the page is released back to normal management.
//!
//! Each value gets its own page-aligned allocation: `mlock`/`munlock` work on
//! whole pages and are not reference-counted, so two keys sharing a heap page
//! would unlock each other on drop.  On Linux the page is also marked
//! `MADV_DONTDUMP` (left out of core dumps).
//!
//! If `mlock` fails (e.g. `RLIMIT_MEMLOCK` exceeded) the value is still
//! usable; a warning is printed once on stderr and `is_locked()` returns
//! false.  Only the `Zeroize` guarantee then applies.
//!
//! ## Limitations
//!
//! A stack copy of the value exists between its construction and the call to
//! `LockedMemory::new()`.  For complete protection the key should be generated
//! directly into the locked allocation — this is a known trade-off in most
//! practical key-management implementations.
//!
//! On non-Unix platforms (Windows) mlock/munlock are no-ops; `Zeroize` still
//! applies.

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::ops::Deref;
use std::ptr::NonNull;
use std::sync::atomic::AtomicBool;
use zeroize::Zeroize;

pub struct LockedMemory<T: Zeroize> {
    ptr:    NonNull<T>,
    layout: Layout,
    locked: bool,
}

// Same ownership semantics as Box<T>.
unsafe impl<T: Zeroize + Send> Send for LockedMemory<T> {}
unsafe impl<T: Zeroize + Sync> Sync for LockedMemory<T> {}

#[cfg_attr(not(unix), allow(dead_code))]
static WARNED: AtomicBool = AtomicBool::new(false);

fn page_size() -> usize {
    #[cfg(unix)]
    {
        let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if p > 0 { return p as usize; }
    }
    4096
}

impl<T: Zeroize> LockedMemory<T> {
    pub fn new(value: T) -> Self {
        let page = page_size().max(std::mem::align_of::<T>());
        let size = std::mem::size_of::<T>().max(1).div_ceil(page) * page;
        let layout = Layout::from_size_align(size, page).expect("LockedMemory layout");
        let raw = unsafe { alloc_zeroed(layout) } as *mut T;
        let Some(ptr) = NonNull::new(raw) else { handle_alloc_error(layout) };
        unsafe { ptr.as_ptr().write(value) };

        #[cfg(unix)]
        let locked = unsafe { libc::mlock(raw as *const libc::c_void, size) } == 0;
        #[cfg(not(unix))]
        let locked = false;
        #[cfg(target_os = "linux")]
        unsafe { libc::madvise(raw as *mut libc::c_void, size, libc::MADV_DONTDUMP); }
        #[cfg(unix)]
        if !locked && !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            eprintln!("venom: warning: mlock failed ({}); keys may be written to swap",
                std::io::Error::last_os_error());
        }
        Self { ptr, layout, locked }
    }

    /// True if the page is pinned in RAM (mlock succeeded).
    pub fn is_locked(&self) -> bool { self.locked }
}

impl<T: Zeroize> Drop for LockedMemory<T> {
    fn drop(&mut self) {
        unsafe {
            (*self.ptr.as_ptr()).zeroize();
            std::ptr::drop_in_place(self.ptr.as_ptr());
            #[cfg(unix)]
            if self.locked {
                libc::munlock(self.ptr.as_ptr() as *const libc::c_void, self.layout.size());
            }
            dealloc(self.ptr.as_ptr() as *mut u8, self.layout);
        }
    }
}

impl<T: Zeroize> Deref for LockedMemory<T> {
    type Target = T;
    fn deref(&self) -> &T { unsafe { self.ptr.as_ref() } }
}

impl<T: Zeroize> std::ops::DerefMut for LockedMemory<T> {
    fn deref_mut(&mut self) -> &mut T { unsafe { self.ptr.as_mut() } }
}

/// Clone by creating a second independently locked allocation.
/// A temporary stack copy exists during the clone — unavoidable without
/// OS-level copy-on-write support for locked pages.
impl<T: Zeroize + Copy> Clone for LockedMemory<T> {
    fn clone(&self) -> Self {
        Self::new(**self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_do_not_share_pages() {
        let a = LockedMemory::new([1u8; 32]);
        let b = LockedMemory::new([2u8; 32]);
        let page = page_size();
        assert_eq!(a.ptr.as_ptr() as usize % page, 0);
        assert_ne!(a.ptr.as_ptr() as usize / page, b.ptr.as_ptr() as usize / page);
        drop(a);
        assert_eq!(*b, [2u8; 32]);
        let c = b.clone();
        assert_eq!(*c, [2u8; 32]);
    }
}
