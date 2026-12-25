//! Memory that stays where it is and is seen by nobody else.

use core::ptr::{self, NonNull};
use core::sync::atomic::{compiler_fence, Ordering};

use crate::Refused;

/// How much unreadable address space there is on each side of a region, at least. It takes no memory. One page would do
/// if every function touched its stack page by page, but on 32-bit ARM neither Rust nor clang makes them do so: a function
/// with a large frame could step over a page without touching it.
pub const FENCE: usize = 64 * 1024;

/// Whole pages of zeros: locked, so never swapped; held, so the kernel never moves them ([`hold`]); fenced by unreadable
/// pages; left out of core dumps; and zeroed in a child process. Wiped when dropped.
///
/// At most 1 MB. It takes a file descriptor for every 128 KB.
///
/// A child process gets those descriptors too, until it starts another program. Its copy of the memory is empty, but code
/// that goes looking for the descriptors there can read the parent's memory through them, once.
pub struct Region {
    base: NonNull<u8>,
    len: usize,
    fence: usize,
    /// The sockets it is lent to, or -1.
    held: [i32; PIECES],
}

impl Region {
    /// At least this many bytes, rounded up to whole pages.
    pub fn new(want: usize) -> Result<Region, Refused> {
        // Safety: plain system calls on a mapping made here; every result is checked.
        unsafe {
            let page = usize::try_from(libc::sysconf(libc::_SC_PAGESIZE)).map_err(|_| Refused::Map)?;
            if !page.is_power_of_two() {
                return Err(Refused::Map);
            }
            let len = want.max(1).checked_next_multiple_of(page).ok_or(Refused::Map)?;
            if len > PIECES * PIECE {
                return Err(Refused::Hold);
            }
            let fence = FENCE.next_multiple_of(page);
            let whole = len.checked_add(2 * fence).ok_or(Refused::Map)?;
            let map = libc::mmap(
                ptr::null_mut(),
                whole,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if map == libc::MAP_FAILED {
                return Err(Refused::Map);
            }
            let start = map.cast::<u8>();
            // Unmaps itself from here on.
            let mut r =
                Region { base: NonNull::new(start.add(fence)).ok_or(Refused::Map)?, len, fence, held: [-1; PIECES] };
            // Miri, which checks every pointer here, knows no protections: it checks the rest.
            if cfg!(miri) {
                return Ok(r);
            }
            let b = r.base.as_ptr().cast();
            let ok = |x: i32, or: Refused| if x == 0 { Ok(()) } else { Err(or) };
            ok(libc::mprotect(map, fence, libc::PROT_NONE), Refused::Fence)?;
            ok(libc::mprotect(start.add(fence + len).cast(), fence, libc::PROT_NONE), Refused::Fence)?;
            ok(libc::mlock(b, len), Refused::Lock(len))?;
            ok(libc::madvise(b, len, libc::MADV_DONTDUMP), Refused::Dump)?;
            ok(libc::madvise(b, len, libc::MADV_WIPEONFORK), Refused::Fork)?;
            // A page nobody has written to yet is one page of zeros, shared by all: that is what would be lent, and the
            // first write would go to another. Locking has made them real already; this does not rely on it.
            wipe(r.base.as_ptr(), len);
            for (i, held) in r.held.iter_mut().enumerate().take(len.div_ceil(PIECE)) {
                let from = i * PIECE;
                *held = lend(r.base.as_ptr().add(from), (len - from).min(PIECE))?;
            }
            Ok(r)
        }
    }

    /// Lowest address and length.
    pub fn bytes(&self) -> (*mut u8, usize) {
        (self.base.as_ptr(), self.len)
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // Safety: our own mapping, which nothing borrows any more.
        unsafe {
            wipe(self.base.as_ptr(), self.len);
            for held in self.held.into_iter().filter(|h| *h >= 0) {
                libc::close(held);
            }
            libc::munmap(self.base.as_ptr().sub(self.fence).cast(), self.len + 2 * self.fence);
        }
    }
}

// Safety: it owns its mapping, and hands out nothing but its address.
unsafe impl Send for Region {}

/// How much one socket holds. Linux lets a socket keep about 200 KB in flight, unless it is set up otherwise.
const PIECE: usize = 128 * 1024;
/// How many sockets a [`Region`] can have: enough for 1 MB.
const PIECES: usize = 8;

/// Keeps the kernel from moving these pages for as long as the process lives. Locking does not: to join up free memory,
/// Linux copies locked pages elsewhere too, and the old ones go back to the free memory with everything still in them,
/// where no wipe can reach. A page that something else in the kernel refers to stays where it is: here that is a message
/// that waits in a socket and is never read. A [`Region`] does this for itself.
///
/// It takes one file descriptor for every 128 KB.
///
/// Not a pipe, which would do the same: any program that may look at this one's open files could open a pipe through
/// `/proc`, and read the memory from it. Linux does not let anybody open a socket in that way.
///
/// # Safety
/// `len` bytes from `at` on must be mapped, readable, and stay mapped until the process ends. If the memory is private
/// and new, it must have been written to, or this holds nothing.
pub unsafe fn hold(at: *const u8, len: usize) -> Result<(), Refused> {
    // From where the first page starts, which is mapped if any of it is.
    let before = at as usize % 4096;
    let whole = if len == 0 { 0 } else { len.checked_add(before).ok_or(Refused::Hold)? };
    for from in (0..whole).step_by(PIECE) {
        // Safety: in pages the caller promised. The socket is never closed: it goes with the process.
        unsafe { lend(at.wrapping_sub(before).wrapping_add(from), (whole - from).min(PIECE))? };
    }
    Ok(())
}

/// Puts references to these pages, not copies of them, into a new socket, and returns it.
///
/// # Safety
/// `len` bytes from `at` on, at most [`PIECE`], must be mapped and readable. `at` must be a multiple of 4096.
unsafe fn lend(at: *const u8, len: usize) -> Result<i32, Refused> {
    // Safety: system calls on files made here, and on memory that is only referred to; every result is checked.
    unsafe {
        let (mut pipe, mut ends) = ([-1; 2], [-1; 2]);
        if libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) != 0 {
            return Err(Refused::Hold);
        }
        let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        let mut ok = libc::socketpair(libc::AF_UNIX, kind, 0, ends.as_mut_ptr()) == 0;
        // References get into a socket only by way of a pipe, which may take fewer at a time.
        let mut done = 0;
        while ok && done < len {
            let rest = libc::iovec { iov_base: at.add(done).cast_mut().cast(), iov_len: len - done };
            let mut waiting = libc::vmsplice(pipe[1], &rest, 1, libc::SPLICE_F_NONBLOCK);
            ok = waiting > 0;
            while ok && waiting > 0 {
                let sent = libc::splice(
                    pipe[0],
                    ptr::null_mut(),
                    ends[0],
                    ptr::null_mut(),
                    waiting as usize,
                    libc::SPLICE_F_NONBLOCK,
                );
                ok = sent > 0;
                if ok {
                    waiting -= sent;
                    done += sent as usize;
                }
            }
        }
        libc::close(pipe[0]);
        libc::close(pipe[1]);
        if ends[0] >= 0 {
            libc::close(ends[0]); // what was sent waits in the other
        }
        if !ok {
            if ends[1] >= 0 {
                libc::close(ends[1]);
            }
            return Err(Refused::Hold);
        }
        Ok(ends[1])
    }
}

/// Zeros memory in a way the compiler may not skip. Only writes memory, so a signal handler may call it.
///
/// # Safety
/// `base..base + len` must be writable, 8-byte aligned, and not used as anything but bytes afterwards. `len` is rounded up
/// to a multiple of 8.
pub unsafe fn wipe(base: *mut u8, len: usize) {
    for i in (0..len).step_by(8) {
        // Safety: the caller's promise.
        unsafe { base.add(i).cast::<u64>().write_volatile(0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// How many bytes this process may lock in memory, in all. Android's usual answer is 65536. A [`Vault`](crate::Vault)
/// says what it takes itself.
pub fn lockable() -> usize {
    // Safety: writes a value made here.
    unsafe {
        let mut l: libc::rlimit = core::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut l) != 0 {
            0
        } else {
            usize::try_from(l.rlim_cur).unwrap_or(usize::MAX)
        }
    }
}

#[cfg(test)]
#[allow(clippy::undocumented_unsafe_blocks)]
mod tests {
    use super::*;
    use std::vec;

    /// The kernel leaves a page where it is while something refers to it. So: the socket must refer to the very page, not
    /// to a copy.
    #[test]
    fn it_is_lent_and_not_copied() {
        let held = |at: *mut u8, len: usize, socket: i32| {
            for from in [0, len / 2, len - 16] {
                unsafe { at.add(from).cast::<[u8; 16]>().write_volatile(*b"written later on") };
                let mut got = vec![0u8; from + 16];
                let n = unsafe { libc::recv(socket, got.as_mut_ptr().cast(), got.len(), libc::MSG_PEEK) };
                assert_eq!(n, got.len() as isize);
                assert!(got.ends_with(b"written later on"), "{from} of {len}: a copy");
            }
        };
        let r = Region::new(8192).unwrap();
        held(r.bytes().0, r.bytes().1, r.held[0]);
        // As much as one socket takes. Not locked, because Android lets an app lock 64 KB.
        let (rw, private) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
        let at = unsafe { libc::mmap(ptr::null_mut(), PIECE, rw, private, -1, 0) }.cast::<u8>();
        assert_ne!(at.cast(), libc::MAP_FAILED);
        unsafe { wipe(at, PIECE) };
        let socket = unsafe { lend(at, PIECE) }.unwrap();
        held(at, PIECE, socket);
        assert_eq!(unsafe { libc::close(socket) | libc::munmap(at.cast(), PIECE) }, 0);
    }

    #[test]
    fn it_has_a_limit() {
        let most = PIECES * PIECE;
        match Region::new(most) {
            Ok(r) => assert!(r.bytes().1 == most && r.held.iter().all(|h| *h >= 0)),
            Err(e) => assert!(e == Refused::Lock(most) && crate::lockable() < most, "{e:?}"),
        }
        assert_eq!(Region::new(PIECES * PIECE + 1).err(), Some(Refused::Hold));
    }
}
