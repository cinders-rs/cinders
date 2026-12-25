//! The one way out of a process that held secrets, and a watchdog that takes it when nothing else will.
//!
//! [`end`] takes no reason and cannot fail. It always runs as a signal handler on a stack of its own, so it can zero the
//! vault's stack even when called from code running on it. In order: zero what was given to [`first`], then the state and
//! the stack, wipe the registers the kernel saved for the interrupted code, close the pipe, exit. Each step is counted
//! before it starts, so a fault inside one makes the handler run again, and it carries on with the next step.
//!
//! Every fatal signal, a closed pipe, a request to terminate, `exit` and [`end`] take the same path, and so does the watchdog: a
//! timer on a clock that counts sleep, set again by [`alive`]. A program that hangs, or that the system stopped, cannot
//! keep its secrets for longer than that, plus any time the whole machine is suspended: nothing runs then, and the timer
//! fires when it next wakes.
//!
//! Nothing is written anywhere, and no dump is made.
//!
//! Every ending runs on the vault's own thread, the only one that uses it: the watchdog's signal is aimed at it, and a
//! signal or an [`end`] on any other thread is passed to it. Otherwise that thread could go on deriving keys into the state
//! while another one zeroes it. Only if it does not start within half a second (it blocked the signal) does another thread
//! end the process itself.
//!
//! After the stack is zeroed, only system calls made directly follow ([`sys`]), never the C library's wrappers. A thread
//! made on a stack it was given keeps its control block at the top of it (glibc), and `close` or `nanosleep` read that
//! block: zero by then, so they fault, and the pipe would close only with the exit, not before it.
//!
//! **Do not start a thread on the vault's stack**, all the same (`pthread_attr_setstack`). What glibc shares with the kernel
//! (rseq) lies in that block too, and recent Linux kernels kill a process that has zeroed it, before the ending is
//! complete. [`Vault::run`] and [`enter`](crate::enter) move a thread there that has its own stack, so nothing of the kind
//! is on it.
//!
//! **What it takes.** The process's signal handlers. On Android, `SIGQUIT` and `SIGUSR1` are left to the runtime,
//! which uses them.
//!
//! **What it cannot catch.** `SIGKILL`; real-time signals; `_exit` and `execve`, which ask nobody; and a stack overflow or
//! another fault on a thread that has no stack for signal handlers. (Threads made by Rust's standard library or on Android
//! have one. Those that C code makes with glibc do not.) The handler's own stack is not locked: for the moment that it takes
//! to wipe it, the interrupted code's registers are in ordinary memory.

use core::ffi::c_void;
use core::num::NonZeroU32;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering::SeqCst};

use crate::registers::sleep;
use crate::{burn_below, forget_registers, sys, wipe, Refused, Vault};

/// How many regions [`first`] takes.
pub const FIRST: usize = 4;
/// How long another thread waits for the vault's thread to start ending, in milliseconds.
const HANDOVER: u32 = 500;
/// The stack the handler runs on: unlocked, as the 64 KB that can be locked hold the vault.
const ALT: usize = 64 * 1024;

/// The signal that ends: the watchdog's, and the one [`end`] sends itself.
const END: i32 = libc::SIGALRM;
/// Each ends the process the same way. `SIGKILL` and `SIGSTOP` cannot be caught; Android's runtime uses some itself.
const SIGNALS: &[i32] = &[
    END,
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGILL,
    libc::SIGFPE,
    libc::SIGABRT,
    libc::SIGTRAP,
    libc::SIGSYS,
    libc::SIGPIPE,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGXCPU,
    libc::SIGXFSZ,
    libc::SIGVTALRM,
    #[cfg(not(target_os = "android"))]
    libc::SIGQUIT,
    #[cfg(not(target_os = "android"))]
    libc::SIGUSR1,
    libc::SIGUSR2,
    libc::SIGIO,
    libc::SIGPROF,
    libc::SIGPWR,
    libc::SIGSTKFLT,
];
/// Those of them that the processor or the kernel raises for what the code itself just did.
const FAULTS: &[i32] = &[libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE, libc::SIGTRAP, libc::SIGSYS];

/// What there is to wipe, as (address, length) pairs: the state, the stack, then those of [`first`].
static REGIONS: [[AtomicUsize; 2]; 2 + FIRST] = [const { [AtomicUsize::new(0), AtomicUsize::new(0)] }; 2 + FIRST];
/// The handler's stack, whose top part holds the registers the kernel saved.
static ALT_STACK: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];
static CLOSE: AtomicI32 = AtomicI32::new(-1);
static EXIT: AtomicI32 = AtomicI32::new(0);
/// In milliseconds, or 0 for none.
static WATCH: AtomicU32 = AtomicU32::new(0);
/// The thread that uses the vault.
static SESSION: AtomicI32 = AtomicI32::new(0);
static TIMER: AtomicUsize = AtomicUsize::new(0);
static INSTALLED: AtomicBool = AtomicBool::new(false);
/// The process in which the signals are caught, or 0. A child process inherits all of this, but has no vault.
static CAUGHT: AtomicI32 = AtomicI32::new(0);
/// The thread that runs the end sequence, or 0.
static ENDING: AtomicI32 = AtomicI32::new(0);
/// The next step of the end sequence. Only ever goes up.
static STEP: AtomicUsize = AtomicUsize::new(0);

/// How the process ends.
#[derive(Clone, Copy, Debug, Default)]
pub struct Plan {
    /// Closed once everything is wiped, just before the process exits: a pipe or a socket, by which another process
    /// learns that it is over. It must be this process's to close, and closing it must not wait for anything.
    pub close: Option<i32>,
    /// The exit status, whatever the reason was.
    pub exit: i32,
    /// Ends the process if [`alive`] is not called for so many milliseconds, on a clock that counts time asleep.
    pub watchdog: Option<NonZeroU32>,
}

/// Makes this process one that ends only through [`end`]. This thread, which must be the one that uses the vault, gets a
/// stack for the handler; every signal in `SIGNALS` is caught; and the watchdog is armed. Once only, and for a vault that
/// lives as long as the process: call this a second time, or drop the vault, and the process ends.
///
/// If any of it cannot be had, the process ends too: by then some of it may have been changed.
///
/// A panic is not a signal. With `panic = "abort"` it becomes one, after its message; a panic hook that calls [`end`] is
/// quieter.
pub fn install<T>(vault: &Vault<T>, plan: Plan) {
    if INSTALLED.swap(true, SeqCst) {
        end();
    }
    for (i, (at, len)) in [vault.state(), vault.stack()].into_iter().enumerate() {
        REGIONS[i][0].store(at as usize, SeqCst);
        REGIONS[i][1].store(len, SeqCst);
    }
    vault.last.set(true);
    CLOSE.store(plan.close.unwrap_or(-1), SeqCst);
    EXIT.store(plan.exit, SeqCst);
    WATCH.store(plan.watchdog.map_or(0, NonZeroU32::get), SeqCst);
    SESSION.store(tid(), SeqCst);
    // Safety: system calls on values made here; every result is checked.
    let ok = unsafe { alt_stack() && catch() && libc::atexit(exiting) == 0 && (plan.watchdog.is_none() || watchdog()) };
    if !ok {
        end();
    }
    alive();
}

/// Memory to zero before anything else, such as a screen's. At most [`FIRST`] regions, which must stay mapped and
/// writable until the process ends. (One that is not costs nothing but itself: the rest is still wiped.) Their addresses
/// and lengths must be multiples of 8.
///
/// This changes nothing until the process ends, but then it writes there: hence the promise.
///
/// # Safety
/// Until the process ends, `len` bytes from `at` on must not become anybody else's memory.
pub unsafe fn first(at: *mut u8, len: usize) -> Result<(), Refused> {
    if at.is_null() || !(at as usize | len).is_multiple_of(8) {
        return Err(Refused::Alignment);
    }
    for r in &REGIONS[2..] {
        if r[0].compare_exchange(0, at as usize, SeqCst, SeqCst).is_ok() {
            r[1].store(len, SeqCst);
            return Ok(());
        }
    }
    Err(Refused::Full)
}

/// The vault is still being looked after: the watchdog waits its time again.
pub fn alive() {
    let ms = WATCH.load(SeqCst);
    let t = libc::itimerspec {
        it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
        it_value: libc::timespec { tv_sec: (ms / 1000) as _, tv_nsec: ((ms % 1000) * 1_000_000) as _ },
    };
    // Safety: our own timer, made in `install`.
    if ms != 0 && unsafe { libc::timer_settime(TIMER.load(SeqCst) as libc::timer_t, 0, &t, ptr::null_mut()) } != 0 {
        end();
    }
    #[cfg(feature = "testing")]
    testing::fed();
}

/// The only way out. Takes no reason, cannot fail, and does not return.
pub fn end() -> ! {
    // Only where the signal is caught: anywhere else it would kill the process, with nothing wiped.
    if CAUGHT.load(SeqCst) == pid() {
        // Safety: plain system calls. The signal is unblocked first, as a thread may have blocked it.
        unsafe {
            let mut set = core::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, END);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, ptr::null_mut());
        }
        hand_over();
    }
    // Not installed, or the signal did not arrive: the same steps, from here.
    finish(ptr::null_mut())
}

/// For `exit`, which runs no destructors and raises no signal.
extern "C" fn exiting() {
    if CAUGHT.load(SeqCst) == pid() {
        end();
    }
}

fn pid() -> i32 {
    // Safety: a system call that takes nothing.
    unsafe { sys(libc::SYS_getpid, 0, 0, 0) as i32 }
}

fn tid() -> i32 {
    // Safety: a system call that takes nothing.
    unsafe { sys(libc::SYS_gettid, 0, 0, 0) as i32 }
}

/// Sends the ending to the vault's thread, which runs it, and waits. Returns if it did not start in time; on the
/// vault's own thread, once the handler has run, which it never does, as it does not return.
fn hand_over() {
    let session = SESSION.load(SeqCst);
    // Safety: system calls with plain values.
    unsafe {
        sys(libc::SYS_tgkill, pid() as libc::c_long, session as libc::c_long, END as libc::c_long);
    }
    if session == tid() {
        return;
    }
    for _ in 0..HANDOVER / 10 {
        if STEP.load(SeqCst) > 0 {
            // It is ending, and will take every thread with it.
            loop {
                sleep(10);
            }
        }
        sleep(10);
    }
}

/// Gives this thread a stack for the handler, kept out of dumps and children like the vault.
unsafe fn alt_stack() -> bool {
    // Safety: the caller's promise; every result is checked.
    unsafe {
        let at = libc::mmap(
            ptr::null_mut(),
            ALT,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if at == libc::MAP_FAILED {
            return false;
        }
        let ok = libc::madvise(at, ALT, libc::MADV_DONTDUMP) == 0 && libc::madvise(at, ALT, libc::MADV_WIPEONFORK) == 0;
        let s = libc::stack_t { ss_sp: at, ss_flags: 0, ss_size: ALT };
        ALT_STACK[0].store(at as usize, SeqCst);
        ALT_STACK[1].store(ALT, SeqCst);
        ok && libc::sigaltstack(&s, ptr::null_mut()) == 0
    }
}

unsafe fn catch() -> bool {
    // Safety: the caller's promise; every result is checked.
    unsafe {
        let mut a: libc::sigaction = core::mem::zeroed();
        a.sa_sigaction = handler as *const () as usize;
        a.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        // All others wait meanwhile, for good: none may cut a step short, or pile up on this stack.
        libc::sigfillset(&mut a.sa_mask);
        let ok = SIGNALS.iter().all(|&s| libc::sigaction(s, &a, ptr::null_mut()) == 0);
        if ok {
            CAUGHT.store(pid(), SeqCst);
        }
        ok
    }
}

unsafe fn watchdog() -> bool {
    // Safety: the caller's promise; every result is checked.
    unsafe {
        // At the vault's thread, not any thread of the process.
        let mut e: libc::sigevent = core::mem::zeroed();
        e.sigev_notify = libc::SIGEV_THREAD_ID;
        e.sigev_signo = END;
        e.sigev_notify_thread_id = SESSION.load(SeqCst);
        let mut t: libc::timer_t = core::mem::zeroed();
        if libc::timer_create(libc::CLOCK_BOOTTIME, &mut e, &mut t) != 0 {
            return false;
        }
        TIMER.store(t as usize, SeqCst);
        true
    }
}

extern "C" fn handler(signal: i32, info: *mut libc::siginfo_t, context: *mut c_void) {
    if ENDING.load(SeqCst) == tid() {
        // Already ending. If a step made a fault, go on with the next one from here. (The cause is above 0 then.) If
        // somebody sent the signal, back to the step.
        // Safety: the kernel gives a handler with `SA_SIGINFO` this.
        if !FAULTS.contains(&signal) || unsafe { (*info).si_code } <= 0 {
            return;
        }
    } else if CAUGHT.load(SeqCst) == pid() && tid() != SESSION.load(SeqCst) {
        hand_over();
    }
    finish(context)
}

/// Lets the signals of a fault through, or not.
fn faults(how: i32) {
    // Safety: system calls that read and write a value made here.
    unsafe {
        let mut set = core::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in FAULTS {
            libc::sigaddset(&mut set, *s);
        }
        libc::pthread_sigmask(how, &set, ptr::null_mut());
    }
}

/// The end sequence. `context` is where the kernel saved the interrupted code's registers, if this is a handler.
fn finish(context: *mut c_void) -> ! {
    // Safety: system calls that write and read a value made here.
    unsafe {
        let mut all = core::mem::zeroed();
        libc::sigfillset(&mut all);
        libc::pthread_sigmask(libc::SIG_BLOCK, &all, ptr::null_mut());
    }
    let me = tid();
    if ENDING.compare_exchange(0, me, SeqCst, SeqCst).is_err_and(|other| other != me) {
        // Two threads would share the steps, and one could exit while the other still wipes.
        loop {
            sleep(10);
        }
    }
    loop {
        let step = STEP.fetch_add(1, SeqCst);
        match step {
            // A screen, say, goes before anything else does. It is the only thing that is not our own memory: if it cannot
            // be written, that faults, and the handler runs again and goes on with the next step.
            0..FIRST => {
                faults(libc::SIG_UNBLOCK);
                wipe_region(2 + step);
                faults(libc::SIG_BLOCK);
            }
            // The state, then the stack.
            s if s == FIRST => wipe_region(0),
            s if s == FIRST + 1 => wipe_region(1),
            // The registers the kernel saved on this stack when the signal came, and those still in the processor.
            s if s == FIRST + 2 => {
                let (alt, len) = (ALT_STACK[0].load(SeqCst), ALT_STACK[1].load(SeqCst));
                let c = context as usize & !7;
                if (alt..alt + len).contains(&c) {
                    // Safety: from the saved registers to the top of our own stack: frames nothing returns to.
                    unsafe { wipe(c as *mut u8, (alt + len - c) & !7) };
                    // And below, where a signal that came in between has left them again.
                    // Safety: the stack this runs on.
                    unsafe { burn_below((alt, len)) };
                }
                forget_registers();
            }
            #[cfg(feature = "testing")]
            s if s == FIRST + 3 => testing::evidence(),
            s if s == FIRST + 4 => {
                let fd = CLOSE.swap(-1, SeqCst);
                if fd >= 0 {
                    // Safety: closing a descriptor we were given; nothing uses it after this.
                    unsafe { sys(libc::SYS_close, fd as libc::c_long, 0, 0) };
                }
                #[cfg(feature = "testing")]
                testing::linger();
            }
            // Safety: ends the process, every thread of it, which is all that is left.
            _ => unsafe {
                sys(libc::SYS_exit_group, EXIT.load(SeqCst) as libc::c_long, 0, 0);
            },
        }
    }
}

fn wipe_region(i: usize) {
    let (at, len) = (REGIONS[i][0].load(SeqCst), REGIONS[i][1].load(SeqCst));
    if at != 0 {
        // The interrupted frames are still on the stack, and wiping them is the point; AddressSanitizer forbids touching the
        // gaps between their variables. Exactly this range is allowed again: one byte outside it is still an error.
        #[cfg(cinders_sanitized)]
        if i == 1 {
            extern "C" {
                fn __asan_unpoison_memory_region(at: *const c_void, len: usize);
            }
            // Safety: only changes what the sanitizer thinks of our own region.
            unsafe { __asan_unpoison_memory_region(at as *const c_void, len) };
        }
        // Safety: registered by `install` or `first` as writable, aligned and ours.
        unsafe { wipe(at as *mut u8, len) };
    }
}

/// To look at what is left, and to leave something on purpose. Only with the `testing` feature.
#[cfg(feature = "testing")]
pub mod testing {
    use super::*;

    /// Leaves on the stack what was there: to prove that a test would find it.
    pub static KEEP: AtomicBool = AtomicBool::new(false);
    /// Memory shared with another process ([`show`]). Just before the pipe closes, the marker `ENDED-OK` goes
    /// there, then the time of the last [`alive`], then the state and the stack as they are by then. The process then
    /// waits a little before it exits, so that the other can see that the pipe closed first.
    static EVIDENCE: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

    /// # Safety
    /// `len` bytes from `at` on must be writable, 8-byte aligned, and stay mapped until the process ends.
    pub unsafe fn show(at: *mut u8, len: usize) {
        EVIDENCE[1].store(len, SeqCst);
        EVIDENCE[0].store(at as usize, SeqCst);
    }

    /// Milliseconds since the machine started, asleep or not.
    pub fn now() -> u64 {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // Safety: a plain system call that writes `t`.
        assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) }, 0);
        t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000
    }

    pub(super) fn fed() {
        if let Some(to) = ptr::NonNull::new(EVIDENCE[0].load(SeqCst) as *mut u64) {
            // Safety: the test's shared mapping.
            unsafe { to.add(1).write_volatile(now()) };
        }
    }

    pub(super) fn linger() {
        if EVIDENCE[0].load(SeqCst) != 0 {
            sleep(300);
        }
    }

    pub(super) fn evidence() {
        let (to, room) = (EVIDENCE[0].load(SeqCst) as *mut u8, EVIDENCE[1].load(SeqCst));
        if to.is_null() {
            return;
        }
        let mut at = 16;
        for r in &REGIONS[..2] {
            let (from, len) = (r[0].load(SeqCst) as *const u8, r[1].load(SeqCst));
            for j in 0..len.min(room.saturating_sub(at)) {
                // Safety: both registered regions; `to` is the test's shared mapping of `room` bytes.
                unsafe { to.add(at + j).write_volatile(from.add(j).read_volatile()) };
            }
            at += len;
        }
        // Safety: as above. Made here, so that the tests' marker is in any build that has this feature.
        unsafe { to.cast::<u64>().write_volatile(u64::from_le_bytes(*b"ENDED-OK")) };
        core::hint::black_box(&crate::TESTING);
    }

    /// Under Miri alone, which has a process to itself: what is registered stays so.
    #[cfg(all(test, miri))]
    #[test]
    fn a_region_is_zeroed_through_its_address() {
        // Safety: null, or inside `memory`.
        let first = |at: *mut u8, len| unsafe { first(at, len) };
        assert_eq!(first(ptr::null_mut(), 8), Err(Refused::Alignment));
        let mut memory = [[u64::MAX; 16]; FIRST + 1];
        let at = memory.as_mut_ptr().cast::<u8>();
        let row = size_of::<[u64; 16]>();
        // Safety: inside `memory`.
        let row_at = |i: usize| unsafe { at.add(i * row) };
        assert_eq!(first(row_at(0).wrapping_add(4), row), Err(Refused::Alignment));
        assert_eq!(first(row_at(0), row - 1), Err(Refused::Alignment));
        for i in 0..FIRST {
            assert_eq!(first(row_at(i), row), Ok(()));
        }
        assert_eq!(first(row_at(FIRST), row), Err(Refused::Full));
        (0..2 + FIRST).for_each(wipe_region);
        assert!(memory[..FIRST].iter().flatten().all(|p| *p == 0));
        assert!(memory[FIRST].iter().all(|p| *p == u64::MAX), "wrote past the last one");
    }
}
