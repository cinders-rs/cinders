//! Runs code that handles secrets in its own locked memory, and wipes what that code leaves behind.
//!
//! `zeroize` and its like look after a *variable*. But a computation leaves copies where no variable names them: on the
//! stack below a call that has returned, in registers, in what the kernel saved of them when the thread was paused, on
//! a crash handler's stack, in a dump, in a child process, and in the page where the memory was before the kernel moved it.
//!
//! ```
//! use cinders::Vault;
//! // The state and the stack are locked, fenced by unreadable pages, not in dumps, and empty in a child process.
//! let mut vault = Vault::new(32 * 1024, || [0u8; 32])?;
//! vault.run(|key| key.fill(7)); // on the locked stack
//! let sum: u32 = vault.run(|key| key.iter().map(|b| u32::from(*b)).sum()); // only what is returned comes out
//! assert_eq!(sum, 224);
//! # Ok::<(), cinders::Refused>(())
//! ```
//!
//! [`ending`] makes every way out of the process, crashes included, wipe the vault first.
//!
//! **All or nothing.** If the system will not give a protection, [`Refused`] says which one. Systems and processors on
//! which this cannot be done do not compile.
//!
//! # What it cannot do
//!
//! * A process that is killed outright (`SIGKILL`, power loss) cannot wipe anything.
//! * What a closure captures, what it returns, and what it puts on the heap or in a file is outside.
//! * Processors may keep copies nobody can name (caches, buffers for speculation).
//! * While the code runs, the kernel may pause it and save its registers. That copy is replaced at the thread's next
//!   pause. [`forget_registers`] pauses at once, and dropping a [`Vault`] does so too.
//! * A handler for a signal that has a stack of its own gets the registers on that stack. [`ending`] wipes its own.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn, unused_must_use, missing_docs)]
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(not(any(target_os = "linux", target_os = "android")))]
compile_error!("cinders needs Linux or Android: it has not been shown to work anywhere else");
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "arm")))]
compile_error!("cinders knows the registers of x86-64, arm64 and armv7 only");

#[cfg(any(test, doctest))]
extern crate std;

// So that the example in the README keeps compiling.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme {}

pub mod ending;
mod region;
mod registers;
mod stack;
mod sys;
mod vault;

pub use region::{hold, lockable, wipe, Region, FENCE};
pub use registers::{clear_registers, forget_registers};
pub use stack::{burn_below, enter};
pub use sys::{sys, sys5};
pub use vault::Vault;

/// In every build with the `testing` feature.
#[cfg(feature = "testing")]
pub const TESTING: [u8; 16] = *b"cinders testing!";

/// A protection that cannot be had. Nothing is left behind, and nothing was started.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Refused {
    /// No address space.
    Map,
    /// The pages around it cannot be made unreadable.
    Fence,
    /// This many bytes cannot be locked in memory. [`lockable`] says how many a process may lock in all.
    Lock(usize),
    /// It cannot be kept out of dumps.
    Dump,
    /// It cannot be made empty in child processes (Linux before 4.14).
    Fork,
    /// The kernel cannot be kept from moving it: no more file descriptors, or more than a [`Region`] can hold.
    Hold,
    /// This processor has registers that cannot be cleared.
    Registers,
    /// The type needs more than a page of alignment, or a region is not made of whole, aligned 8-byte words.
    Alignment,
    /// The value might not fit on the stack it is made on ([`Vault::new`]).
    Stack,
    /// There is no room for more regions to wipe ([`ending::FIRST`]).
    Full,
}

impl core::fmt::Display for Refused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Refused::Map => f.write_str("no memory"),
            Refused::Fence => f.write_str("memory cannot be fenced"),
            Refused::Lock(n) => write!(f, "{n} bytes cannot be locked in memory"),
            Refused::Dump => f.write_str("memory cannot be kept out of dumps"),
            Refused::Fork => f.write_str("memory cannot be kept from child processes"),
            Refused::Hold => f.write_str("memory cannot be kept in its place"),
            Refused::Registers => f.write_str("the processor's registers cannot be cleared"),
            Refused::Alignment => f.write_str("badly aligned"),
            Refused::Stack => f.write_str("the stack is too small for the value"),
            Refused::Full => f.write_str("too many regions"),
        }
    }
}

impl core::error::Error for Refused {}
