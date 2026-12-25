//! The main entry point.

use core::cell::Cell;
use core::marker::PhantomData;
use core::mem::ManuallyDrop;

use crate::{clear_registers, forget_registers, registers, stack, wipe, Refused, Region};

/// A value in locked memory, and a locked stack to work on it. Both as [`Region`] describes.
pub struct Vault<T> {
    state: Region,
    stack: Region,
    holds: PhantomData<T>,
    /// The end of the process counts on it being there.
    pub(crate) last: Cell<bool>,
}

struct Empty {
    state: Region,
    stack: Region,
}

impl<T> Vault<T> {
    /// `make` runs on the vault's own stack, of at least `stack` bytes, and its value goes from there into locked memory: for
    /// a value that is a secret from the start. The stack must have room for it twice, and 4 KB more, or this is
    /// [`Refused::Stack`]. For a large value that is no secret yet there is [`Vault::with`].
    ///
    /// Going deeper than the stack touches the fence, and the process crashes. ([`ending`](crate::ending) then wipes
    /// first.) Android lets an app lock 64 KB in all, and its pages may have 16 KB.
    pub fn new(stack: usize, make: impl FnOnce() -> T) -> Result<Vault<T>, Refused> {
        let v = Self::empty(stack)?;
        // Without optimisation it is copied once on its way.
        if size_of::<T>().checked_mul(2).and_then(|n| n.checked_add(4096)).is_none_or(|n| n > v.stack.bytes().1) {
            return Err(Refused::Stack);
        }
        let at = v.state.bytes().0.cast::<T>();
        // Not dropped before there is a value.
        let mut v =
            ManuallyDrop::new(Vault { state: v.state, stack: v.stack, holds: PhantomData, last: Cell::new(false) });
        // Safety: large enough, and aligned to a page. The stack is not in use.
        unsafe { v.on_stack(|| at.write(make())) };
        Ok(ManuallyDrop::into_inner(v))
    }

    /// Starts with `value`, which comes over the caller's own stack. So it must not be a secret: an empty state, say, that
    /// [`Vault::run`] fills.
    pub fn with(stack: usize, value: T) -> Result<Vault<T>, Refused> {
        let v = Self::empty(stack)?;
        // Safety: large enough, aligned to a page, and nothing is there yet.
        unsafe { v.state.bytes().0.cast::<T>().write(value) };
        Ok(Vault { state: v.state, stack: v.stack, holds: PhantomData, last: Cell::new(false) })
    }

    /// Room for it, but nothing there yet that could be dropped.
    fn empty(stack: usize) -> Result<Empty, Refused> {
        registers::known()?;
        if align_of::<T>() > 4096 {
            return Err(Refused::Alignment);
        }
        Ok(Empty { state: Region::new(size_of::<T>())?, stack: Region::new(stack)? })
    }

    /// Runs `f` on the locked stack, and leaves nothing of it there or in the registers. What it returns is copied out,
    /// so it should not be a secret; nor should anything it captures be.
    ///
    /// If `f` panics, the process ends.
    pub fn run<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        let at = self.state.bytes().0.cast::<T>();
        // Safety: written in `new`, borrowed from `&mut self`, and the stack is free for the same reason.
        unsafe { self.on_stack(|| f(&mut *at)) }
    }

    /// # Safety
    /// Nothing may be using the stack.
    unsafe fn on_stack<R>(&mut self, f: impl FnOnce() -> R) -> R {
        let (low, len) = self.stack.bytes();
        // Safety: its upper end is a page's. After the call nothing uses it any more, all of it is ours, and only then is
        // it wiped, from the thread's own stack.
        unsafe {
            let r = stack::on(low.add(len), f);
            clear_registers();
            #[cfg(feature = "testing")]
            if crate::ending::testing::KEEP.load(core::sync::atomic::Ordering::SeqCst) {
                return r;
            }
            wipe(low, len);
            r
        }
    }

    /// The value, for code that runs on the vault's stack already ([`enter`](crate::enter)) and burns it itself.
    pub fn get(&mut self) -> &mut T {
        // Safety: written in `new`, and borrowed from `&mut self`.
        unsafe { &mut *self.state.bytes().0.cast::<T>() }
    }

    /// Lowest address and length of the memory that holds the value.
    pub fn state(&self) -> (*mut u8, usize) {
        self.state.bytes()
    }

    /// Lowest address and length of the stack.
    pub fn stack(&self) -> (*mut u8, usize) {
        self.stack.bytes()
    }

    /// How much of [`lockable`](crate::lockable) this takes.
    pub fn locked(&self) -> usize {
        self.state.bytes().1 + self.stack.bytes().1
    }
}

impl<T> Drop for Vault<T> {
    fn drop(&mut self) {
        if self.last.get() {
            crate::ending::end();
        }
        let at = self.state.bytes().0.cast::<T>();
        // Safety: written in `new`, and dropped once. The regions wipe themselves after this.
        unsafe {
            if core::mem::needs_drop::<T>() {
                self.on_stack(|| at.drop_in_place());
            }
        }
        forget_registers();
    }
}

// Safety: it owns what it holds, and hands it out only through `&mut self`.
unsafe impl<T: Send> Send for Vault<T> {}
