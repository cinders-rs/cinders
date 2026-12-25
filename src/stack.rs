//! Moving to another stack, and wiping one.

use core::ffi::c_void;
use core::mem::{ManuallyDrop, MaybeUninit};

struct Call<F, R> {
    f: ManuallyDrop<F>,
    r: MaybeUninit<R>,
}

/// Runs `f` on another stack and comes back. The general registers that a call may leave anything in are zero afterwards;
/// the others have the caller's values again. The stack itself, and the vector registers, are for whoever calls this.
///
/// If `f` panics, the process ends: a panic cannot pass from one stack to the other.
///
/// # Safety
/// `top` must be the 16-byte aligned upper end of a mapped stack that nothing uses.
pub(crate) unsafe fn on<F: FnOnce() -> R, R>(top: *mut u8, f: F) -> R {
    extern "C" fn go<F: FnOnce() -> R, R>(p: *mut c_void) {
        // Safety: from below, where it stays until this returns. `f` is taken once.
        unsafe {
            let c = &mut *p.cast::<Call<F, R>>();
            let f = ManuallyDrop::take(&mut c.f);
            c.r.write(f());
        }
    }
    let mut c = Call { f: ManuallyDrop::new(f), r: MaybeUninit::uninit() };
    let (go, p) = (go::<F, R> as extern "C" fn(*mut c_void), (&raw mut c).cast::<c_void>());
    if cfg!(miri) {
        go(p); // it runs no assembly
    } else {
        // Safety: the caller's promise. The old stack pointer is kept in a register that the called function gives back
        // as it was. Everything a call may change is declared.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("mov r12, rsp", "mov rsp, {top}", "call {go}", "mov rsp, r12",
                "xor eax, eax", "xor ecx, ecx", "xor edx, edx", "xor esi, esi", "xor edi, edi",
                "xor r8d, r8d", "xor r9d, r9d", "xor r10d, r10d", "xor r11d, r11d",
                top = in(reg) top, go = in(reg) go, in("rdi") p, out("r12") _, clobber_abi("C"));
            // x18 belongs to the system. x19 is the compiler's, where it needs one.
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("mov x20, sp", "mov sp, {top}", "blr {go}", "mov sp, x20",
                "mov x0, xzr", "mov x1, xzr", "mov x2, xzr", "mov x3, xzr", "mov x4, xzr", "mov x5, xzr", "mov x6, xzr",
                "mov x7, xzr", "mov x8, xzr", "mov x9, xzr", "mov x10, xzr", "mov x11, xzr", "mov x12, xzr",
                "mov x13, xzr",
                "mov x14, xzr", "mov x15, xzr", "mov x16, xzr", "mov x17, xzr",
                top = in(reg) top, go = in(reg) go, in("x0") p, out("x20") _, clobber_abi("C"));
            #[cfg(target_arch = "arm")]
            core::arch::asm!("mov r4, sp", "mov sp, {top}", "blx {go}", "mov sp, r4",
                "mov r0, #0", "mov r1, #0", "mov r2, #0", "mov r3, #0", "mov r12, #0",
                top = in(reg) top, go = in(reg) go, in("r0") p, out("r4") _, clobber_abi("C"));
        }
    }
    // Safety: `go` has returned, so it has written it.
    unsafe { c.r.assume_init() }
}

/// Goes on in `f` on another stack, for good: for a thread whose whole life is one session. (A thread that Java started
/// cannot be given a stack in any other way.)
///
/// # Safety
/// `top` must be the 16-byte aligned upper end of a mapped stack that nothing uses, and `f` must accept `arg`.
pub unsafe fn enter(top: *mut u8, f: extern "C" fn(*mut c_void) -> !, arg: *mut c_void) -> ! {
    // Safety: the caller's promise. Nothing returns here, so nothing of the old stack needs to be kept in registers.
    // The frame pointer and return address start at zero, so that whoever walks the stack stops there.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov rsp, {top}", "xor ebp, ebp", "call {f}", "ud2",
            top = in(reg) top, f = in(reg) f, in("rdi") arg, options(noreturn));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("mov sp, {top}", "mov x29, xzr", "mov x30, xzr", "blr {f}", "brk #1",
            top = in(reg) top, f = in(reg) f, in("x0") arg, options(noreturn));
        #[cfg(target_arch = "arm")]
        core::arch::asm!("mov sp, {top}", "mov lr, #0", "blx {f}", "udf #0",
            top = in(reg) top, f = in(reg) f, in("r0") arg, options(noreturn));
    }
}

/// Overwrites what earlier calls left on `stack` (lowest address, length) below the function that calls this, and clears
/// the vector registers. For code that stays on a locked stack ([`enter`]) and wants nothing to wait there until the end.
/// False, with nothing done to the stack, if this does not run on it.
///
/// The calls whose remains matter must have been made by the same function, and not have been inlined.
///
/// # Safety
/// `stack` must be the 8-byte aligned lowest address of a stack and its length.
#[inline(always)] // one frame less that keeps what was there before
pub unsafe fn burn_below(stack: (usize, usize)) -> bool {
    crate::clear_registers();
    let here = core::ptr::from_ref(&stack).addr();
    if cfg!(miri) || here.checked_sub(stack.0).is_none_or(|up| up >= stack.1) {
        return false;
    }
    // Safety: we are running on this stack, so all of it from the lowest address up to the stack pointer is mapped, ours,
    // and in use by nobody. In assembly, because only there is the stack pointer a fact, not a guess, and because no
    // compiler may leave it out. Without the `nostack` option the compiler keeps nothing below the pointer.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("2:", "cmp {p}, rsp", "jae 3f", "mov qword ptr [{p}], 0", "add {p}, 8", "jmp 2b", "3:",
            p = inout(reg) stack.0 => _);
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("mov {sp}, sp", "2:", "cmp {p}, {sp}", "b.hs 3f", "str xzr, [{p}], #8", "b 2b", "3:",
            p = inout(reg) stack.0 => _, sp = out(reg) _);
        #[cfg(target_arch = "arm")]
        core::arch::asm!("mov {sp}, sp", "2:", "cmp {p}, {sp}", "bhs 3f", "str {z}, [{p}], #4", "b 2b", "3:",
            p = inout(reg) stack.0 => _, sp = out(reg) _, z = in(reg) 0);
    }
    true
}
