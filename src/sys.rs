//! System calls without the C library.

/// A system call made with the instruction itself. It reads no control block of the thread, which may lie on a stack that
/// was just wiped, and does not set `errno`. Returns what the kernel returned: negative for an error.
///
/// # Safety
/// As for the system call `nr` with these arguments.
pub unsafe fn sys(nr: libc::c_long, a: libc::c_long, b: libc::c_long, c: libc::c_long) -> libc::c_long {
    // Safety: the caller's promise; a call that takes fewer arguments ignores the others.
    unsafe { sys5(nr, a, b, c, 0, 0) }
}

/// [`sys`], for calls with up to five arguments.
///
/// # Safety
/// As for the system call `nr` with these arguments.
pub unsafe fn sys5(
    nr: libc::c_long,
    a: libc::c_long,
    b: libc::c_long,
    c: libc::c_long,
    d: libc::c_long,
    e: libc::c_long,
) -> libc::c_long {
    let r;
    // Safety: the caller's promise. Each architecture's calling convention for system calls, from its kernel ABI.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("syscall", inlateout("rax") nr => r, in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d,
            in("r8") e,
            lateout("rcx") _, lateout("r11") _, options(nostack));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("svc 0", in("x8") nr, inlateout("x0") a => r, in("x1") b, in("x2") c, in("x3") d, in("x4") e,
            options(nostack));
        // r7 carries the number, but it is the frame pointer in Thumb code and cannot be named: saved and restored.
        #[cfg(target_arch = "arm")]
        core::arch::asm!("mov {saved}, r7", "mov r7, {nr}", "svc 0", "mov r7, {saved}",
            nr = in(reg) nr, saved = out(reg) _, inlateout("r0") a => r, in("r1") b, in("r2") c, in("r3") d,
            in("r4") e, options(nostack));
    }
    r
}
