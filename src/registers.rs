//! What a computation leaves in the processor.

use crate::Refused;

/// Whether all registers of this processor that can hold data can be cleared here.
pub(crate) fn known() -> Result<(), Refused> {
    // Android has NEON on every phone we can run on; other Linux systems on 32-bit ARM may not, and then the instructions
    // below do not exist.
    #[cfg(all(target_arch = "arm", not(target_os = "android")))]
    {
        const NEON: libc::c_ulong = 1 << 12;
        // Safety: reads a value the kernel gave this process.
        if unsafe { libc::getauxval(libc::AT_HWCAP) } & NEON == 0 {
            return Err(Refused::Registers);
        }
    }
    Ok(())
}

/// Zeros the processor's vector registers. Ciphers and copies leave pieces of keys there, and whenever the thread is
/// paused the kernel saves them in its own memory, where nobody can wipe them. Clearing them means that the next pause
/// overwrites that copy too.
///
/// The general registers are not touched: a function cannot tell which of them its caller still needs. [`Vault::run`]
/// clears them.
///
/// [`Vault::run`]: crate::Vault::run
#[inline(never)]
pub fn clear_registers() {
    if cfg!(miri) {
        return; // it runs no assembly
    }
    // Safety: only writes registers that are declared as overwritten, or that a caller may not count on.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        if avx512() {
            clear_avx512();
        }
        if avx() {
            core::arch::asm!("vzeroall", out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _,
                out("xmm5") _, out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _,
                out("xmm11") _, out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                options(nomem, nostack));
            return;
        }
        core::arch::asm!(
                "xorps xmm0, xmm0",
                "xorps xmm1, xmm1",
                "xorps xmm2, xmm2",
                "xorps xmm3, xmm3",
                "xorps xmm4, xmm4",
                "xorps xmm5, xmm5",
                "xorps xmm6, xmm6",
                "xorps xmm7, xmm7",
                "xorps xmm8, xmm8",
                "xorps xmm9, xmm9",
                "xorps xmm10, xmm10",
                "xorps xmm11, xmm11",
                "xorps xmm12, xmm12",
                "xorps xmm13, xmm13",
                "xorps xmm14, xmm14",
                "xorps xmm15, xmm15",
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _, out("xmm6") _,
            out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _, out("xmm12") _,
            out("xmm13") _, out("xmm14") _, out("xmm15") _, options(nomem, nostack));
    }
    // v8 to v15 are the caller's to keep (their low halves): declared, the compiler saves and restores them, so the
    // caller's values come back. Their copy on the stack goes when that is wiped.
    #[cfg(target_arch = "aarch64")]
    // Safety: as above; every register written is declared.
    unsafe {
        core::arch::asm!(
            "movi v0.2d, #0",
            "movi v1.2d, #0",
            "movi v2.2d, #0",
            "movi v3.2d, #0",
            "movi v4.2d, #0",
            "movi v5.2d, #0",
            "movi v6.2d, #0",
            "movi v7.2d, #0",
            "movi v8.2d, #0",
            "movi v9.2d, #0",
            "movi v10.2d, #0",
            "movi v11.2d, #0",
            "movi v12.2d, #0",
            "movi v13.2d, #0",
            "movi v14.2d, #0",
            "movi v15.2d, #0",
            "movi v16.2d, #0",
            "movi v17.2d, #0",
            "movi v18.2d, #0",
            "movi v19.2d, #0",
            "movi v20.2d, #0",
            "movi v21.2d, #0",
            "movi v22.2d, #0",
            "movi v23.2d, #0",
            "movi v24.2d, #0",
            "movi v25.2d, #0",
            "movi v26.2d, #0",
            "movi v27.2d, #0",
            "movi v28.2d, #0",
            "movi v29.2d, #0",
            "movi v30.2d, #0",
            "movi v31.2d, #0",
            out("v0") _, out("v1") _, out("v2") _, out("v3") _, out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _, out("v12") _, out("v13") _, out("v14") _,
            out("v15") _, out("v16") _, out("v17") _, out("v18") _, out("v19") _, out("v20") _, out("v21") _,
            out("v22") _, out("v23") _, out("v24") _, out("v25") _, out("v26") _, out("v27") _, out("v28") _,
            out("v29") _, out("v30") _, out("v31") _, options(nomem, nostack));
    }
    // q4 to q7 belong to the caller: whoever used them here has already put the old values back.
    #[cfg(target_arch = "arm")]
    // Safety: as above; every register written is declared.
    unsafe {
        core::arch::asm!(".fpu neon",
            "vmov.i32 q0, #0",
            "vmov.i32 q1, #0",
            "vmov.i32 q2, #0",
            "vmov.i32 q3, #0",
            "vmov.i32 q8, #0",
            "vmov.i32 q9, #0",
            "vmov.i32 q10, #0",
            "vmov.i32 q11, #0",
            "vmov.i32 q12, #0",
            "vmov.i32 q13, #0",
            "vmov.i32 q14, #0",
            "vmov.i32 q15, #0",
            // Every register written is declared: q0 to q3 are d0 to d7, q8 to q15 are d16 to d31.
            out("d0") _, out("d1") _, out("d2") _, out("d3") _, out("d4") _, out("d5") _, out("d6") _, out("d7") _,
            out("d16") _, out("d17") _, out("d18") _, out("d19") _, out("d20") _, out("d21") _, out("d22") _,
            out("d23") _,
            out("d24") _, out("d25") _, out("d26") _, out("d27") _, out("d28") _, out("d29") _, out("d30") _,
            out("d31") _,
            options(nomem, nostack));
    }
}

/// The last step before a thread that held secrets ends: clears the registers, and pauses for 2 ms, so that the kernel
/// replaces its saved copy of them with the cleared ones. A signal handler may call it.
pub fn forget_registers() {
    clear_registers();
    if cfg!(miri) {
        return; // it runs no assembly
    }
    sleep(2);
}

/// Pauses for so many milliseconds, fewer than 1000, also if signals come in between.
pub(crate) fn sleep(ms: u32) {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: (ms * 1_000_000) as _ };
    let at = (&raw mut t) as libc::c_long;
    // The system call itself, not the C library's wrapper, which may read the thread's control block: on a stack that
    // was just zeroed, it would fault (`crate::ending`).
    // Safety: a plain system call that reads `t`, and writes there what remains if it is interrupted.
    while unsafe { crate::sys(libc::SYS_nanosleep, at, at, 0) } == -libc::c_long::from(libc::EINTR) {}
}

/// Whether the processor has AVX and the system saves its registers: then `vzeroall` clears all 256 bits. Asked of the
/// processor directly, because the standard library's detection is not available here.
#[cfg(target_arch = "x86_64")]
fn avx() -> bool {
    // The system must save both the SSE and the AVX halves.
    core::arch::x86_64::__cpuid(1).ecx & 1 << 28 != 0 && saved() & 0b110 == 0b110
}

/// Whether it has the registers of AVX-512, 16 more of them and eight masks, and the system saves them.
#[cfg(target_arch = "x86_64")]
fn avx512() -> bool {
    // Leaf 7 exists if the highest one is not below it.
    core::arch::x86_64::__cpuid(0).eax >= 7
        && core::arch::x86_64::__cpuid_count(7, 0).ebx & 1 << 16 != 0
        && saved() & 0b1110_0110 == 0b1110_0110
}

/// Which registers the system saves for a thread (XCR0), or 0 if it does not say.
#[cfg(target_arch = "x86_64")]
fn saved() -> u32 {
    if core::arch::x86_64::__cpuid(1).ecx & 1 << 27 == 0 {
        return 0;
    }
    let xcr0: u32;
    // Safety: XGETBV exists once CPUID says that the system enabled it.
    unsafe {
        core::arch::asm!("xgetbv", in("ecx") 0, out("eax") xcr0, out("edx") _, options(nomem, nostack, preserves_flags))
    };
    xcr0
}

/// What `vzeroall` does not reach: registers 16 to 31, and the masks.
///
/// # Safety
/// Only if [`avx512`].
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f")]
unsafe fn clear_avx512() {
    // Safety: only writes registers that are declared as overwritten.
    unsafe {
        core::arch::asm!(
            "vpxord zmm16, zmm16, zmm16",
            "vpxord zmm17, zmm17, zmm17",
            "vpxord zmm18, zmm18, zmm18",
            "vpxord zmm19, zmm19, zmm19",
            "vpxord zmm20, zmm20, zmm20",
            "vpxord zmm21, zmm21, zmm21",
            "vpxord zmm22, zmm22, zmm22",
            "vpxord zmm23, zmm23, zmm23",
            "vpxord zmm24, zmm24, zmm24",
            "vpxord zmm25, zmm25, zmm25",
            "vpxord zmm26, zmm26, zmm26",
            "vpxord zmm27, zmm27, zmm27",
            "vpxord zmm28, zmm28, zmm28",
            "vpxord zmm29, zmm29, zmm29",
            "vpxord zmm30, zmm30, zmm30",
            "vpxord zmm31, zmm31, zmm31",
            "kxorw k1, k1, k1",
            "kxorw k2, k2, k2",
            "kxorw k3, k3, k3",
            "kxorw k4, k4, k4",
            "kxorw k5, k5, k5",
            "kxorw k6, k6, k6",
            "kxorw k7, k7, k7",
            "kxorw k0, k0, k0", // it cannot be declared, and the compiler gives it to nobody
            out("zmm16") _, out("zmm17") _, out("zmm18") _, out("zmm19") _, out("zmm20") _, out("zmm21") _,
            out("zmm22") _, out("zmm23") _, out("zmm24") _, out("zmm25") _, out("zmm26") _, out("zmm27") _,
            out("zmm28") _, out("zmm29") _, out("zmm30") _, out("zmm31") _,
            out("k1") _, out("k2") _, out("k3") _, out("k4") _, out("k5") _, out("k6") _, out("k7") _,
            options(nomem, nostack));
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    /// Our own detection must agree with the standard library's, which tests may use.
    #[test]
    fn detection_agrees_with_the_standard_library() {
        assert_eq!(super::avx(), std::arch::is_x86_feature_detected!("avx"));
        assert_eq!(super::avx512(), std::arch::is_x86_feature_detected!("avx512f"));
    }
}
