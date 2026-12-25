//! That nothing is left, and that these tests would find it if something were.
use std::hint::black_box;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Mutex, MutexGuard};

use cinders::ending::testing::KEEP;
use cinders::{Refused, Region, Vault, FENCE};

const STACK: usize = 32 * 1024;

/// One at a time: Android lets a process lock 64 KB in all, and `KEEP` is for the whole process.
fn alone() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

/// Bytes that are in no program and in no other place: only this function knows how they are made.
#[inline(never)]
fn secret(n: u8) -> [u8; 32] {
    let mut x = black_box(0x9e37_79b9_7f4a_7c15u64) ^ u64::from(n);
    std::array::from_fn(|_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 24) as u8
    })
}

fn read((at, len): (*mut u8, usize)) -> Vec<u8> {
    (0..len).map(|i| unsafe { at.add(i).read_volatile() }).collect()
}

fn pieces(hay: &[u8], needle: &[u8]) -> usize {
    needle.chunks(8).filter(|p| hay.windows(8).any(|w| w == *p)).count()
}

/// Leaves copies at many depths, as real work does.
#[inline(never)]
fn spread(k: &[u8; 32], depth: u32) -> u32 {
    let copy = black_box(*k);
    let rest = if depth == 0 { 0 } else { spread(&copy, depth - 1) };
    rest + u32::from(black_box(&copy)[depth as usize % 32])
}

#[test]
fn nothing_is_left_on_the_stack() {
    let _turn = alone();
    let left = |keep| {
        KEEP.store(keep, SeqCst);
        let mut v = Vault::new(STACK, || secret(1)).unwrap();
        black_box(v.run(|k| spread(k, 100)));
        KEEP.store(false, SeqCst);
        read(v.stack())
    };
    assert!(left(false).iter().all(|b| *b == 0), "something is left");
    // The control: without the wiping, it is there and this search finds it.
    let found = pieces(&left(true), &secret(1));
    assert_eq!(found, 4, "the control found nothing: this test would not notice");
}

/// It never touches the ordinary stack either.
#[test]
fn nothing_reaches_the_threads_own_stack() {
    let _turn = alone();
    const LOOK: usize = 48 * 1024;
    // Fills what lies below with something else first, then works, then looks there.
    #[inline(never)]
    fn fill() {
        black_box([0x11u8; LOOK]);
    }
    #[inline(never)]
    fn look() -> Vec<u8> {
        let below = std::mem::MaybeUninit::<[u8; LOOK]>::uninit();
        let p = black_box(below.as_ptr()).cast::<u8>();
        (0..LOOK).map(|i| unsafe { p.add(i).read_volatile() }).collect()
    }
    let mut v = Vault::new(STACK, || secret(2)).unwrap();
    fill();
    black_box(v.run(|k| spread(k, 100)));
    let own = look();
    fill();
    black_box(spread(&secret(2), 100));
    let control = look();
    assert!(pieces(&control, &secret(2)) > 0, "the control found nothing: this test would not notice");
    assert_eq!(pieces(&own, &secret(2)), 0);
}

#[cfg(target_arch = "x86_64")]
mod registers {
    use super::*;
    use std::arch::asm;

    const V: u64 = 0x5ec4_e7ed_0dd5_ba11;

    #[inline(always)]
    fn load() {
        unsafe {
            asm!("movq xmm3, {v}", "movq xmm14, {v}", "mov r10, {v}", "mov r11, {v}", "mov rsi, {v}", v = in(reg) black_box(V),
                out("xmm3") _, out("xmm14") _, out("r10") _, out("r11") _, out("rsi") _);
        }
    }

    #[inline(always)]
    fn look() -> usize {
        let (a, b, c, d, e): (u64, u64, u64, u64, u64);
        unsafe {
            asm!("movq {a}, xmm3", "movq {b}, xmm14", "mov {c}, r10", "mov {d}, r11", "mov {e}, rsi",
                a = out(reg) a, b = out(reg) b, c = out(reg) c, d = out(reg) d, e = out(reg) e,
                out("r10") _, out("r11") _, out("rsi") _);
        }
        [a, b, c, d, e].iter().filter(|x| **x == V).count()
    }

    #[test]
    fn nothing_is_left_in_the_registers() {
        let _turn = alone();
        let mut v = Vault::new(STACK, || ()).unwrap();
        load();
        assert!(look() >= 3, "the control found nothing: this test would not notice");
        v.run(|_| load());
        assert_eq!(look(), 0);
        load();
        cinders::clear_registers();
        assert!(look() <= 3, "a vector register was not cleared");
    }
}

/// What the system says of the mapping that holds `at`.
fn smaps(at: *const u8) -> String {
    let all = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let mut inside = false;
    all.lines()
        .filter(|l| {
            if let Some((lo, hi)) = l.split_once(' ').and_then(|(r, _)| r.split_once('-')) {
                if let (Ok(lo), Ok(hi)) = (usize::from_str_radix(lo, 16), usize::from_str_radix(hi, 16)) {
                    inside = (lo..hi).contains(&(at as usize));
                }
            }
            inside
        })
        .fold(String::new(), |s, l| s + l + "\n")
}

#[test]
#[cfg_attr(cinders_sanitized, ignore = "AddressSanitizer makes mlock do nothing")]
fn it_is_locked_fenced_and_kept_out_of_dumps_and_children() {
    let _turn = alone();
    let v = Vault::new(STACK, || secret(3)).unwrap();
    assert_eq!(v.locked(), v.state().1 + v.stack().1);
    assert!(v.locked() <= 64 * 1024, "more than Android allows");
    for (at, len) in [v.state(), v.stack()] {
        let m = smaps(at);
        let flags = m.lines().find(|l| l.starts_with("VmFlags:")).unwrap();
        for f in ["lo", "dd", "wf"] {
            assert!(flags.split(' ').any(|x| x == f), "{f} in {flags}");
        }
        let locked: usize =
            m.lines().find_map(|l| l.strip_prefix("Locked:")).unwrap().trim().trim_end_matches(" kB").parse().unwrap();
        assert_eq!(locked * 1024, len);
        for off in (0..FENCE).step_by(4096) {
            for x in [at.wrapping_sub(off + 1), at.wrapping_add(len + off)] {
                assert_eq!(smaps(x).lines().next().unwrap().split(' ').nth(1), Some("---p"), "{off} bytes away");
            }
        }
    }
}

#[test]
fn a_child_process_sees_zeros() {
    let _turn = alone();
    let v = Vault::new(STACK, || secret(4)).unwrap();
    let (at, len) = v.state();
    assert_eq!(pieces(&read((at, len)), &secret(4)), 4);
    // Only system calls and reads in the child: other threads of ours may have held locks.
    let mut status = 0;
    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            let clean = (0..len).all(|i| at.add(i).read_volatile() == 0);
            libc::_exit(if clean { 7 } else { 8 });
        }
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
    }
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 7, "the child could read it");
}

#[test]
fn values_come_out_and_go_in() {
    let _turn = alone();
    let mut v = Vault::new(STACK, || [1u64; 100]).unwrap();
    let big = v.run(|s| {
        s[99] = 5;
        [s[0] + s[99]; 200]
    });
    assert_eq!(big, [6; 200]);
    let more = String::from("captured"); // and dropped on the other stack
    assert_eq!(v.run(move |s| more.len() as u64 + s[99]), 13);
    // A thread of its own may take it along.
    assert_eq!(std::thread::spawn(move || v.run(|s| s.iter().sum::<u64>())).join().unwrap(), 104);
    // Another vault, from inside one.
    let mut outer = Vault::new(16 * 1024, || 1u8).unwrap();
    assert_eq!(outer.run(|a| Vault::new(16 * 1024, || 2u8).unwrap().run(|b| *a + *b)), 3);
}

/// What keeps the pages in place must not be a way to read them: anybody who may look at this process's open files could.
#[test]
fn it_cannot_be_opened_through_proc() {
    let _turn = alone();
    let v = Vault::new(STACK, || secret(7)).unwrap();
    let mut held = 0;
    for f in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
        let Ok(to) = std::fs::read_link(f.path()) else { continue };
        if to.to_string_lossy().starts_with("socket:") {
            held += 1;
            assert!(std::fs::File::open(f.path()).is_err(), "{to:?} can be opened");
        }
    }
    assert!(held >= 2, "it is held by something else: look at that");
    drop(v);
}

/// As large a state as its stack: more than that stack could make.
#[test]
fn a_large_empty_value_can_be_filled_later() {
    let _turn = alone();
    let mut v = Vault::with(STACK, [0u8; STACK]).unwrap();
    v.run(|s| s[STACK - 32..].copy_from_slice(&secret(6)));
    assert_eq!(pieces(&read(v.state()), &secret(6)), 4);
    assert!(read(v.stack()).iter().all(|b| *b == 0));
}

#[test]
fn it_is_dropped_once_on_the_locked_stack() {
    let _turn = alone();
    static AT: Mutex<Vec<usize>> = Mutex::new(vec![]);
    struct Noisy(#[allow(dead_code)] [u8; 32]);
    impl Drop for Noisy {
        fn drop(&mut self) {
            let here = 0u8;
            AT.lock().unwrap().push(black_box(&raw const here) as usize);
        }
    }
    let v = Vault::new(STACK, || Noisy(secret(5))).unwrap();
    let (low, len) = v.stack();
    drop(v);
    let at = AT.lock().unwrap();
    assert_eq!(at.len(), 1);
    assert!((low as usize..low as usize + len).contains(&at[0]), "dropped on another stack");
}

#[test]
fn it_says_what_it_was_refused() {
    let _turn = alone();
    #[repr(align(8192))]
    struct Wide;
    assert_eq!(Vault::new(STACK, || Wide).err(), Some(Refused::Alignment));
    assert_eq!(Vault::new(STACK, || [0u8; STACK / 2]).err(), Some(Refused::Stack));
    assert_eq!(Region::new(usize::MAX - 10).err(), Some(Refused::Map));
    assert_eq!(Region::new(usize::MAX / 2).err(), Some(Refused::Hold));
    assert!(Refused::Lock(4096).to_string().contains("4096"));
    // No locked memory for a child, and no pipes for another.
    let refused = |memory: bool| unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            if memory {
                libc::setrlimit(libc::RLIMIT_MEMLOCK, &none)
            } else {
                libc::setrlimit(libc::RLIMIT_NOFILE, &none)
            };
            libc::_exit(match Region::new(4096) {
                Err(Refused::Lock(4096)) => 1,
                Err(Refused::Hold) => 2,
                Err(_) => 3,
                Ok(_) => 4,
            });
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        libc::WEXITSTATUS(status)
    };
    if unsafe { libc::geteuid() } != 0 && !cfg!(cinders_sanitized) {
        assert_eq!(refused(true), 1);
    }
    assert_eq!(refused(false), 2);
}

#[test]
fn nothing_stays_open() {
    let _turn = alone();
    let open = || std::fs::read_dir("/proc/self/fd").unwrap().count();
    let before = open();
    (0..50).for_each(|_| drop(Vault::new(STACK, || 0u8).unwrap()));
    assert_eq!(open(), before, "pipes left open");
}
