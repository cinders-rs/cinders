//! A program with a secret, for `residue` to look for: see `residue/keeper.sh`. It encrypts nothing, but copies its key
//! about as a cipher does. Its argument says how it ends, or what it leaves on purpose.
//!
//!   end  crash  abort  terminated  idle    each ends through `cinders::ending`: nothing may be left
//!   drop                                   no `ending`: the vault is dropped, and the program goes on for a while
//!   moved                                  the kernel tidies up its memory meanwhile. Needs root, as does the next one
//!   leak-moved                             the same, with memory that is locked but not held: must be found
//!   leak-stack  leak-dead  leak-log  leak-file   each leaves something on purpose, and must be found
//!   kill                                   nobody can wipe then: the known limit
use std::hint::black_box;
use std::io::{BufRead, Read, Write};
use std::num::NonZeroU32;

use cinders::ending::{self, Plan};
use cinders::{Region, Vault};

const MASK: u8 = 0x5a;

fn random(k: &mut [u8; 32]) {
    std::fs::File::open("/dev/urandom").unwrap().read_exact(k).unwrap();
    k.iter_mut().for_each(|b| *b = b'a' + *b % 26); // so that it can be put in a log
}

#[inline(never)]
fn work(k: &[u8; 32], depth: u32) -> u32 {
    let copy = black_box(*k);
    let rest = if depth == 0 { 0 } else { work(&copy, depth - 1) };
    rest.wrapping_add(u32::from(black_box(&copy)[depth as usize % 32]))
}

/// Says what to look for without saying it.
fn declare(masked: [u8; 32]) {
    let hex: String = masked.iter().map(|b| format!("{b:02x}")).collect();
    println!("pid {}\nsecret key {hex}\nready", std::process::id());
    std::io::stdout().flush().unwrap();
}

fn wait() {
    std::io::stdin().lock().read_line(&mut String::new()).unwrap();
}

/// Keeps the key in many places, 64 KB apart, lets the kernel move them if it can, and wipes them all.
fn moved(held: bool) {
    const SIZE: usize = 64 << 10;
    let all = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &all) }, 0, "not root");
    let locked = || unsafe {
        let (rw, private) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
        let at = libc::mmap(std::ptr::null_mut(), SIZE, rw, private, -1, 0);
        assert!(at != libc::MAP_FAILED && libc::mlock(at, SIZE) == 0);
        at.cast::<u8>()
    };
    // Between them, memory that is given back: holes to tidy up.
    let (mut holes, mut regions, mut places) = (vec![], vec![], vec![]);
    for _ in 0..200 {
        holes.push(vec![1u8; 1 << 20]);
        if held {
            let r = Region::new(SIZE).unwrap();
            places.push(r.bytes().0);
            regions.push(r);
        } else {
            places.push(locked());
        }
    }
    let mut k = [0; 32];
    random(&mut k);
    for at in &places {
        unsafe { at.cast::<[u8; 32]>().write_volatile(k) };
    }
    drop(holes);
    declare(k.map(|b| b ^ MASK));
    for _ in 0..3 {
        std::fs::write("/proc/sys/vm/compact_memory", "1").expect("not root");
    }
    wait();
    for at in places {
        unsafe { cinders::wipe(at, SIZE) };
    }
    unsafe { cinders::wipe(k.as_mut_ptr(), 32) };
}

fn main() {
    let how = std::env::args().nth(1).unwrap_or_else(|| "end".into());
    if how == "moved" || how == "leak-moved" {
        // On a stack that is wiped afterwards, so that all there is to find is what the kernel left.
        Vault::new(256 * 1024, || ()).unwrap().run(|()| moved(how == "moved"));
        return;
    }
    if how == "leak-stack" || how == "leak-dead" {
        // The usual way: a variable that is wiped, and copies that are not.
        let mut k = [0; 32];
        random(&mut k);
        black_box(work(&k, 50));
        declare(k.map(|b| b ^ MASK));
        wait();
        for b in &mut k {
            unsafe { std::ptr::from_mut(b).write_volatile(0) };
        }
        if how == "leak-stack" {
            unsafe { libc::_exit(0) }
        }
        return;
    }
    let mut v = Vault::new(32 * 1024, || {
        let mut k = [0; 32];
        random(&mut k);
        k
    })
    .unwrap();
    if how != "drop" {
        ending::install(
            &v,
            Plan { close: None, exit: 0, watchdog: (how == "idle").then_some(NonZeroU32::new(60_000).unwrap()) },
        );
    }
    black_box(v.run(|k| work(k, 50)));
    declare(v.run(|k| k.map(|b| b ^ MASK)));
    wait();
    black_box(v.run(|k| work(k, 50)));
    match how.as_str() {
        "end" => ending::end(),
        "crash" => unsafe { v.state().0.sub(1).write_volatile(1) },
        "abort" => v.run(|k| {
            black_box(work(k, 50));
            unsafe { libc::abort() }
        }),
        "terminated" => unsafe {
            libc::kill(libc::getpid(), libc::SIGTERM);
        },
        "idle" => loop {
            std::thread::sleep(std::time::Duration::from_secs(5)); // until the watchdog comes
        },
        "drop" => {
            drop(v);
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        "kill" => unsafe {
            libc::kill(libc::getpid(), libc::SIGKILL);
        },
        "leak-log" | "leak-file" => {
            let open = v.run(|k| *k);
            if how == "leak-file" {
                std::fs::write("/data/local/tmp/cinders-leak", open).unwrap();
            } else {
                let text = std::str::from_utf8(&open).unwrap();
                std::process::Command::new("log").args(["-t", "keeper", text]).status().unwrap();
            }
            ending::end()
        }
        _ => panic!("no such ending"),
    }
}
