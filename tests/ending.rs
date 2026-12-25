//! Every way out of a process: each case runs in a child, which is this program again. All must look the same from
//! outside, and leave the same nothing.
use std::io::Write;
use std::num::NonZeroU32;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering::SeqCst;
use std::time::{Duration, Instant};

use cinders::ending::{self, testing, Plan};
use cinders::Vault;

const SCREEN: usize = 16 * 1024;
const SIZE: usize = SCREEN + 256 * 1024;
const EXIT: i32 = 3;
const WATCHDOG: u32 = 1_000;

const CASES: &[&str] = &[
    "end",
    "panic",
    "panic-inside",
    "segv",
    "abort",
    "ill",
    "bus",
    "fpe",
    "trap",
    "sys",
    "pipe",
    "term",
    "hup",
    "int",
    "xcpu",
    "xfsz",
    "vtalrm",
    "blocked",
    "twice",
    "dropped",
    "watchdog",
    "fed",
    "overflow",
    "fault-in-a-step",
    "other-end",
    "other-segv",
    "process-term",
    "exit",
    "exit-elsewhere",
    #[cfg(not(target_os = "android"))]
    "quit",
    #[cfg(not(target_os = "android"))]
    "usr1",
    "usr2",
    "io",
    "prof",
    "storm",
    "half-installed",
];

struct Outcome {
    exit: Option<i32>,
    signal: Option<i32>,
    said: String,
    marked: bool,
    blank: bool,
    left: usize,
    closed_first: bool,
    after_last_fed: u64,
}

fn map(fd: i32) -> *mut u8 {
    let m =
        unsafe { libc::mmap(std::ptr::null_mut(), SIZE, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd, 0) };
    assert_ne!(m, libc::MAP_FAILED);
    m.cast()
}

fn run(case: &str) -> Outcome {
    // Not closed on exec: the child finds it by number.
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, c"ending".as_ptr(), 0) } as i32;
    assert!(fd >= 0);
    assert_eq!(unsafe { libc::ftruncate(fd, SIZE as _) }, 0);
    let shared = map(fd);
    unsafe { shared.write_bytes(0xab, SCREEN) };
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child", "--ignored", "--test-threads=1", "--quiet"])
        .env("CINDERS_CASE", case)
        .env("CINDERS_FD", fd.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    unsafe { libc::close(fd) };
    let (mut pipe, start) = (child.stdin.take().unwrap(), Instant::now());
    // The pipe is the child's input: writing to it fails once the child has closed it.
    while pipe.write(&[0]).is_ok() {
        assert!(start.elapsed() < Duration::from_secs(60), "{case}: never ended");
        std::thread::sleep(Duration::from_millis(5));
    }
    let closed = testing::now();
    let closed_first = child.try_wait().unwrap().is_none();
    let seen = unsafe { std::slice::from_raw_parts(shared, SIZE) }.to_vec();
    let out = child.wait_with_output().unwrap();
    unsafe { libc::munmap(shared.cast(), SIZE) };
    let e = &seen[SCREEN..];
    Outcome {
        exit: out.status.code(),
        signal: out.status.signal(),
        said: String::from_utf8_lossy(&out.stderr).into(),
        marked: &e[..8] == b"ENDED-OK",
        blank: seen[..SCREEN].iter().all(|b| *b == 0),
        left: e[16..].iter().filter(|b| **b != 0).count(),
        closed_first,
        after_last_fed: closed.saturating_sub(u64::from_le_bytes(e[8..16].try_into().unwrap())),
    }
}

#[test]
fn every_way_out_is_the_same_way_out() {
    let all: Vec<_> = std::thread::scope(|s| {
        CASES
            .iter()
            .map(|c| (*c, s.spawn(|| run(c))))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|(c, h)| (c, h.join().unwrap()))
            .collect()
    });
    for (case, o) in &all {
        assert_eq!((o.exit, o.signal), (Some(EXIT), None), "{case}: exit status; it said {}", o.said);
        assert!(o.marked, "{case}: it did not run to the end");
        assert!(o.blank, "{case}: the screen was not blanked");
        assert_eq!(o.left, 0, "{case}: state or stack not zero before the pipe closed");
        assert!(o.closed_first, "{case}: the pipe was not closed before exiting");
        assert!(o.said.is_empty() || case.starts_with("panic"), "{case}: said {}", o.said);
    }
    let after = |c: &str| all.iter().find(|x| x.0 == c).unwrap().1.after_last_fed;
    let w = after("watchdog");
    assert!((u64::from(WATCHDOG)..u64::from(WATCHDOG) + 700).contains(&w), "the watchdog took {w} ms");
    assert!(after("fed") < 500, "{}", after("fed"));
}

#[inline(never)]
#[allow(unconditional_recursion)] // it ends at the fence
fn deeper(n: u64) -> u64 {
    let room = std::hint::black_box([n; 64]);
    deeper(room[n as usize % 64] + 1) + room[0]
}

/// One case, in a child process. Not run on its own.
#[test]
#[ignore]
fn child() {
    let Ok(case) = std::env::var("CINDERS_CASE") else { return };
    let shared = map(std::env::var("CINDERS_FD").unwrap().parse().unwrap());
    let mut v = Vault::with(32 * 1024, [0x5a5a_5a5a_5a5a_5a5a_u64; 512]).unwrap();
    // The control: without the ending, there is something to find.
    testing::KEEP.store(true, SeqCst);
    v.run(|s| std::hint::black_box(*s));
    unsafe {
        testing::show(shared.add(SCREEN), SIZE - SCREEN);
        if case == "fault-in-a-step" {
            // It cannot be written: that faults, and the rest must still happen.
            let ro =
                libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
            ending::first(ro.cast(), 4096).unwrap();
        }
        ending::first(shared, SCREEN).unwrap();
    }
    let plan = Plan { close: Some(0), exit: EXIT, watchdog: NonZeroU32::new(WATCHDOG) };
    if case == "half-installed" {
        // No room for the handler's stack.
        let none = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
        unsafe { libc::setrlimit(libc::RLIMIT_AS, &none) };
    }
    ending::install(&v, plan);
    let raise = |s| unsafe { libc::raise(s) };
    let state = v.state().0;
    let at = state as usize;
    match case.as_str() {
        "end" | "fault-in-a-step" => ending::end(),
        "panic" => {
            std::panic::set_hook(Box::new(|_| ending::end()));
            panic!()
        }
        "panic-inside" => v.run(|_| panic!()),
        "segv" => unsafe { state.sub(1).write_volatile(1) }, // the fence below the state
        "overflow" => v.run(|_| {
            std::hint::black_box(deeper(0));
        }),
        "abort" => unsafe { libc::abort() },
        "ill" => unsafe {
            #[cfg(target_arch = "x86_64")]
            std::arch::asm!("ud2");
            #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
            std::arch::asm!("udf #0");
        },
        "blocked" => unsafe {
            let mut set = std::mem::zeroed();
            libc::sigfillset(&mut set);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            ending::end()
        },
        "exit" => std::process::exit(0),
        "exit-elsewhere" => {
            std::thread::spawn(|| std::process::exit(0)).join().unwrap();
        }
        // More signals while it is already ending: none may cut a step short.
        "storm" => {
            let me = unsafe { libc::pthread_self() } as usize;
            for s in [libc::SIGTERM, libc::SIGHUP, libc::SIGALRM, libc::SIGSEGV, libc::SIGINT, libc::SIGBUS] {
                std::thread::spawn(move || loop {
                    unsafe { libc::pthread_kill(me as libc::pthread_t, s) };
                });
            }
            std::thread::sleep(Duration::from_secs(5));
        }
        "twice" => ending::install(&v, plan),
        "dropped" => drop(v),
        "watchdog" => std::thread::sleep(Duration::from_secs(20)),
        "fed" => {
            let until = Instant::now() + Duration::from_millis(3 * u64::from(WATCHDOG));
            while Instant::now() < until {
                ending::alive();
                std::thread::sleep(Duration::from_millis(50));
            }
            ending::end()
        }
        // Somebody else ends it, while this thread goes on writing secrets on both.
        "other-end" | "other-segv" | "process-term" => {
            let how = case.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                match how.as_str() {
                    "other-end" => ending::end(),
                    "other-segv" => unsafe {
                        (at as *const u8).sub(1).read_volatile();
                    },
                    _ => unsafe {
                        libc::kill(libc::getpid(), libc::SIGTERM);
                    },
                }
            });
            v.run(|s| loop {
                s.fill(std::hint::black_box(0x5a5a_5a5a_5a5a_5a5a));
            })
        }
        name => {
            let of = [
                ("quit", libc::SIGQUIT),
                ("usr1", libc::SIGUSR1),
                ("usr2", libc::SIGUSR2),
                ("io", libc::SIGIO),
                ("prof", libc::SIGPROF),
                ("bus", libc::SIGBUS),
                ("fpe", libc::SIGFPE),
                ("trap", libc::SIGTRAP),
                ("sys", libc::SIGSYS),
                ("pipe", libc::SIGPIPE),
                ("term", libc::SIGTERM),
                ("hup", libc::SIGHUP),
                ("int", libc::SIGINT),
                ("xcpu", libc::SIGXCPU),
                ("xfsz", libc::SIGXFSZ),
                ("vtalrm", libc::SIGVTALRM),
            ];
            raise(of.iter().find(|x| x.0 == name).unwrap().1);
        }
    }
    // Still here: that is a failure the parent sees.
    std::process::exit(99);
}
