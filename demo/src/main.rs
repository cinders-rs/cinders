//! Encrypts one message, wipes the key, and then looks for the key in all of this program's own memory. Twice: as one would
//! write it anyway, and with cinders. Nothing here leaks on purpose, and the crates do what they promise: they wipe the
//! copies they own. What is found is a copy that no variable names, on the stack, below functions that have returned.
//!
//!     cd demo && cargo run --release
use std::fs::File;
use std::io::{IsTerminal, Read};
use std::os::unix::fs::FileExt;
use std::process::ExitCode;
use std::sync::mpsc::channel;
use std::thread;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use cinders::Vault;
use zeroize::Zeroize;

/// What ChaCha20 puts before its key (RFC 8439, section 2.3).
const CONSTANT: &[u8] = b"expand 32-byte k";
const MESSAGE: &[u8] = b"attack at dawn";
/// The search must not find its own copy of the key, so it only ever has the key with these bits turned round.
const MASK: u64 = 0xa5c3_96f0_5a3c_690f;

/// Four pieces of the key, masked: any one of them that is left is a quarter of the key.
type Masked = [u64; 4];

fn masked(key: &[u8; 32]) -> Masked {
    std::array::from_fn(|i| u64::from_ne_bytes(key[i * 8..][..8].try_into().unwrap()) ^ MASK)
}

fn random(key: &mut [u8; 32]) {
    File::open("/dev/urandom").unwrap().read_exact(key).unwrap();
}

/// The work itself, the same in both. The cipher wipes its own copy of the key when it is dropped.
#[inline(never)]
fn encrypt(key: &[u8; 32]) -> Vec<u8> {
    ChaCha20Poly1305::new(key.into()).encrypt(&[0; 12].into(), MESSAGE).unwrap()
}

/// As one would write it: the key is wiped after use.
fn ordinary() -> Masked {
    let mut key = [0; 32];
    random(&mut key);
    let look_for = masked(&key);
    encrypt(&key);
    key.zeroize();
    look_for
}

/// The same lines, run in a vault. It is still there when we look, so that its memory is searched too.
fn vault() -> (Masked, Vault<[u8; 32]>) {
    let mut vault = Vault::with(64 * 1024, [0; 32]).unwrap();
    let look_for = vault.run(|key| {
        random(key);
        let look_for = masked(key);
        encrypt(key);
        key.zeroize();
        look_for
    });
    (look_for, vault)
}

/// A piece of the key: where, and which of the four.
type Hit = (usize, usize);

/// Looks through everything this program can write to. How much that was, and what was found.
fn search(look_for: &Masked) -> (usize, Vec<Hit>) {
    let (mut searched, mut hits) = (0, vec![]);
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    for line in maps.lines().filter(|l| l.split(' ').nth(1).is_some_and(|rights| rights.starts_with("rw"))) {
        let (low, high) = line.split(' ').next().unwrap().split_once('-').unwrap();
        let (low, high) = (usize::from_str_radix(low, 16).unwrap(), usize::from_str_radix(high, 16).unwrap());
        for at in (low..high).step_by(PAGE) {
            // Seven bytes of the next page as well, for a piece that lies across the border.
            let Some(mut page) = read(at, if at + PAGE < high { PAGE + 7 } else { PAGE }) else { continue };
            searched += PAGE;
            for (i, w) in page.windows(8).enumerate() {
                let w = u64::from_ne_bytes(w.try_into().unwrap()) ^ MASK;
                hits.extend(look_for.iter().position(|p| *p == w).map(|n| (at + i, n)));
            }
            page.zeroize();
        }
    }
    (searched, hits)
}

const PAGE: usize = 4096;

/// Through the kernel, which says no where there is nothing to read.
fn read(at: usize, len: usize) -> Option<Vec<u8>> {
    let mut bytes = vec![0; len];
    File::open("/proc/self/mem").unwrap().read_exact_at(&mut bytes, at as u64).ok()?;
    Some(bytes)
}

/// How many of the key's 32 bytes are there, wherever they are.
fn bytes_left(hits: &[Hit]) -> usize {
    (0..4).filter(|n| hits.iter().any(|h| h.1 == *n)).count() * 8
}

struct Paint(bool);

impl Paint {
    fn ember(&self, s: &str) -> String {
        if self.0 {
            format!("\x1b[1;38;5;208m{s}\x1b[0m")
        } else {
            s.into()
        }
    }
    fn ash(&self, s: &str) -> String {
        if self.0 {
            format!("\x1b[38;5;242m{s}\x1b[0m")
        } else {
            s.into()
        }
    }

    /// 64 bytes of memory around the first piece.
    fn dump(&self, hits: &[Hit]) {
        let from = (hits[0].0 & !15) - 16;
        let bytes = read(from, 64).unwrap();
        for (l, line) in bytes.chunks(16).enumerate() {
            let at = from + l * 16;
            let hex = line.iter().enumerate().map(|(i, b)| {
                let of_the_key = hits.iter().any(|h| (h.0..h.0 + 8).contains(&(at + i)));
                if of_the_key {
                    self.ember(&format!("{b:02x}"))
                } else {
                    self.ash(&format!("{b:02x}"))
                }
            });
            let text = line.iter().map(|b| if (0x20..0x7f).contains(b) { char::from(*b) } else { '.' });
            let text = self.ash(&text.collect::<String>());
            println!("    {}  {}  {text}", self.ash(&format!("{at:x}")), hex.collect::<Vec<_>>().join(" "));
        }
    }

    /// All of the vault's stack, a sign for every KB: is anything in it?
    fn stack(&self, (low, len): (usize, usize)) {
        let bytes = read(low, len).unwrap();
        let signs =
            bytes.chunks(1024).map(|kb| if kb.iter().all(|b| *b == 0) { self.ash("·") } else { self.ember("█") });
        println!("    {}", signs.collect::<String>());
    }
}

fn main() -> ExitCode {
    let paint = Paint(std::io::stdout().is_terminal() || std::env::var_os("CLICOLOR_FORCE").is_some());
    println!("\n  Encrypt a message, wipe the key, then search all of our own memory for it.\n");

    // Each on a thread of its own, which then stands still, so that looking does not disturb what is left.
    let (tell, told) = channel();
    let (go, wait) = channel::<()>();
    let t = thread::spawn(move || {
        tell.send(ordinary()).unwrap();
        let _ = wait.recv();
    });
    let (searched, hits) = search(&told.recv().unwrap());
    println!("  chacha20poly1305 + zeroize             {} KB searched", searched / 1024);
    match bytes_left(&hits) {
        0 => println!(
            "    {}\n",
            paint.ash("Nothing found. Not every build leaves something, and none promises not to.")
        ),
        n => {
            println!("    {}\n", paint.ember(&format!("{n} of the key's 32 bytes are still here:")));
            paint.dump(&hits);
            if read(hits[0].0 - 16, 16).unwrap() == CONSTANT {
                println!("\n    \"expand 32-byte k\" is what ChaCha20 puts before every 32-byte key.");
                println!("    Search memory for those words, and the next 32 bytes are the key.");
            }
            println!();
        }
    }
    drop(go);
    t.join().unwrap();

    let (tell, told) = channel();
    let (go, wait) = channel::<()>();
    let t = thread::spawn(move || {
        let (look_for, vault) = vault();
        let (low, len) = vault.stack();
        tell.send((look_for, (low as usize, len))).unwrap();
        let _ = wait.recv();
    });
    let (look_for, stack) = told.recv().unwrap();
    let (searched, hits) = search(&look_for);
    let left = bytes_left(&hits);
    println!("  the same, run in a cinders::Vault      {} KB searched", searched / 1024);
    println!("    {left} of the key's 32 bytes. The {} KB of stack it worked on:\n", stack.1 / 1024);
    paint.stack(stack);
    println!();
    drop(go);
    t.join().unwrap();
    ExitCode::from(u8::from(left > 0))
}
