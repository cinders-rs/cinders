//! Runs a program on a rooted emulator, lets it end, and searches the whole emulator for its secrets.
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use residue::{Guest, Hits, Needles};

const MARKER: &str = "/data/local/tmp/residue-start";
const PLANTED: &str = "/data/local/tmp/residue-planted";
const MASK: u8 = 0x5a;
const LONGEST: Duration = Duration::from_secs(120);

const USAGE: &str = "\
usage: residue [--leaks] SERIAL PROGRAM [ARGUMENT…]

Runs PROGRAM on the rooted emulator SERIAL (such as emulator-5554) and then looks for its secrets in all of the emulator's
memory, its unpacked swap, its logs and every file written since. The program writes lines to its output:

  pid NUMBER        its own process
  secret NAME HEX   bytes to look for, each XORed with 5a, in halves of 16
  text NAME HEX     the same, for a text: also looked for as UTF-16
  ready             all of them are in its memory now

and then waits for a line on its input before it ends. Its secrets must be found while it waits, or the run does not count.
It must not keep an unmasked copy that it does not mean to: what it writes in hex goes through pipes and stays there.

Exit code 0: no trace. 1: something was left. 2: the run does not count. With --leaks, for a program that leaves something
on purpose, 0 and 1 change places: a tool that never finds anything is worth nothing.";

fn main() -> ExitCode {
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    let leaks = a.first().is_some_and(|x| x == "--leaks");
    if leaks {
        a.remove(0);
    }
    if a.len() < 2 || a[0].starts_with('-') {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    match run(&a[0], &a[1..].join(" ")) {
        Ok(left) => {
            println!(
                "  {}",
                match (left, leaks) {
                    (false, false) => "PASS: no trace",
                    (true, true) => "PASS: the planted leak was found",
                    (true, false) => "FAIL: something was left",
                    (false, true) => "FAIL: the planted leak was not found",
                }
            );
            ExitCode::from(u8::from(left != leaks))
        }
        Err(e) => {
            println!("  INVALID: {e}");
            ExitCode::from(2)
        }
    }
}

/// The emulator's process on this computer.
fn emulator(serial: &str) -> Result<i32, String> {
    let port =
        serial.strip_prefix("emulator-").ok_or("only emulators: a phone's memory cannot be read from outside")?;
    let out =
        Command::new("ss").args(["-Hltnp", &format!("sport = :{port}")]).output().map_err(|e| format!("ss: {e}"))?;
    let out = String::from_utf8_lossy(&out.stdout).into_owned();
    out.split("pid=")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|s| s.parse().ok())
        .ok_or(format!("no emulator on port {port}"))
}

/// One declared secret.
fn declared(line: &str) -> Option<(bool, &str, Vec<u8>)> {
    let mut w = line.split_whitespace();
    let text = match w.next()? {
        "secret" => false,
        "text" => true,
        _ => return None,
    };
    let (name, hex) = (w.next()?, w.next()?);
    if hex.len() % 2 != 0 || !hex.is_ascii() || w.next().is_some() {
        return None;
    }
    let bytes: Option<Vec<u8>> =
        (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok().map(|b| b ^ MASK)).collect();
    Some((text, name, bytes?))
}

/// True if anything was left.
fn run(serial: &str, program: &str) -> Result<bool, String> {
    let adb = |c: &str| {
        Command::new("adb")
            .args(["-s", serial, "shell", c])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .map_err(|e| format!("adb: {e}"))
    };
    let emulator = emulator(serial)?;
    if adb("su 0 id -u")? != "0" {
        return Err("the emulator is not rooted (use a \"Google APIs\" image, not \"Google Play\")".into());
    }
    adb(&format!("logcat -b all -c; su 0 rm -f {PLANTED}; su 0 touch {MARKER}; sleep 1"))?;
    println!("{program}");

    let mut child = Command::new("adb")
        .args(["-s", serial, "shell", "-T", program])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("adb: {e}"))?;
    let (mut input, output) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || BufReader::new(output).lines().map_while(Result::ok).for_each(|l| drop(tx.send(l))));
    let (mut n, mut pid, mut kinds, start) = (Needles::new::<&str>(&[]), None, vec![], Instant::now());
    loop {
        let line = rx
            .recv_timeout(LONGEST.saturating_sub(start.elapsed()))
            .map_err(|_| "the program never said that it was ready")?;
        let line = line.trim();
        if line == "ready" {
            break;
        } else if let Some(p) = line.strip_prefix("pid ") {
            pid = Some(p.parse::<u32>().map_err(|_| format!("not a process: {p}"))?);
        } else {
            let (text, name, bytes) = declared(line).ok_or(format!("not understood: {line}"))?;
            if bytes.len() < 12 {
                return Err(format!("{name} is too short: 12 bytes at least, or it is found by chance"));
            }
            let kind = n.kind(name);
            kinds.push(kind);
            if text {
                n.text(kind, kind, &bytes)
            } else {
                n.key(kind, &bytes)
            }
        }
    }
    let pid = pid.ok_or("the program did not say its process number")?;
    if kinds.is_empty() {
        return Err("the program declared no secrets".into());
    }

    let guest = Arc::new(Guest::new(emulator, &[]));
    let (live, _) = guest.search(&n, 4);
    println!("  while it runs: {}", n.show(&live));
    if !kinds.iter().all(|k| live.contains_key(k)) {
        return Err("not all of its secrets were found while it had them".into());
    }

    // Waits inside the emulator, so that it is frozen within moments of the end, before anything can cover what is left.
    let mut wait = Command::new("adb")
        .args(["-s", serial, "shell", &format!("echo ready; while [ -d /proc/{pid} ] && ! grep -q '^State:.Z' /proc/{pid}/status 2>/dev/null; do :; done; echo gone")])
        .stdout(Stdio::piped()).spawn().map_err(|e| format!("adb: {e}"))?;
    let mut lines = BufReader::new(wait.stdout.take().unwrap()).lines();
    if !lines.next().is_some_and(|l| l.is_ok_and(|l| l.contains("ready"))) {
        return Err("cannot watch the program".into());
    }
    let (tell, gone) = std::sync::mpsc::channel();
    let g = guest.clone();
    std::thread::spawn(move || {
        let ok = lines.next().is_some_and(|l| l.is_ok_and(|l| l.contains("gone")));
        g.freeze(true);
        let _ = tell.send(ok);
    });
    writeln!(input).and_then(|()| input.flush()).map_err(|_| "the program did not wait")?;
    let ended = gone.recv_timeout(LONGEST);
    let _ = wait.kill();
    let _ = wait.wait();
    if ended != Ok(true) {
        guest.freeze(false);
        let _ = child.kill();
        return Err("the program did not end".into());
    }
    let (just, places) = guest.search(&n, 4);
    guest.freeze(false);
    println!("  the moment it was gone, in all {} MB of memory: {}", guest.size() >> 20, n.show(&just));
    if just.values().sum::<usize>() < 6 {
        guest.explain(&n, &places);
    }
    // Compressed swap cannot be searched, so make the emulator unpack it.
    adb("su 0 sh -c 'for z in $(grep -o \"^/dev[^ ]*zram[0-9]*\" /proc/swaps); do swapoff $z && swapon $z; done'")?;
    let (swap, _) = guest.search(&n, 4);
    println!("  a little later, with compressed swap unpacked: {}", n.show(&swap));

    // A text of its own in the log and in a file, which the same search must find, or it finds nothing there.
    let mut m = n.clone();
    let (log, file) = (m.kind("planted in the log"), m.kind("planted in a file"));
    m.add(log, b"planted-in-a-log");
    m.add(file, b"planted-in-a-fil");
    adb(&format!("log -t residue planted-in-a-log; su 0 sh -c 'printf planted-in-a-fil > {PLANTED}'"))?;
    let disk = Command::new("adb")
        .args(["-s", serial, "exec-out", &format!("su 0 sh -c 'sync; logcat -b all -d; find /data /cache /metadata -newer {MARKER} -type f -print0 2>/dev/null | xargs -0 cat 2>/dev/null'")])
        .stdout(Stdio::piped()).spawn().map_err(|e| format!("adb: {e}"))?;
    let (mut disk, bytes): (Hits, usize) = m.stream(disk.stdout.unwrap());
    let planted = disk.remove(&log).is_some() & disk.remove(&file).is_some();
    println!("  in {} MB of logs and files written since: {}", bytes >> 20, n.show(&disk));
    let _ = child.wait();
    adb(&format!("su 0 rm -f {PLANTED} {MARKER}"))?;
    if !planted {
        return Err("what was planted in the log and in a file was not found".into());
    }
    Ok(!(just.is_empty() && swap.is_empty() && disk.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::declared;

    #[test]
    fn it_reads_what_a_program_declares() {
        assert_eq!(declared("secret key 5a5b"), Some((false, "key", vec![0, 1])));
        assert_eq!(declared("text said 3b"), Some((true, "said", b"a".to_vec())));
        for wrong in [
            "",
            "secret",
            "secret key",
            "secret key 5",
            "secret key zz",
            "secret key 5a 5a",
            "other key 5a",
            "secret key é5",
        ] {
            assert_eq!(declared(wrong), None, "{wrong}");
        }
    }
}
