//! Looking for many secrets at once, in all of an emulator's memory and in what is read from its disk.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::FileExt;

/// How many pieces of each kind were found.
pub type Hits = BTreeMap<usize, usize>;

/// Finds many short byte strings at once.
///
/// Each is of a kind, by its place in the list of names given to [`Needles::new`].
#[derive(Clone)]
pub struct Needles {
    names: Vec<String>,
    by_start: HashMap<u32, Vec<(Vec<u8>, usize)>>,
    all: HashSet<Vec<u8>>,
    filter: Vec<u64>,
}
impl Needles {
    /// Looks for nothing yet. `kinds`: the names of what will be found.
    pub fn new<S: AsRef<str>>(kinds: &[S]) -> Needles {
        let names = kinds.iter().map(|k| k.as_ref().into()).collect();
        // 32 KB: stays in the fastest cache.
        Needles { names, by_start: HashMap::new(), all: HashSet::new(), filter: vec![0; 1 << 12] }
    }
    /// The number of this kind, which is new if it was not there.
    pub fn kind(&mut self, name: &str) -> usize {
        self.names.iter().position(|n| n == name).unwrap_or_else(|| {
            self.names.push(name.into());
            self.names.len() - 1
        })
    }
    /// How many different pieces it looks for.
    pub fn count(&self) -> usize {
        self.all.len()
    }
    /// What was found, in words.
    pub fn show(&self, h: &Hits) -> String {
        if h.is_empty() {
            return "nothing".into();
        }
        h.iter().map(|(k, n)| format!("{} x{n}", self.names[*k])).collect::<Vec<_>>().join(", ")
    }
    /// These bytes. Fewer than 12 are ignored: they would be found by chance.
    pub fn add(&mut self, kind: usize, b: &[u8]) {
        if b.len() < 12 || !self.all.insert(b.to_vec()) {
            return;
        }
        let k = u32::from_le_bytes(b[..4].try_into().unwrap());
        self.by_start.entry(k).or_default().push((b.to_vec(), kind));
        let h = Self::hash(k);
        self.filter[h >> 6] |= 1 << (h & 63);
    }
    /// In halves, so that a partly overwritten one is found too.
    pub fn key(&mut self, kind: usize, k: &[u8]) {
        for h in k.chunks(16) {
            self.add(kind, h);
        }
    }
    /// A text in UTF-8, and as `utf16`, which may be the same kind, in the form Java and Windows use.
    pub fn text(&mut self, kind: usize, utf16: usize, t: &[u8]) {
        for h in t.chunks(16) {
            self.add(kind, h);
            self.add(utf16, &h.iter().flat_map(|b| [*b, 0]).collect::<Vec<_>>());
        }
    }
    fn hash(k: u32) -> usize {
        (k.wrapping_mul(0x9E37_79B1) >> 14) as usize
    }
    /// Counts what is in `hay`.
    pub fn search(&self, hay: &[u8], hits: &mut Hits) {
        let (mut i, last) = (0, hay.len().saturating_sub(3));
        while i < last {
            // Much of memory is zeros.
            if hay[i] == 0 && hay[i..].first_chunk() == Some(&[0u8; 64]) {
                i += 61;
                continue;
            }
            let k = u32::from_le_bytes([hay[i], hay[i + 1], hay[i + 2], hay[i + 3]]);
            let h = Self::hash(k);
            if self.filter[h >> 6] >> (h & 63) & 1 == 1 {
                for (n, kind) in self.by_start.get(&k).into_iter().flatten() {
                    if hay[i..].starts_with(n) {
                        *hits.entry(*kind).or_default() += 1;
                    }
                }
            }
            i += 1;
        }
    }
    /// Counts what is in all that `r` gives, and says how many bytes that was.
    pub fn stream(&self, mut r: impl Read) -> (Hits, usize) {
        let (mut hits, mut total, mut buf, mut keep) = (BTreeMap::new(), 0, vec![0; 4 << 20], 0);
        loop {
            let n = r.read(&mut buf[keep..]).unwrap_or(0);
            if n == 0 {
                return (hits, total);
            }
            total += n;
            let end = keep + n;
            self.search(&buf[..end], &mut hits); // matches inside the overlap may count twice: only zero matters
            let from = end.saturating_sub(64);
            buf.copy_within(from..end, 0);
            keep = end - from;
        }
    }
}

/// The emulator's memory, straight from its process on this computer. Its largest piece is all of Android's memory. The
/// rest is the emulator's own, where it keeps the display's buffers. Only some kinds count there, such as pictures: what this
/// computer and a test tell each other through `adb` passes through the emulator too.
pub struct Guest {
    mem: std::fs::File,
    pid: i32,
    android: (u64, u64),
    outside: Vec<usize>,
}
impl Guest {
    /// The process that listens on the emulator's port is its `pid`. `outside`: the kinds that also count in the emulator's
    /// own memory.
    pub fn new(pid: i32, outside: &[usize]) -> Guest {
        let mut g = Guest {
            mem: std::fs::File::open(format!("/proc/{pid}/mem")).expect("reading the emulator's memory"),
            pid,
            android: (0, 0),
            outside: outside.into(),
        };
        g.android = g.regions().into_iter().max_by_key(|(a, b)| b - a).expect("the emulator's memory");
        g
    }
    /// As they are now: the emulator's own memory comes and goes. Not what belongs to files, nor to the graphics processor,
    /// which this computer cannot read.
    fn regions(&self) -> Vec<(u64, u64)> {
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", self.pid)).expect("the emulator's memory map");
        maps.lines()
            .filter_map(|l| {
                let mut words = l.split_whitespace();
                let (a, b) = words.next()?.split_once('-')?;
                let (a, b) = (u64::from_str_radix(a, 16).ok()?, u64::from_str_radix(b, 16).ok()?);
                let ours = words.next()?.starts_with("rw")
                    && words.nth(3).is_none_or(|name| name == "[heap]" || name.starts_with("[anon"));
                ours.then_some((a, b))
            })
            .collect()
    }
    /// What counts at this address.
    fn counts(&self, at: u64, hits: &mut Hits) {
        if !(self.android.0..self.android.1).contains(&at) {
            hits.retain(|k, _| self.outside.contains(k));
        }
    }
    /// The first 16 bytes of everything that is left in these pages, each once.
    pub fn remains(&self, n: &Needles, pages: &HashSet<u64>) -> Vec<u8> {
        let (mut all, mut buf) = (HashSet::<[u8; 16]>::new(), vec![0; 16 << 10]);
        for p in pages {
            let got = self.mem.read_at(&mut buf, *p).unwrap_or(0);
            for i in 0..got.saturating_sub(16) {
                let k = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
                if n.by_start.get(&k).into_iter().flatten().any(|(b, _)| b.len() >= 16 && buf[i..got].starts_with(b)) {
                    all.insert(buf[i..i + 16].try_into().unwrap());
                }
            }
        }
        all.into_iter().flatten().collect()
    }
    /// Whose memory these pages are, in words.
    pub fn whose(&self, pages: &HashSet<u64>) -> String {
        let android = pages.iter().filter(|p| (self.android.0..self.android.1).contains(*p)).count();
        format!("{android} pages of Android's memory, {} of the emulator's own", pages.len() - android)
    }
    /// How much a search reads.
    pub fn size(&self) -> u64 {
        self.regions().iter().map(|(a, b)| b - a).sum()
    }
    /// What was found, and in which 16 KB pages.
    pub fn search(&self, n: &Needles, threads: usize) -> (Hits, HashSet<u64>) {
        const STEP: u64 = 16 << 10;
        let jobs: Vec<(u64, u64)> = self
            .regions()
            .into_iter()
            .flat_map(|(a, b)| (a..b).step_by(8 << 20).map(move |x| (x, (x + (8 << 20)).min(b))))
            .collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            let running: Vec<_> = (0..threads)
                .map(|_| {
                    s.spawn(|| {
                        let (mut hits, mut pages, mut buf) = (Hits::new(), HashSet::new(), vec![0; (8 << 20) + 64]);
                        while let Some(&(at, end)) = jobs.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                            let got = self.mem.read_at(&mut buf[..(end - at) as usize + 64], at).unwrap_or(0);
                            let mut here = Hits::new();
                            n.search(&buf[..got], &mut here);
                            self.counts(at, &mut here);
                            if here.is_empty() {
                                continue;
                            }
                            for p in (0..end - at).step_by(STEP as usize) {
                                let mut one = Hits::new();
                                if p as usize >= got {
                                    break;
                                }
                                n.search(&buf[p as usize..got.min((p + STEP) as usize + 48)], &mut one);
                                self.counts(at, &mut one);
                                if !one.is_empty() {
                                    pages.insert(at + p);
                                }
                            }
                            add(&mut hits, here);
                        }
                        (hits, pages)
                    })
                })
                .collect();
            running.into_iter().map(|t| t.join().unwrap()).fold(
                (Hits::new(), HashSet::new()),
                |(mut h, mut p), (h2, p2)| {
                    add(&mut h, h2);
                    p.extend(p2);
                    (h, p)
                },
            )
        })
    }
    /// Only pages where something was found before: takes no time, so the keys looked for are the ones in use now.
    pub fn again(&self, n: &Needles, pages: &HashSet<u64>) -> Hits {
        let (mut hits, mut buf) = (Hits::new(), vec![0; (16 << 10) + 48]);
        for p in pages {
            let got = self.mem.read_at(&mut buf, *p).unwrap_or(0);
            let mut here = Hits::new();
            n.search(&buf[..got], &mut here);
            self.counts(*p, &mut here);
            add(&mut hits, here);
        }
        hits
    }
    /// Whose memory is it? The kernel keeps a stopped thread's vector registers in a block that starts with a
    /// recognisable control word (MXCSR, 0x1f80 or 0x1fa0, at byte 24; the registers follow from byte 160).
    pub fn explain(&self, n: &Needles, pages: &HashSet<u64>) {
        for p in pages.iter().take(6) {
            let mut buf = vec![0; (16 << 10) + 2048];
            let got = self.mem.read_at(&mut buf, p - 1024).unwrap_or(0);
            for i in 1024..got.saturating_sub(1024 + 32) {
                let mut one = Hits::new();
                n.search(&buf[i..i + 16 + 3], &mut one);
                if one.is_empty() || !n.all.contains(&buf[i..i + 16]) {
                    continue;
                }
                let saved = (0..16)
                    .find(|r| {
                        (160 + 16 * r..).next().is_some_and(|back: usize| {
                            i >= back && matches!(buf[i - back + 24..i - back + 28], [0x80 | 0xa0, 0x1f, 0, 0])
                        })
                    })
                    .map(|r| format!("vector register {r} of a stopped thread, saved by the kernel"))
                    .or_else(|| {
                        (0..16)
                            .find(|r| {
                                let back = 576 + 16 * r;
                                i >= back && matches!(buf[i - back + 24..i - back + 28], [0x80 | 0xa0, 0x1f, 0, 0])
                            })
                            .map(|r| {
                                format!("upper half of vector register {r} of a stopped thread, saved by the kernel")
                            })
                    });
                println!(
                    "    {} at {:#x}: {}",
                    n.show(&one),
                    p - 1024 + i as u64,
                    saved.unwrap_or_else(|| "unknown memory".into())
                );
                if std::env::var_os("CONTEXT").is_some() {
                    for row in (i.saturating_sub(704) & !15..(i + 256).min(got - 16)).step_by(16) {
                        println!(
                            "      {:+5} {}",
                            row as i64 - i as i64,
                            buf[row..row + 16]
                                .chunks(8)
                                .map(|w| format!("{:016x} ", u64::from_le_bytes(w.try_into().unwrap())))
                                .collect::<String>()
                        );
                    }
                }
            }
        }
    }
    /// Stops the emulator, so that nothing in it can overwrite what is about to be looked for.
    pub fn freeze(&self, on: bool) {
        unsafe {
            libc::kill(self.pid, if on { libc::SIGSTOP } else { libc::SIGCONT });
        }
    }
}
impl Drop for Guest {
    fn drop(&mut self) {
        self.freeze(false);
    }
}

/// Adds one count to another.
pub fn add(to: &mut Hits, from: Hits) {
    for (k, v) in from {
        *to.entry(k).or_default() += v;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_finds_pieces_wherever_they_are() {
        let mut n = Needles::new(&["key"]);
        let (key, text) = (n.kind("key"), n.kind("text"));
        n.key(key, &std::array::from_fn::<u8, 32, _>(|i| i as u8 + 1));
        n.text(text, text, b"sixteen letters!");
        n.add(key, b"too short");
        assert_eq!(n.count(), 4);
        // At every distance from a multiple of 64, as runs of zeros are skipped, and once across two reads.
        for at in [0, 1, 61, 62, 63, 64, 65, 200, (4 << 20) - 5] {
            let mut hay = vec![0u8; at];
            hay.extend(17..=32); // the second half of the key
            hay.extend([0; 70]);
            hay.extend(b"sixteen letters!".iter().flat_map(|b| [*b, 0]));
            let (hits, read) = n.stream(&hay[..]);
            assert_eq!(read, hay.len());
            assert!(hits.contains_key(&key) && hits.contains_key(&text), "{at}: {}", n.show(&hits));
        }
        assert_eq!(n.show(&n.stream(&vec![7; 1 << 20][..]).0), "nothing");
    }

    /// A process that plays the emulator: this one's child, with one large region and a small one.
    #[test]
    fn it_searches_all_of_another_process() {
        let secret = |n: u8| std::array::from_fn::<u8, 16, _>(|i| (i as u8 ^ n).wrapping_mul(73) ^ 0x5c);
        let page = 4096;
        let map = |len| unsafe {
            let at = libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(at, libc::MAP_FAILED);
            at.cast::<u8>()
        };
        // Unreadable pages on both sides, or the kernel joins it to a neighbour.
        let apart = |len: usize| {
            let at = map(len + 2 * page);
            assert_eq!(
                unsafe {
                    libc::mprotect(at.cast(), page, libc::PROT_NONE)
                        | libc::mprotect(at.wrapping_add(page + len).cast(), page, libc::PROT_NONE)
                },
                0
            );
            at.wrapping_add(page)
        };
        let (large, small) = (apart(1 << 30), apart(3 * page));
        // Across the border between two pieces of the search, in the last bytes, and in the small region, both kinds.
        let places = [
            (large.wrapping_add((8 << 20) - 7), 1),
            (large.wrapping_add((1 << 30) - 16), 2),
            (small.wrapping_add(5), 3),
            (small.wrapping_add(9000), 4),
        ];
        let mut n = Needles::new(&["one", "two", "three", "four"]);
        for (at, k) in places {
            unsafe { at.cast::<[u8; 16]>().write_unaligned(secret(k)) };
            n.add(usize::from(k) - 1, &secret(k));
        }
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            loop {
                unsafe { libc::pause() };
            }
        }
        let g = Guest::new(pid, &[3]);
        let (hits, pages) = g.search(&n, 2);
        let again = g.again(&n, &pages);
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0)
        };
        for h in [&hits, &again] {
            assert!([0, 1, 3].iter().all(|k| h.contains_key(k)), "{}", n.show(h));
            assert!(!h.contains_key(&2), "it counted what does not count in the emulator's own memory");
        }
    }
}
