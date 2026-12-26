<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/cinders-rs/cinders/main/assets/cinders-logo-dark.svg">
    <img alt="cinders" src="https://raw.githubusercontent.com/cinders-rs/cinders/main/assets/cinders-logo-light.svg" width="384">
  </picture>
</p>

<p align="center"><b>Locked, guarded, then gone.</b><br>For Linux and Android.</p>

<p align="center">
  <a href="https://crates.io/crates/cinders"><img alt="crates.io" src="https://img.shields.io/crates/v/cinders"></a>
  <a href="https://docs.rs/cinders"><img alt="documentation" src="https://img.shields.io/docsrs/cinders"></a>
  <a href="https://github.com/cinders-rs/cinders/actions/workflows/ci.yml"><img alt="checks" src="https://github.com/cinders-rs/cinders/actions/workflows/ci.yml/badge.svg?branch=main"></a>
</p>

## You wiped the key. It is still in memory.

```sh
git clone https://github.com/cinders-rs/cinders && cd cinders/demo && cargo run --release
```

<img alt="The output of the demo. Without cinders, all 32 bytes of the key are found in memory, right after the words expand 32-byte k. With cinders, none is." src="https://raw.githubusercontent.com/cinders-rs/cinders/main/assets/demo.svg" width="820">

[The demo](https://github.com/cinders-rs/cinders/tree/main/demo) encrypts one message with two well-known crates, used as
intended, and leaks nothing on purpose. It is no fault of theirs: they wipe the copies they own, and this one belongs to
nobody. It lies on the stack, below functions that have returned.

The picture is from x86-64. On arm64 the same build happened to leave nothing: whether a copy stays depends on the processor, the
compiler and the version of each crate, and nobody tells you when that changes.

```sh
cargo add cinders
```

cinders runs code that handles secrets in its own locked memory, and wipes what that code leaves behind: on the stack, in
registers, in a crash handler, in the page the kernel moved your key away from.

```rust,no_run
use std::{error::Error, fs::File, io::Read};

use cinders::{ending, Vault};

fn sign(_key: &[u8; 32], _message: &[u8]) -> [u8; 32] {
    todo!("your own code")
}

fn main() -> Result<(), Box<dyn Error>> {
    // 32 bytes of locked state, and a locked stack of 32 KB.
    let mut vault = Vault::new(32 * 1024, || [0u8; 32])?;

    // Optional: from now on, crashes and every other way out
    // that can be caught wipe the vault first.
    ending::install(&vault, ending::Plan::default());

    // Runs on the locked stack, which is wiped afterwards.
    vault.run(|key| File::open("/dev/urandom")?.read_exact(key))?;

    // Only what is returned comes out.
    let tag = vault.run(|key| sign(key, b"message"));
    println!("{tag:x?}");
    Ok(())
}
```

Read the [limits](#limits) before you rely on it. The interface is described on [docs.rs](https://docs.rs/cinders).

## Why a wiped variable is not enough

`zeroize` and its like wipe a *variable*. A computation leaves copies where no variable names them. We found keys left in
the first five of these places, in tests of our own or by searching all of an emulator's memory after a program had ended:

| Where a key stays | What cinders does |
|---|---|
| The stack, below a call that has returned | Runs the call on a locked stack, and wipes all of it |
| Registers | Clears them after each call: the vector registers, and the general ones a call may leave anything in |
| The kernel's copy of a paused thread's registers | Pauses once with cleared registers, so that the copy is replaced |
| A crash handler's stack, where the kernel puts every register | Wipes it, inside the handler |
| The old place of a page the kernel moved. **`mlock` does not prevent that** | Puts a reference to the pages into a socket. The kernel does not move a page while something else still refers to it |
| A core dump, or a child process | Keeps the memory out of core dumps, and empty in a child process |
| Swap | Locks it |

**All or nothing.** If the system refuses one of these, so does cinders, and it says which. It compiles for Linux and Android on
x86-64, arm64 and 32-bit arm, and nowhere else.

## How it is tested

Every test that finds nothing has a control beside it, which leaks on purpose and must be caught.

- **A whole machine.** [`residue`](residue) runs a program on a rooted Android emulator, ends it, freezes the machine, and searches
  all of its memory, its unpacked swap, its logs and every file written since. It works for any program that declares its secrets.
- **Every way out that can be caught.** 36 of them: signals, `exit`, panics, a stack overflow, a watchdog, more signals while it is
  wiping, another thread that goes on writing keys.
- **Pages that move.** The kernel is made to tidy up its memory, which moves locked pages and leaves their old copies behind. The
  search finds those copies for memory that is only locked, and none for ours.
- **On which processors.** The searches of a whole machine ran on x86-64. The library's own tests also run on arm64 Linux, in this
  repository's checks, and passed on an Android 17 phone, as 64-bit and as 32-bit programs.
- [`UNSAFE.md`](UNSAFE.md) lists every `unsafe`: why it is there, why it is sound, and what checks it.

```sh
cargo test && cargo test --release
residue/keeper.sh emulator-5554   # needs the Android NDK
```

## Compared with

Read in their source or documentation, December 2026. An empty cell means that we did not find it, not that it is certainly absent.

| | Locked, fenced memory | Stays where it is | Wipes the stack | Clears registers | Wipes in a crash |
|---|---|---|---|---|---|
| [**`cinders`**](https://crates.io/crates/cinders) 0.1 | yes | yes, held by a socket | all of its own | yes | yes |
| [`guarded-memory`](https://crates.io/crates/guarded-memory) 2.0 | yes, and unreadable between uses | yes, where it gets `memfd_secret` | | | |
| [`memsafe`](https://crates.io/crates/memsafe) 1.1 | yes, and unreadable between uses | | | | |
| [`shrouded`](https://crates.io/crates/shrouded) 0.2 | yes, and unreadable between uses | | | | |
| [`secrets`](https://crates.io/crates/secrets) 1.3 | yes, and unreadable between uses | | | | |
| [`memfd-secret`](https://crates.io/crates/memfd-secret) 1.0 | hidden from the kernel too | yes | | | |
| [`zeroize`](https://crates.io/crates/zeroize) 1.9 | | | as many bytes as you guess | | |
| [Go's `runtime/secret`](https://pkg.go.dev/runtime/secret), an experiment | | | yes | yes | its signal stacks |
| GCC's `strub` and `-fzero-call-used-regs` | | | per function | yes | |

None of the ideas is new. Having them in one place, and tested on a whole machine, is what we did not find.

If you need a **buffer** on many systems, take one of the others: they also run on macOS or Windows, and most make the memory
unreadable while you do not use it, which cinders does not. Take cinders if you care about what the **computation** leaves behind.
`memfd_secret` is stronger memory than ours, as it is hidden from most of the kernel too. We do not use it yet: it was off by
default before Linux 6.5, and we have not tried whether Android offers it to apps.

## Limits

- **`SIGKILL` and power loss.** Nobody can wipe then. Android, or Linux when memory runs out, can kill a program at any moment.
- **Other ways out that ask nobody**: `_exit`, `execve`, real-time signals, and on Android `SIGQUIT` and `SIGUSR1`, which its runtime uses.
  A fault on a thread without a stack for signal handlers, too: glibc gives none to threads that C code starts.
- **A thread that was started on the vault's stack** (`pthread_attr_setstack`). glibc keeps memory there that the thread shares
  with the kernel (rseq). Recent Linux kernels kill a process that zeroes it, before the ending is complete. Use `Vault::run` or
  `enter`, which move a thread there that has its own stack.
- **The crash handler's own stack is not locked.** For the moment that it takes to wipe it, the registers are in ordinary memory.
- **What leaves the vault**: what a closure captures or returns, and what it puts on the heap. A library that allocates keys on
  the heap still leaves them there.
- **Whoever can read your memory while it runs**: root, a debugger, and on many Linux systems every program of the same user.
- **A child process** gets an empty copy of the memory, but also the sockets that hold the parent's. Code in the child that goes
  looking for them can read the parent's secrets. They are closed when it starts another program.
- One file descriptor for every 128 KB, so at least two for a vault, and at most 1 MB in one region.
- A panic inside `run` ends the process.
- Compilers promise nothing about copies. We wipe the places where they can be, not the copies.
- Processors have places that no program can name.
- AVX-512: the extra registers are cleared, by code that has never run, as none of our machines has them.
- Not cleared: the old x87 and MMX registers, AMX's tiles, and the predicate and matrix registers of SVE and SME.
- `ending` takes over the process's signal handlers, once, for one vault, which only the thread that called it may use.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A way to make cinders leave something behind is the most useful thing you can send:
privately, please ([SECURITY.md](SECURITY.md)).

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer. What you contribute is under both, unless you say
otherwise.
