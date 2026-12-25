# Contributing

- **A leak or memory unsafety:** not here, but privately. See [SECURITY.md](SECURITY.md).
- **Open an issue before a large change.** The library is small on purpose: one dependency (`libc`), no heap, no `std`.

What a change needs:

- `cargo test`, `cargo test --release` and `cargo clippy --all-targets -- -D warnings` pass, and so do the tests in `residue/`.
- **A control for every claim.** A test that shows that nothing is left must sit beside one that leaves something and finds it.
- A reason beside every `unsafe`, and its line in [UNSAFE.md](UNSAFE.md).
- Anything the library cannot do goes into the README's limits, in plain words.
- No new kind of system or processor without a run of the tests on it.
