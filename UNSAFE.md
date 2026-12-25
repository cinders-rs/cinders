# Every `unsafe` in cinders

For a line-by-line review: what each site does, why it is sound, and what checks it. A change to any site must change this
file with it. Clippy refuses an `unsafe` without a written reason beside it.

Under Miri the memory protections and the assembly are left out, as it knows neither.

| Site | Why | Why sound | Checked by |
|---|---|---|---|
| `Region::new` | `mmap`, `mprotect` for the fences, `mlock`, `madvise` (`DONTDUMP`, `WIPEONFORK`) | Every result is checked, and `Drop` unmaps it from the moment it exists | `it_is_locked_fenced_and_kept_out_of_dumps_and_children`, `a_child_process_sees_zeros` |
| `lend` | `pipe2`, `socketpair`, `vmsplice`, `splice`: a socket that refers to pages, so that the kernel does not move them. Not a pipe: anybody who may look at the process's open files can open one through `/proc` and read it | Every result is checked, and everything is closed on failure. Whoever calls keeps the pages mapped | `it_is_lent_and_not_copied`, `it_cannot_be_opened_through_proc`, `nothing_stays_open`, `residue/keeper.sh … moved leak-moved` |
| `hold` (**unsafe to call**) | The same, in pieces of 128 KB, for as long as the process lives | The caller promises memory that stays mapped; rounding down stays in a page of it | |
| `Drop for Region` | Wipe, close the sockets, `munmap` | Our own mapping, which nothing borrows | |
| `wipe` (**unsafe to call**) | Volatile writes, which the compiler cannot drop | The caller's promise | every test |
| `lockable` | `getrlimit` | Writes a local value | |
| `clear_registers`, `clear_avx512` | Zeroes the vector registers | Every register written is declared as overwritten | `nothing_is_left_in_the_registers`. **AVX-512 never ran on any machine of ours** |
| `saved` | `XGETBV` | Only once CPUID says that the system enabled it | `detection_agrees_with_the_standard_library` |
| `forget_registers` | `nanosleep` as one instruction | Reads a local value | |
| `stack::on` | Calls a function on another stack, in assembly | The stack pointer waits in a register that the called function must restore. All that a call may change is declared (`clobber_abi`). A panic cannot cross: the function is `extern "C"`, so it ends the process | every use of `Vault::run`, on every processor |
| `enter` (**unsafe to call**) | The same, never to return | Nothing of the old stack is needed again | |
| `burn_below` (**unsafe to call**) | Zeroes below the stack pointer | Only if this runs on that stack, so the range is mapped, ours, and unused | |
| `Vault::new`, `with`, `run`, `get`, `Drop` | A value of type `T` in a region | Large enough, and aligned (checked); written before anything can read it; reached only through `&mut self` | `values_come_out_and_go_in`, `it_is_dropped_once_on_the_locked_stack` |
| `Send` for `Region`, `Vault<T: Send>` | It owns its mapping | As for a `Box` | `values_come_out_and_go_in` |
| `ending::install`, its parts, `alive`, `end`, `hand_over` | `sigaltstack`, `sigaction`, `atexit`, `timer_create`, `timer_settime`, `tgkill` | Every result is checked. A vault that is registered ends the process when it is dropped, so what the handler writes to stays mapped | `tests/ending.rs`, 36 ways to end |
| `ending::first` (**unsafe to call**) | Remembers memory to write to at the end | The caller promises that it stays theirs | the same |
| `finish`, `wipe_region` | Wipe what was registered, and the saved registers up to the top of the handler's own stack; `close`; `exit_group` | All signals wait meanwhile, except faults while a region from `first` is wiped, which may be gone. One thread alone does it. No handler returns into what is wiped. After the stack is gone only system call instructions follow | the same |
| `testing::show` (**unsafe to call**, only with the `testing` feature) | Where a test wants to see what is left | The caller's promise | the same |
| `sys`, `sys5` (**unsafe to call**) | One system call instruction | Each kernel's rules for system calls. 32-bit ARM saves and restores `r7` | the same |
