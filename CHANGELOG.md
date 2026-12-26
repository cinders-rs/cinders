# Changelog

## Unreleased

`demo/`: a program that looks for its own key after wiping it, without cinders and with it. The library is unchanged.

## 0.1.1

Documentation only; the code is that of 0.1.0. New among the limits: do not start a thread on the vault's stack
(`pthread_attr_setstack`), as recent Linux kernels can then kill the process before the ending is complete. The example in
the README is a whole program now, and compiled by the tests.

## 0.1.0

First release: `Vault`, a locked state and a locked stack to work on it; `ending`, which wipes it on every way out of the
process; `Region` and `hold`, locked memory that the kernel does not move; and `residue/`, the search tool.
