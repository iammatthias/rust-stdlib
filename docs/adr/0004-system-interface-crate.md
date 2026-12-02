# ADR 0004: system interface crate

Status: **accepted** (lead decision under the maintainer's delegation, 2026-10-12).
Implemented; `syscall` landed 2026-10-13 as `rust_stdlib_sys::syscall`.

## Context

Some Go packages need operating-system interfaces that Rust's std does not
expose: `syscall`, `os/signal`, network interface enumeration
(`net.Interfaces`), socket options such as `SO_LINGER`, and a few `os`
functions. Go reaches them through its runtime. The maintainer allows no new
third-party dependencies except cryptography, so the `libc` crate is out.

## Decision

Add a first-party crate, `crates/sys` (`rust_stdlib_sys`), that declares the C
functions it needs with hand-written `extern "C"` blocks against the platform's
own C library. This adds no dependency: Rust's std already links the same
library and calls it the same way.

- `#![deny(unsafe_code)]` at the crate root, with `#[allow(unsafe_code)]` only on
  the small modules that wrap foreign calls. Every `unsafe` block carries a
  `// SAFETY:` comment stating the invariants it relies on.
- Bindings cover only what a mapped Go symbol needs. Constants and struct
  layouts are per target behind `cfg`, with Linux and macOS supported; other
  targets return Go's `ENOSYS`-style errors.
- The root crate keeps `#![forbid(unsafe_code)]` and does not depend on this
  crate. Go symbols that need it are mapped to `rust_stdlib_sys::` paths, which
  the API parity scoreboard verifies like the crypto and TLS crates.
- `tools/dependency_policy.py` allows `deny(unsafe_code)` and FFI only in this
  manifest, and the crate must keep an empty dependency graph.

## Consequences and related calls

- `syscall` is implemented last: its surface is mostly constants, generated
  from Go's `zerrors_*` and `zsysnum_*` files with `go/parser` rather than typed
  by hand, plus raw `Syscall`/`Syscall6`. `tools/gen_syscall.go` also generates
  the struct layouts and every zsyscall wrapper.
- (2026-12-01) `syscall` is generated per target, as Go's package is: linux/amd64,
  linux/arm64, darwin/arm64 and darwin/amd64 each get their own constants,
  layouts and wrappers, and the build target's module is compiled. On Linux a
  wrapper is `syscall(2)` with the target's numbers. On macOS it calls the
  libSystem function Go's trampoline calls; the generator emits those
  declarations into `src/ffi/zlibc_darwin_<arch>.rs` with C argument types from
  Go's parameter types (variadic functions declared as variadic, as Darwin's
  arm64 ABI passes their extra arguments on the stack), and a `// SAFETY:`
  comment on every block. `syscall.Errno` and `Signal` take the target's
  numbers, as in Go. This replaces linux/amd64 numbers on every host, which
  left `Statfs`, `Getrusage` and almost every other call failing with `ENOSYS`
  on macOS. A Linux target without its own tables keeps linux/amd64's with the
  portable subset. The API map stays Go's linux/amd64 surface, and an entry
  that exists only on some targets carries a `cfg` that the rustdoc link check
  honours.
- `plugin` is a permanent deviation (`go-runtime-plugin`): it loads Go-built
  shared objects into a Go runtime, which has no meaning for Rust.
- `reflect` is implemented with a first-party `#[derive(Reflect)]` that emits
  type information, not through runtime introspection. `MakeFunc` and the
  pointer-header types are deviations.
