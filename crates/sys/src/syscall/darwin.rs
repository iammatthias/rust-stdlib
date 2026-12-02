//! The wrappers of Go's `syscall_bsd.go` and `syscall_darwin.go` that Go writes
//! by hand on top of the generated libSystem calls. Only these are ported so
//! far; docs/ROADMAP.md lists the rest.
use super::errno::{Errno, Signal};
use super::types::*;
use super::zsyscall as z;
use super::{WaitStatus, EINVAL};

/// `syscall.Wait4`.
pub fn wait4(
    pid: isize,
    wstatus: Option<&mut WaitStatus>,
    options: isize,
    rusage: Option<&mut Rusage>,
) -> Result<isize, Errno> {
    let mut status: i32 = 0;
    let ru = rusage.map_or(std::ptr::null_mut(), |r| r as *mut Rusage);
    let r = z::wait4(pid, &mut status, options, ru);
    if let Some(w) = wstatus {
        *w = WaitStatus(status as u32);
    }
    r
}

/// `syscall.Pipe`: `p` must have length 2.
pub fn pipe(p: &mut [isize]) -> Result<(), Errno> {
    if p.len() != 2 {
        return Err(EINVAL);
    }
    let mut q = [0i32; 2];
    z::pipe(&mut q)?;
    p[0] = q[0] as isize;
    p[1] = q[1] as isize;
    Ok(())
}

/// `syscall.Kill`: POSIX semantics, as Go asks of libSystem.
pub fn kill(pid: isize, signum: Signal) -> Result<(), Errno> {
    z::kill(pid, signum.0, 1)
}
