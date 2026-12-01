//! The wrappers of Go's `syscall_unix.go` that every target shares.
use super::errno::Errno;
use super::zsyscall as z;

/// `syscall.Read`.
pub fn read(fd: isize, p: &mut [u8]) -> Result<isize, Errno> {
    z::read(fd, p)
}

/// `syscall.Write`.
pub fn write(fd: isize, p: &[u8]) -> Result<isize, Errno> {
    z::write(fd, p)
}

/// `syscall.Pread`.
pub fn pread(fd: isize, p: &mut [u8], offset: i64) -> Result<isize, Errno> {
    z::pread(fd, p, offset)
}

/// `syscall.Pwrite`.
pub fn pwrite(fd: isize, p: &[u8], offset: i64) -> Result<isize, Errno> {
    z::pwrite(fd, p, offset)
}

/// `syscall.Stdin`, `Stdout` and `Stderr`.
pub const STDIN: isize = 0;
/// `syscall.Stdout`.
pub const STDOUT: isize = 1;
/// `syscall.Stderr`.
pub const STDERR: isize = 2;
