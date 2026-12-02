//! `syscall.Errno` and `syscall.Signal` with the target's numbers and the
//! message tables of Go's `zerrors_<goos>_<goarch>.go` (a target without its
//! own syscall tables uses linux/amd64's).
#[cfg(target_os = "macos")]
use crate::errno_table::{ERRORS_DARWIN as ERRORS, SIGNALS_DARWIN as SIGNALS};
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
use crate::errno_table::{ERRORS_LINUX_ARM64 as ERRORS, SIGNALS_LINUX_AMD64 as SIGNALS};
#[cfg(not(any(target_os = "macos", all(target_os = "linux", target_arch = "aarch64"))))]
use crate::errno_table::{ERRORS_LINUX_AMD64 as ERRORS, SIGNALS_LINUX_AMD64 as SIGNALS};
use std::fmt;
use std::io;

/// `syscall.Errno`: an operating-system error number.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord, Default)]
pub struct Errno(pub usize);

impl Errno {
    /// `Errno.Error`: Go's message text for the number, or `errno N`.
    pub fn error(&self) -> String {
        match ERRORS.get(self.0) {
            Some(text) if !text.is_empty() => (*text).to_string(),
            _ => format!("errno {}", self.0),
        }
    }

    /// `Errno.Is` against Go's `oserror` sentinels, named `permission`,
    /// `exist`, `not-exist` or `unsupported`.
    pub fn is(&self, target: &str) -> bool {
        match target {
            "permission" => *self == super::EACCES || *self == super::EPERM,
            "exist" => *self == super::EEXIST || *self == super::ENOTEMPTY,
            "not-exist" => *self == super::ENOENT,
            "unsupported" => {
                *self == super::ENOSYS || *self == super::ENOTSUP || *self == super::EOPNOTSUPP
            }
            _ => false,
        }
    }

    /// `Errno.Temporary`: the condition is expected to be transient.
    pub fn temporary(&self) -> bool {
        *self == super::EINTR
            || *self == super::EMFILE
            || *self == super::ENFILE
            || self.timeout()
    }

    /// `Errno.Timeout`: the operation timed out.
    pub fn timeout(&self) -> bool {
        *self == super::EAGAIN || *self == super::EWOULDBLOCK || *self == super::ETIMEDOUT
    }
}

impl fmt::Display for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.error())
    }
}

impl std::error::Error for Errno {}

impl From<Errno> for io::Error {
    /// The host's error with this number.
    fn from(e: Errno) -> io::Error {
        io::Error::from_raw_os_error(e.0 as i32)
    }
}

impl From<crate::errno::Errno> for Errno {
    /// The host error number as an `Errno`.
    fn from(e: crate::errno::Errno) -> Errno {
        from_host(e.0)
    }
}

/// The `Errno` for a number from the host's C library: the numbers are the
/// target's own, as Go's are.
pub(crate) fn from_host(n: i32) -> Errno {
    Errno(n.max(0) as usize)
}

/// `syscall.Signal`: a signal number.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord, Default)]
pub struct Signal(pub isize);

impl Signal {
    /// `Signal.Signal`: a marker method with no behaviour.
    pub fn signal(&self) {}

    /// `Signal.String`: Go's message text for the number, or `signal N`.
    fn string(&self) -> String {
        match usize::try_from(self.0).ok().and_then(|n| SIGNALS.get(n)) {
            Some(text) if !text.is_empty() => (*text).to_string(),
            _ => format!("signal {}", self.0),
        }
    }
}

impl fmt::Display for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.string())
    }
}
