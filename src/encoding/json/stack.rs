//! The stack budget of recursive decoding and encoding.
//!
//! Go's decoders and encoders recurse once per nesting level and allow
//! 10000 levels, which is safe because a goroutine's stack grows on demand.
//! A Rust thread's stack is fixed (2 MiB for a spawned thread by default),
//! and 10000 levels overflow it, aborting the process. Every recursive step
//! of the v1, v2 and `jsontext` decoders and encoders therefore enters a
//! [`Frame`], which fails once the walk has used more stack than the calling
//! thread's budget; each reports that as Go's "exceeded max depth" error.
use std::cell::Cell;

const DEFAULT_MAX_DECODE_STACK: usize = 1 << 20;

thread_local! {
    /// The stack address of the outermost frame of the decode or encode in
    /// progress on this thread (0 when none is), and this thread's budget.
    static STACK: Cell<(usize, usize)> = const { Cell::new((0, DEFAULT_MAX_DECODE_STACK)) };
}

/// Sets the stack, in bytes, that decoding or encoding JSON on the calling
/// thread may use for recursion before it fails with the "exceeded max
/// depth" error (default 1 MiB, which suits a default 2 MiB thread stack).
/// Encoding uses more stack per level than decoding, so a value decoded
/// near the budget can be refused when encoded. Raise it, on a thread
/// spawned with a larger stack, to reach Go's own limit of 10000 levels.
pub fn set_max_decode_stack(bytes: usize) {
    STACK.with(|s| s.set((s.get().0, bytes)));
}

/// One recursive step of a decode or encode. The outermost frame on a
/// thread marks where the walk's stack use is measured from.
pub(crate) struct Frame {
    outermost: bool,
}

impl Frame {
    /// `None` when the walk has used more than the thread's budget.
    #[inline(never)]
    pub(crate) fn enter() -> Option<Frame> {
        let marker = 0u8;
        let here = std::ptr::from_ref(&marker) as usize;
        STACK.with(|s| {
            let (base, budget) = s.get();
            if base == 0 {
                s.set((here, budget));
                Some(Frame { outermost: true })
            } else if base.abs_diff(here) > budget {
                None
            } else {
                Some(Frame { outermost: false })
            }
        })
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        if self.outermost {
            STACK.with(|s| s.set((0, s.get().1)));
        }
    }
}
