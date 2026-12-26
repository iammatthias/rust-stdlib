//! Line protocol used by `tools/json_check.py` for Go differential checks.
mod protocol;

use std::io::{self, BufRead, Write};

fn main() -> io::Result<()> {
    // Values nested to Go's depth limit of 10000 need more than the default
    // stack of a thread, and an encode budget to match it.
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(|| {
            rust_stdlib::encoding::json::set_max_decode_stack(240 << 20);
            run()
        })
        .expect("spawn")
        .join()
        .expect("probe thread")
}

fn run() -> io::Result<()> {
    let stdin = io::stdin();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        writeln!(out, "{}", protocol::respond(&line?))?;
    }
    Ok(())
}
