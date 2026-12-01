//! Rust side of the syscall call differential (tools/syscall_check.py): the
//! counterpart of tools/syscall_calls_oracle.go.
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    target_pointer_width = "64"
))]
use rust_stdlib_sys::syscall::{self as sc, Errno, Statfs_t};

#[cfg(target_os = "macos")]
fn cstr(b: &[i8]) -> String {
    b.iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8 as char)
        .collect()
}

fn pair<T: std::fmt::Display>(a: &[T; 2]) -> String {
    format!("{},{}", a[0], a[1])
}

#[cfg(target_os = "macos")]
fn fields(st: &Statfs_t) -> Vec<(&'static str, String)> {
    vec![
        ("Bsize", st.bsize.to_string()),
        ("Iosize", st.iosize.to_string()),
        ("Blocks", st.blocks.to_string()),
        ("Fsid", pair(&st.fsid.val)),
        ("Owner", st.owner.to_string()),
        ("Type", st.type_.to_string()),
        ("Flags", st.flags.to_string()),
        ("Fssubtype", st.fssubtype.to_string()),
        ("Fstypename", cstr(&st.fstypename)),
        ("Mntonname", cstr(&st.mntonname)),
        ("Mntfromname", cstr(&st.mntfromname)),
    ]
}

#[cfg(target_os = "linux")]
fn fields(st: &Statfs_t) -> Vec<(&'static str, String)> {
    vec![
        ("Type", st.type_.to_string()),
        ("Bsize", st.bsize.to_string()),
        ("Blocks", st.blocks.to_string()),
        ("Fsid", pair(&st.fsid.x__val)),
        ("Namelen", st.namelen.to_string()),
        ("Frsize", st.frsize.to_string()),
        ("Flags", st.flags.to_string()),
    ]
}

fn statfs(name: &str, st: &Statfs_t, r: Result<(), Errno>) {
    match r {
        Err(e) => println!("{name} err={e}"),
        Ok(()) => {
            for (f, v) in fields(st) {
                println!("{name} {f}={v}");
            }
        }
    }
}

fn main() {
    for (name, path) in [
        ("root", "/"),
        ("missing", "/nonexistent/path"),
        ("nul", "a\0"),
    ] {
        let mut st = Statfs_t::default();
        let r = sc::statfs(path, &mut st);
        statfs(&format!("statfs {name}"), &st, r);
    }
    let fd = sc::open("/", sc::O_RDONLY, 0).unwrap();
    let mut st = Statfs_t::default();
    let r = sc::fstatfs(fd, &mut st);
    statfs("fstatfs root", &st, r);
    sc::close(fd).unwrap();
    let r = sc::fstatfs(fd, &mut st);
    statfs("fstatfs closed", &st, r);
    let mut ru = sc::Rusage::default();
    let r = sc::getrusage(sc::RUSAGE_SELF, &mut ru);
    let err = r.err().map_or("<nil>".to_string(), |e| e.to_string());
    println!("getrusage self err={err} maxrss>0={}", ru.maxrss > 0);
    let err = sc::getrusage(12345, &mut ru)
        .err()
        .map_or("<nil>".to_string(), |e| e.to_string());
    println!("getrusage 12345 err={err}");
}
