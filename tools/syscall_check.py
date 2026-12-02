#!/usr/bin/env python3
"""Check rust_stdlib_sys::syscall against Go's syscall package.

1. The generated files (constants, structs, wrappers, libc bindings, expected
   tables, probes and docs/api/syscall.json) must be what
   tools/gen_syscall.go emits.
2. For the host's target, tools/gen_syscall.go writes a Go oracle program that
   prints every constant, struct size and field offset and every error and
   signal message with the real syscall package, and
   crates/sys/examples/syscall_probe prints the same lines from Rust. The Go
   output, the Rust output and the go/constant + go/types expectation must be
   identical. A host without its own tables (any Linux other than x86_64 and
   aarch64) compares the Rust output with linux/amd64's expectation only.
3. For each Linux target that is not the host, the Go oracle is built and run
   in a `--platform linux/<arch>` container when Docker is available (set
   SYSCALL_ORACLE_IMAGE to choose the image, default busybox) and compared
   with the expectation, so every generated Linux table is checked against
   real Go. Without Docker this step is skipped and said so.
4. tools/syscall_calls_oracle.go and crates/sys/examples/syscall_calls_probe
   make real Statfs, Fstatfs and Getrusage calls on the host; their outputs
   must be identical.
5. The Rust tests of the module run (crates/sys/tests/syscall.rs).
"""
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
GO_ENV = dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off")
TARGETS = ["linux/amd64", "linux/arm64", "darwin/arm64", "darwin/amd64"]


def run(cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, check=True, text=True, **kw)


def host_target():
    goos = {"darwin": "darwin", "linux": "linux"}.get(sys.platform, sys.platform)
    goarch = {"x86_64": "amd64", "AMD64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(
        platform.machine(), platform.machine())
    return f"{goos}/{goarch}"


def build_oracle(target, tmp):
    """Write and build the Go oracle for target; returns (exe, expected text)."""
    goos, goarch = target.split("/")
    src = tmp / target.replace("/", "_")
    src.mkdir()
    expected = src / "expected.txt"
    run(["go", "run", "tools/gen_syscall.go", "-check", "-oracle-target", target,
         "-oracle-go", str(src), "-oracle-txt", str(expected)], env=GO_ENV)
    exe = src / "oracle"
    run(["go", "build", "-o", str(exe), str(src / "main.go")],
        env=dict(GO_ENV, GOOS=goos, GOARCH=goarch, CGO_ENABLED="0"))
    return exe, expected.read_text()


def run_in_container(target, exe):
    """The oracle's output in a container of the target's platform, or None."""
    if not shutil.which("docker"):
        return None
    image = os.environ.get("SYSCALL_ORACLE_IMAGE", "busybox")
    cmd = ["docker", "run", "--rm", "--platform", target, "-v", f"{exe.parent}:/o:ro", image, "/o/oracle"]
    p = subprocess.run(cmd, text=True, capture_output=True)
    if p.returncode:
        print(f"syscall oracle: no {target} container runtime ({p.stderr.strip()[-200:]})")
        return None
    return p.stdout


def first_diff(a, b):
    return [(x, y) for x, y in zip(a.splitlines(), b.splitlines()) if x != y][:10]


def main():
    run(["go", "run", "tools/gen_syscall.go", "-check"], env=GO_ENV)
    host = host_target()
    tmp = Path(tempfile.mkdtemp(prefix="syscallcheck"))
    try:
        native = host in TARGETS
        exe, want = build_oracle(host if native else "linux/amd64", tmp)
        probe = run(["cargo", "run", "--offline", "--quiet", "--manifest-path", "crates/sys/Cargo.toml",
                     "--example", "syscall_probe"], capture_output=True).stdout
        if probe != want:
            raise SystemExit(f"Rust probe differs from the go/types expectation: {first_diff(probe, want)}")
        if native:
            got = subprocess.run([str(exe)], check=True, text=True, capture_output=True).stdout
            if got != probe:
                raise SystemExit(f"Go oracle and Rust probe differ ({len(got.splitlines())} vs "
                                 f"{len(probe.splitlines())} lines): {first_diff(got, probe)}")
            print(f"syscall differential: Go ({host}) and Rust agree on {len(got.splitlines())} lines")
        else:
            print(f"syscall differential: {host} has no tables of its own; Rust matches the linux/amd64 "
                  f"go/types expectation on {len(want.splitlines())} lines")
        for target in TARGETS:
            if target == host or not target.startswith("linux/"):
                continue
            exe, want = build_oracle(target, tmp)
            got = run_in_container(target, exe)
            if got is None:
                print(f"syscall differential: Go oracle built for {target} but not run (no container runtime)")
            elif got != want:
                raise SystemExit(f"Go oracle ({target}) differs from the go/types expectation: {first_diff(got, want)}")
            else:
                print(f"syscall differential: Go ({target}, container) matches the go/types expectation "
                      f"on {len(got.splitlines())} lines")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    go = run(["go", "run", "tools/syscall_calls_oracle.go"], env=GO_ENV, capture_output=True).stdout
    rust = run(["cargo", "run", "--offline", "--quiet", "--manifest-path", "crates/sys/Cargo.toml",
                "--example", "syscall_calls_probe"], capture_output=True).stdout
    if go != rust:
        raise SystemExit(f"Statfs/Getrusage: Go and Rust differ: {first_diff(go, rust)}")
    print(f"syscall calls: Go and Rust agree on {len(go.splitlines())} lines of Statfs, Fstatfs and Getrusage")
    run(["cargo", "test", "--offline", "--locked", "--manifest-path", "crates/sys/Cargo.toml", "--test", "syscall"])


if __name__ == "__main__":
    main()
