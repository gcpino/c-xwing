#!/usr/bin/env python3
"""Portable build & test runner for systems without GNU make (e.g. Windows + zig cc)."""
import glob
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(ROOT, "build")

def find_cc():
    for cmd in ("cc", "clang", "gcc"):
        if shutil.which(cmd):
            return [cmd], [shutil.which("ar") or "ar"]
    zig = shutil.which("zig")
    if not zig and os.name == "nt":
        matches = glob.glob(os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\zig.zig*\**\zig.exe"), recursive=True)
        if matches:
            zig = matches[0]
    if zig:
        return [zig, "cc"], [zig, "ar"]
    sys.exit("error: no C11 compiler found (install clang, gcc, or zig)")

def run(cmd):
    subprocess.run(cmd, cwd=ROOT, check=True)

def main():
    target = sys.argv[1] if len(sys.argv) > 1 else "all"
    if target == "clean":
        shutil.rmtree(BUILD, ignore_errors=True)
        return

    os.makedirs(BUILD, exist_ok=True)
    cc, ar = find_cc()
    ext = ".exe" if os.name == "nt" else ""
    cflags = ["-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-Iinclude"]

    objs = []
    for name in ("fips202", "x25519", "mlkem768", "xwing"):
        obj = f"build/{name}.o"
        run(cc + cflags + ["-c", f"src/{name}.c", "-o", obj])
        objs.append(obj)

    lib = "build/libxwing.a"
    run(ar + ["rcs", lib] + objs)

    lm = [] if os.name == "nt" else ["-lm"]
    run(cc + cflags + ["-Itests", "tests/test_kat.c", lib, "-o", f"build/test_kat{ext}"])
    run(cc + cflags + ["tests/test_ct_dudect.c", lib] + lm + ["-o", f"build/test_ct_dudect{ext}"])
    run(cc + cflags + ["tests/bench.c", lib, "-o", f"build/bench{ext}"])
    run(cc + cflags + ["examples/hybrid_handshake.c", lib, "-o", f"build/hybrid_handshake{ext}"])

    if target in ("all", "test"):
        run([os.path.join(BUILD, f"test_kat{ext}")])
    if target in ("all", "ct-check"):
        run([os.path.join(BUILD, f"test_ct_dudect{ext}")])
    if target in ("all", "demo"):
        run([os.path.join(BUILD, f"hybrid_handshake{ext}")])
    if target == "bench":
        run([os.path.join(BUILD, f"bench{ext}")])

if __name__ == "__main__":
    main()
