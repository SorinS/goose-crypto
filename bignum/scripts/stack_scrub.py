#!/usr/bin/env python3
"""How deep the secret operations write into the stack, and whether
ct_scrub_stack's default wipes all of it, on this machine and C compiler.

For each operation, run once first (a first call can do one-time work,
such as the first random salt), a C probe paints 512 KiB below main's
frame, the operation runs from main, and the probe finds the lowest byte it changed:
the depth. Then the paint again, the operation, ct_scrub_stack() and the
probe once more: a byte down to that depth that is neither paint nor zero
is the operation's, left behind. The top HEADER bytes are left out: they
are ct_scrub_stack's own frame record, the return address and the
caller's saved registers, which its prologue writes over whatever was
there.

    python3 scripts/stack_scrub.py [--goose PATH] [--cc CC] [--bytes N] [--keep DIR]

--bytes wipes N bytes instead of the default (0 shows what is left without
a scrub).

The probe is GCC/clang C (an empty asm statement keeps its reads), so MSVC
is not covered. The compiler is --goose, else $GOOSE, else `goose` on PATH,
else ../goose.git/build/goose beside goose-crypto.git. Exit status 1 when
an operation goes deeper than the default or leaves bytes behind.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
DEFAULT = 131072
HEADER = 64

PROBE_C = r"""
#include <stdint.h>
#include <string.h>
#define N (512 * 1024)
/* 0: paint N bytes below the caller with 0xA5. 1: how far down from the
   caller something has written since. 2: the bytes from `from` down to
   `to` below the caller that are neither paint nor zero. */
__attribute__((noinline)) int64_t probe(int64_t mode, int64_t from, int64_t to) {
    uint8_t buf[N];
    uint8_t *p = buf;
    __asm__ __volatile__("" : "+r"(p));
    if (mode == 0) { memset(p, 0xA5, N); __asm__ __volatile__("" : : "r"(p) : "memory"); return 0; }
    if (mode == 1) { int64_t i = 0; while (i < N && p[i] == 0xA5) i++; return N - i; }
    int64_t c = 0;
    for (int64_t i = N - to; i < N - from; i++) c += p[i] != 0xA5 && p[i] != 0;
    return c;
}
"""

PROBE_GOOSE = r"""
import std;
import crypto from "@ROOT@";
import crypto.bignum;
import crypto.bignum.ct;
import crypto.bignum.ed25519;
import crypto.bignum.x25519;
import crypto.bignum.ec;
import crypto.bignum.rsa;
import crypto.bignum.mlkem;
import crypto.bignum.hmac;

extern fn probe(mode: i64, from: i64, to: i64) -> i64 = "probe";

var sink = 0;

fn main() {
    let seed: u8[32] = [7; 32];
    let s48: u8[48] = [7; 48];
    var s66: u8[66] = [0; 66];
    s66[1] = 1; s66[65] = 7;
    let msg = "attack at dawn";
    let peer = bignum::x25519_base(seed);
    let p256 = bignum::p256();
    let p384 = bignum::p384();
    let p521 = bignum::p521();
    let pub = bignum::ec_public_key(p256, seed);
    let rsa = bignum::rsa_generate(2048);
    let ks: u8[64] = [3; 64];
    let m: u8[32] = [9; 32];
    let ek, dk = bignum::mlkem_keys_from_seed(3, ks);
    let kk, ct, ok = bignum::mlkem_encaps_with(3, ek, m);
    var d = 0;
@OPS@
    print("sink ", sink);
}
"""

# name: one statement that runs the operation and uses its result
OPS = [
    ("ed25519_sign", "sink += bignum::ed25519_sign(seed, msg)[0];"),
    ("x25519", "sink += bignum::x25519(seed, peer)[0];"),
    ("ecdsa_sign P-256", "sink += bignum::ecdsa_sign(p256, seed, msg).len;"),
    ("ecdsa_sign P-384", "sink += bignum::ecdsa_sign(p384, s48, msg).len;"),
    ("ecdsa_sign P-521", "sink += bignum::ecdsa_sign(p521, s66, msg).len;"),
    ("ecdh P-256", "{ let s, o = bignum::ecdh_shared(p256, seed, pub); sink += s.len; }"),
    ("rsa_sign_pss 2048", "{ let s, o = bignum::rsa_sign_pss(rsa, msg); sink += s.len; }"),
    ("rsa_generate 2048", "{ let k = bignum::rsa_generate(2048); sink += k.n.len; }"),
    ("mlkem768 keygen", "{ let e, k = bignum::mlkem_keys_from_seed(3, ks); sink += e.len; }"),
    ("mlkem768 decaps", "{ let s, o = bignum::mlkem_decaps_dk(3, dk, ct); sink += s.len; }"),
    ("hmac_sha256", "sink += bignum::hmac_sha256(seed, msg).len;"),
]


def find_goose(given):
    if given:
        return given
    if os.environ.get("GOOSE"):
        return os.environ["GOOSE"]
    return shutil.which("goose") or os.path.join(ROOT, "..", "goose.git", "build", "goose")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--goose", default="")
    ap.add_argument("--cc", default=os.environ.get("CC", "cc"))
    ap.add_argument("--bytes", type=int, default=DEFAULT, help="what ct_scrub_stack wipes")
    ap.add_argument("--keep", default="", help="build in this directory and keep it")
    args = ap.parse_args()

    work = args.keep or tempfile.mkdtemp(prefix="stack_scrub")
    os.makedirs(work, exist_ok=True)
    ops = "\n".join(
        f'    {stmt}\n'
        f'    probe(0, 0, 0); {stmt} d = probe(1, 0, 0);\n'
        f'    probe(0, 0, 0); {stmt} bignum::ct_scrub_stack({args.bytes}); print("{name}\\t", d, "\\t", probe(2, {HEADER}, d));'
        for name, stmt in OPS)
    open(os.path.join(work, "probe.goose"), "w").write(
        PROBE_GOOSE.replace("@ROOT@", ROOT).replace("@OPS@", ops))
    open(os.path.join(work, "probe.c"), "w").write(PROBE_C)
    run = lambda cmd: subprocess.run(cmd, cwd=work, check=True)
    run([find_goose(args.goose), "--standalone", "-o", "prog.c", "probe.goose"])
    run([args.cc, "-O2", "-w", "-o", "prog", "prog.c", "probe.c", "-lm", "-pthread"])
    out = subprocess.run([os.path.join(work, "prog")], capture_output=True, text=True, check=True).stdout

    bad = 0
    print(f"{'operation':20} {'depth':>8}  left after ct_scrub_stack()")
    for line in out.splitlines():
        if line.startswith("sink "):
            continue
        name, depth, left = line.split("\t")
        depth, left = int(depth), int(left)
        flag = ""
        if depth > args.bytes:
            flag = f"  deeper than {args.bytes}"
        if left:
            flag += f"  {left} bytes left"
        bad += bool(flag)
        print(f"{name:20} {depth:8}  {left}{flag}")
    if not args.keep:
        shutil.rmtree(work)
    print("ok" if not bad else f"{bad} operations not covered")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
