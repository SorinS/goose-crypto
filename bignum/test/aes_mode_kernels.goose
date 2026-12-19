// The C kernels of the AES modes (cpu::aes_ctr_mode and kin), called
// directly whether or not cpu::aes_modes() routes modes.goose to them,
// against the bitsliced code on the same inputs: every mode and key size,
// every length to 300 and long ones around the eight-block pass, and CTR
// counters that wrap (all 128 bits, the low word into the high, the low 32
// bits alone), with the counter block each leaves. Where the CPU has no
// AES instructions the kernels decline (return 0) and must leave data and
// counter alone. Each case is one check either way, so the count is the
// same on every CPU. hw_paths runs the modes themselves, through the
// kernels where cpu::aes_modes() routes them there.
import std;
import crypto from "../..";
import crypto.bignum;
import crypto.bignum.aes;
import crypto.bignum.modes;
import crypto.bignum.cpu;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; if failures <= 10 { print("FAIL ", what); } }
}

var seed: u64 = 0x9e3779b97f4a7c15;

fn rnd() -> u64 {
    seed ^= seed >> 12;
    seed ^= seed << 25;
    seed ^= seed >> 27;
    return seed * 0x2545f4914f6cdd1d;
}

fn rnd_bytes(n: i64) -> u8[>..] {
    var out: u8[>..] = [];
    for i in n { out.push((rnd() >> 56) as! u8); }
    return out;
}

fn copy(x: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(x);
    return out;
}

// 0 to 300, then around multiples of the eight-block (128-byte) pass.
fn lengths() -> i64[>..] {
    var out: i64[>..] = [];
    for n in 301 { out.push(n); }
    for n in [383, 384, 385, 1023, 1024, 1025, 4096 + 15] { out.push(n); }
    return out;
}

// Mode m's kernel with the instructions' key a (a2 XTS's tweak key)
// against modes.goose with the bitsliced key b (b2) on data pt; cb0 the
// CTR counter block. Modes: 0 CTR, 1 CTR with a 32-bit counter, 2 and 3
// CBC, 4 and 5 CFB, 6 OFB, 7 and 8 XTS (encryption, then decryption).
fn kernel_agrees(m: i64, a: const bignum::Aes&, b: const bignum::Aes&, a2: const bignum::Aes&, b2: const bignum::Aes&,
                 pt: const u8[:], cb0: const u8[:]) {
    let n = pt.len;
    let iv = rnd_bytes(16);
    let sector = rnd();
    var x = copy(pt);
    var y = copy(pt);
    var done = 0;
    if m <= 1 {
        var c1: u8[16] = [0; 16];
        var c2: u8[16] = [0; 16];
        for i in 16 { c1[i] = cb0[i]; c2[i] = cb0[i]; }
        done = cpu::aes_ctr_mode(a.ek, a.rounds, c1, x, m == 1);
        bignum::aes_ctr_xor(b, c2, y, m == 1);
        var same0 = true;
        for i in 16 { if c1[i] != cb0[i] { same0 = false; } }
        check("ctr counter", if done == n { c1 == c2 } else { same0 });
    }
    else if m == 2 { done = cpu::aes_cbc_encrypt_mode(a.ek, a.rounds, iv, x); bignum::cbc_encrypt(b, iv, y); }
    else if m == 3 { done = cpu::aes_cbc_decrypt_mode(a.dk, a.rounds, iv, x); bignum::cbc_decrypt(b, iv, y); }
    else if m == 4 { done = cpu::aes_cfb_mode(a.ek, a.rounds, iv, x, false); bignum::cfb_encrypt(b, iv, y); }
    else if m == 5 { done = cpu::aes_cfb_mode(a.ek, a.rounds, iv, x, true); bignum::cfb_decrypt(b, iv, y); }
    else if m == 6 { done = cpu::aes_ofb_mode(a.ek, a.rounds, iv, x); bignum::ofb_xor(b, iv, y); }
    else {
        let dec = m == 8;
        let t0, t1 = bignum_detail::aes_encrypt_words(a2, sector, 0);
        done = cpu::aes_xts_mode(if dec { a.dk } else { a.ek }, a.rounds, t0, t1, x, dec);
        if dec { bignum::xts_decrypt(b, b2, sector, y); } else { bignum::xts_encrypt(b, b2, sector, y); }
    }
    if done == n { check("kernel", x == y); } else { check("kernel declined", done == 0 && x == pt); }
}

// A counter block about to wrap: 0 all ones, 1 the low word all ones, 2
// the low 32 bits three short of wrapping.
fn edge_counter(which: i64) -> u8[16] {
    var c: u8[16] = [0; 16];
    let r = rnd_bytes(12);
    if which == 0 { for i in 16 { c[i] = 0xff; } }
    else if which == 1 { for i in 8 { c[i] = r[i]; c[8 + i] = 0xff; } }
    else {
        for i in 12 { c[i] = r[i]; }
        c[12] = 0xff; c[13] = 0xff; c[14] = 0xff; c[15] = 0xfd;
    }
    return c;
}

fn main() {
    let hw = cpu::hardware_aes();
    for ksize in [16, 24, 32] {
        let key = rnd_bytes(ksize);
        let key2 = rnd_bytes(ksize);
        let a = bignum_detail::aes_init_with(key, hw);
        let b = bignum::aes_init_soft(key);
        let a2 = bignum_detail::aes_init_with(key2, hw);
        let b2 = bignum::aes_init_soft(key2);
        for n in lengths() {
            let pt = rnd_bytes(n);
            for m in 9 {
                // CBC and XTS take whole blocks only.
                if (m == 2 || m == 3 || m >= 7) && n % 16 != 0 { continue; }
                kernel_agrees(m, a, b, a2, b2, pt, rnd_bytes(16));
            }
        }
        // Counters that wrap: all 128 bits, the low word into the high, and
        // the low 32 bits alone (which leave the other 96 as they are).
        for e in 3 {
            let cb = edge_counter(e);
            for n in [1, 15, 16, 17, 47, 48, 129, 300] {
                let pt = rnd_bytes(n);
                kernel_agrees(0, a, b, a2, b2, pt, cb);
                kernel_agrees(1, a, b, a2, b2, pt, cb);
            }
        }
    }
    print("aes mode kernels: ", checks, " checks, ", failures, " failed");
    assert(failures == 0);
}
