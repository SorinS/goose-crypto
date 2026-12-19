// Tests for the fixed-size, allocation-free SHA-384/512, HMAC and HKDF
// helpers against the slice-returning ones, rsa_public_from_bytes, and the
// _into functions that write into the caller's buffers.
import std;
import crypto from "../..";
import crypto.bignum;
import crypto.bignum.sha256;
import crypto.bignum.sha512;
import crypto.bignum.hmac;
import crypto.bignum.rsa;
import crypto.bignum.ec;
import crypto.bignum.sha3;
import crypto.bignum.mlkem;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; if failures <= 10 { print("FAIL ", what); } }
}

fn eq_slice(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len { if a[i] != b[i] { return false; } }
    return true;
}

fn test_sha_hmac_hkdf() {
    let inputs: const u8[:][3] = ["", "abc", "The quick brown fox jumps over the lazy dog"];
    for s in inputs {
        let h384 = bignum_detail::sha384_48(s);
        let h384_ref = bignum::sha384(s);
        check("sha384_48", eq_slice(h384, h384_ref));

        let h512 = bignum_detail::sha512_64(s);
        let h512_ref = bignum::sha512(s);
        check("sha512_64", eq_slice(h512, h512_ref));

        let h512_256 = bignum::sha512_256(s);
        var st = bignum::sha512_256_init();
        bignum::sha512_update(st, s);
        let h512_256_ref = bignum::sha512_final(st);
        check("sha512_256", eq_slice(h512_256, h512_256_ref));
    }

    let short_key = "short-hmac-key";
    let long_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef!";
    let keys: const u8[:][2] = [short_key, long_key];
    for k in keys {
        check("hmac_sha256_32", eq_slice(bignum_detail::hmac_sha256_32(k, "hello"), bignum::hmac_sha256(k, "hello")));
        check("hmac_sha384_48", eq_slice(bignum_detail::hmac_sha384_48(k, "hello"), bignum::hmac_sha384(k, "hello")));
        check("hmac_sha512_64", eq_slice(bignum_detail::hmac_sha512_64(k, "hello"), bignum::hmac_sha512(k, "hello")));
    }

    // HKDF-Extract and HKDF-Expand zero-alloc slice variants against reference.
    var prk256: u8[32] = [0; 32];
    check("hkdf_extract_into 256", bignum::hkdf_extract_into(256, "salt", "ikm", prk256));
    check("hkdf_extract_into 256 eq", eq_slice(prk256, bignum::hkdf_extract(256, "salt", "ikm")));
    check("hkdf_extract_into bad len", !bignum::hkdf_extract_into(256, "salt", "ikm", prk256[..16]));

    var okm256: u8[80] = [0; 80];
    check("hkdf_expand_into 256", bignum::hkdf_expand_into(256, prk256, "tls13 key", okm256));
    check("hkdf_expand_into 256 eq", eq_slice(okm256, bignum::hkdf_expand(256, prk256, "tls13 key", 80)));

    var prk384: u8[48] = [0; 48];
    check("hkdf_extract_into 384 empty salt", bignum::hkdf_extract_into(384, "", "ikm384", prk384));
    check("hkdf_extract_into 384 eq", eq_slice(prk384, bignum::hkdf_extract(384, "", "ikm384")));

    var okm384: u8[96] = [0; 96];
    check("hkdf_expand_into 384", bignum::hkdf_expand_into(384, prk384, "tls13 iv", okm384));
    check("hkdf_expand_into 384 eq", eq_slice(okm384, bignum::hkdf_expand(384, prk384, "tls13 iv", 96)));
}

fn test_rsa_public_from_bytes() {
    let priv_k = bignum::rsa_generate(1024);
    let pub_ref = bignum::rsa_public(priv_k);
    let n_bytes = bignum::to_bytes_be(bignum::big_of(pub_ref.n), 128);
    let e_bytes = bignum::to_bytes_be(bignum::big_of(pub_ref.e), 3);

    let pub_k, ok = bignum::rsa_public_from_bytes(n_bytes, e_bytes);
    check("rsa_public_from_bytes ok", ok);
    let sig, s_ok = bignum::rsa_sign_pkcs1(priv_k, "goose-crypto test", 256);
    check("rsa_sign_pkcs1 ok", s_ok);
    check("rsa_verify_pkcs1", bignum::rsa_verify_pkcs1(pub_k, "goose-crypto test", sig, 256));

    // Reject too-small modulus and even exponent.
    let bad_n: u8[64] = [0xFF; 64];
    let bad_e: u8[1] = [2];
    let _, ok_small = bignum::rsa_public_from_bytes(bad_n, e_bytes);
    let _, ok_even = bignum::rsa_public_from_bytes(n_bytes, bad_e);
    check("rsa_public_from_bytes small", !ok_small);
    check("rsa_public_from_bytes even", !ok_even);
}

// Each _into against the function it mirrors, and false for a buffer of
// the wrong length or an input the original refuses.
fn test_into() {
    for c in [bignum::p256(), bignum::p384(), bignum::p521()] {
        var sk: u8[>..] = [];
        sk.resize(c.len, 0);
        sk[c.len - 1] = 7;
        var pk: u8[>..] = [];
        pk.resize(1 + 2 * c.len, 0);
        check("ec_public_key_into", bignum::ec_public_key_into(c, sk, pk) && pk == bignum::ec_public_key(c, sk));
        check("ec_public_key_into, short", !bignum::ec_public_key_into(c, sk, pk[1..]));
        var zero: u8[>..] = [];
        zero.resize(c.len, 0);
        check("ec_public_key_into, zero key", !bignum::ec_public_key_into(c, zero, pk));

        var sk2 = copy(sk);
        sk2[c.len - 1] = 9;
        let peer = bignum::ec_public_key(c, sk2);
        var z: u8[>..] = [];
        z.resize(c.len, 0);
        let zr, okz = bignum::ecdh_shared(c, sk, peer);
        check("ecdh_shared_into", okz && bignum::ecdh_shared_into(c, sk, peer, z) && z == zr);
        check("ecdh_shared_into, bad peer", !bignum::ecdh_shared_into(c, sk, peer[1..], z));

        var sig: u8[>..] = [];
        sig.resize(2 * c.len, 0);
        check("ecdsa_sign_into", bignum::ecdsa_sign_into(c, sk, "msg", sig) && sig == bignum::ecdsa_sign(c, sk, "msg"));
        check("ecdsa_sign_into, short", !bignum::ecdsa_sign_into(c, sk, "msg", sig[1..]));
        var der: u8[>..] = [];
        der.resize(sig.len + 9, 0);
        let n = bignum::ecdsa_sig_to_der_into(sig, der);
        check("ecdsa_sig_to_der_into", n > 0 && der[..n] == bignum::ecdsa_sig_to_der(sig));
        check("ecdsa_sig_to_der_into, short", bignum::ecdsa_sig_to_der_into(sig, der[..n - 1]) == -1);
        var raw: u8[>..] = [];
        raw.resize(2 * c.len, 0);
        check("ecdsa_sig_from_der_into", bignum::ecdsa_sig_from_der_into(c, der[..n], raw) && raw == sig);
        check("ecdsa_sig_from_der_into, bad", !bignum::ecdsa_sig_from_der_into(c, der[1..n], raw));
    }

    for bits in [224, 256, 384, 512] {
        var h: u8[64] = [0; 64];
        check("sha3_into", bignum::sha3_into(bits, "abc", h[..bits / 8]) && h[..bits / 8] == bignum::sha3(bits, "abc"));
        check("sha3_into, wrong length", !bignum::sha3_into(bits, "abc", h[..bits / 8 - 1]));
    }

    var seed: u8[64] = [3; 64];
    for k in [2, 3, 4] {
        let ek, dk = bignum::mlkem_keys_from_seed(k, seed);
        var ek2: u8[>..] = [];
        ek2.resize(bignum::mlkem_ek_len(k), 0);
        var dk2: u8[>..] = [];
        dk2.resize(bignum::mlkem_dk_len(k), 0);
        check("mlkem_keys_from_seed_into", bignum::mlkem_keys_from_seed_into(k, seed, ek2, dk2) && ek2 == ek && dk2 == dk);
        check("mlkem_keys_from_seed_into, short", !bignum::mlkem_keys_from_seed_into(k, seed, ek2[1..], dk2));
        let m: u8[32] = [5; 32];
        let key, ct, ok = bignum::mlkem_encaps_with(k, ek, m);
        var key2: u8[32] = [0; 32];
        var ct2: u8[>..] = [];
        ct2.resize(bignum::mlkem_ct_len(k), 0);
        check("mlkem_encaps_with_into", ok && bignum::mlkem_encaps_with_into(k, ek, m, key2, ct2) && key2[..] == key && ct2 == ct);
        check("mlkem_encaps_with_into, bad ek", !bignum::mlkem_encaps_with_into(k, ek[1..], m, key2, ct2));
        var key3: u8[32] = [0; 32];
        check("mlkem_decaps_dk_into", bignum::mlkem_decaps_dk_into(k, dk, ct, key3) && key3[..] == key);
        check("mlkem_decaps_dk_into, short", !bignum::mlkem_decaps_dk_into(k, dk, ct, key3[..31]));
    }
}

fn main() {
    test_sha_hmac_hkdf();
    test_rsa_public_from_bytes();
    test_into();
    print(checks, " checks, ", failures, " failures");
    if failures > 0 { ::exit(1); }
}
