// x509.keys: private and public keys in their DER forms, and signing.
// Parsing and marshalling PKCS #8 (RSA, EC, Ed25519, Ed448, X448, ML-DSA,
// SLH-DSA, DSA), SEC 1 (EC, the NIST and brainpool curves), PKCS #1 (RSA)
// and SubjectPublicKeyInfo, as Go's x509 Parse/Marshal functions do; key
// generation; and signatures in the forms X.509 and TLS carry them (ECDSA
// and DSA as DER), with their AlgorithmIdentifiers.
//
// ML-DSA private keys are their 32-byte seed (RFC 9881). PKCS #8 carries
// the seed alone ([0] IMPLICIT OCTET STRING, what Go and this package
// write) or the seed with the expanded key (openssl's default, read only
// when the two agree); the expanded key without its seed is refused, as
// Go refuses it. ML-KEM keys (RFC 9935, for CMS recipients; they do not
// sign) are read in each of PKCS #8's three forms, the 64-byte seed, the
// expanded key, or both (openssl's default, read when they agree), and
// written as the seed when known. DSA keys go beyond Go, which has no DSA
// private keys in x509: PKCS #8 and openssl's "DSA PRIVATE KEY" are read,
// PKCS #8 written. Ed448 and X448 keys (RFC 8410) are their 57-byte seed
// and 56-byte private key in an OCTET STRING, as Ed25519's are; a
// OneAsymmetricKey's public key beside them is passed over.

namespace x509;

import std;
import x509;
import asn1;
import bignum;
import bignum.rsa;
import bignum.ec;
import bignum.ed25519;
import bignum.ed448;
import bignum.x448;
import bignum.mldsa;
import bignum.slhdsa;
import bignum.mlkem;
import bignum.ffdh;
import bignum.sha3;
import bignum.ct;
import bignum.dsa;
import bignum.hmac;
import os;

// A private key of one of the KEY_* types: an EC scalar (big-endian, the
// curve's length), an Ed25519 or ML-DSA seed, a DSA key, or an RSA key.
// An ML-KEM key is its expanded decapsulation key kem_dk, with the 64-byte
// seed d || z it came from in kem_seed when known (empty otherwise).
// An SLH-DSA key is its 4n bytes SK.seed || SK.prf || PK.seed || PK.root
// in slh. An Ed448 key is its 57-byte seed, an X448 key its 56 bytes, in
// key448.
//
// A key held elsewhere (a TPM's, a PKCS#11 token's, a remote service's) is
// its SubjectPublicKeyInfo in spki and nothing else: external_key makes
// one. It stands for that key wherever a configuration takes a key, and the
// signing is done by a signer passed to the call that signs (see
// sign_data); sign and sign_digest refuse it.
struct PrivateKey { kind: i64, ec_sk: u8[..66], seed: u8[32], dsa: bignum::DsaKey, rsa: bignum::RsaPrivateKey,
                    kem_seed: u8[..64], kem_dk: u8[..3168], slh: u8[..128], key448: u8[..57], spki: u8[..3000] = [] }

fn empty_key() -> PrivateKey {
    PrivateKey { kind: KEY_UNKNOWN, ec_sk: [], seed: [0; 32], dsa: bignum::DsaKey { .. },
                 rsa: bignum::RsaPrivateKey { .. },
                 kem_seed: [], kem_dk: [], slh: [], key448: [] }
}

fn curve_oid(kind: i64) -> const u8[:] {
    if kind == KEY_EC_P256 { "1.2.840.10045.3.1.7" } else if kind == KEY_EC_P384 { "1.3.132.0.34" }
    else if kind == KEY_EC_P224 { "1.3.132.0.33" } else if kind == KEY_EC_BP256 { "1.3.36.3.3.2.8.1.1.7" }
    else if kind == KEY_EC_BP384 { "1.3.36.3.3.2.8.1.1.11" } else if kind == KEY_EC_BP512 { "1.3.36.3.3.2.8.1.1.13" }
    else if kind == KEY_EC_SECP256K1 { "1.3.132.0.10" }
    else { "1.3.132.0.35" }
}

// A new key from the OS's entropy; `bits` is the modulus size of RSA
// keys and the size of p for DSA keys (with a 256-bit q; 160 bits for p
// of 1024, which takes nothing larger).
fn generate_key(kind: i64, bits: i64 = 2048) -> PrivateKey {
    var k = empty_key();
    k.kind = kind;
    if kind == KEY_RSA {
        k.rsa = bignum::rsa_keygen(bits);
    } else if is_mldsa(kind) {
        let seed, pk = bignum::mldsa_keygen(mldsa_set(kind));
        for i in 32 { k.seed[i] = seed[i]; }
    } else if is_slhdsa(kind) {
        let sk, pk = bignum::slhdsa_keygen(slhdsa_set(kind));
        k.slh.append(sk);
    } else if x509_detail::is_mlkem(kind) {
        let seed, ek = bignum::mlkem_keygen(x509_detail::mlkem_k(kind));
        let dk, ek2 = bignum::mlkem_key_from_seed(x509_detail::mlkem_k(kind), seed);
        k.kem_seed.append(seed);
        k.kem_dk.append(dk);
    } else if kind == KEY_DSA {
        let p, q, g = bignum::dsa_generate_parameters(bits, if bits == 1024 { 160 } else { 256 });
        let dk, ok = bignum::dsa_keygen(p, q, g);
        assert(ok);
        k.dsa = dk;
    } else if kind == KEY_ED25519 {
        let seed, pk = bignum::ed25519_keygen();
        for i in 32 { k.seed[i] = seed[i]; }
    } else if kind == KEY_ED448 {
        let seed, pk = bignum::ed448_keygen();
        k.key448.append(seed);
    } else if kind == KEY_X448 {
        let sk, pk = bignum::x448_keygen();
        k.key448.append(sk);
    } else {
        assert(is_ec(kind));
        let c = curve_of_key(kind);
        let sk, pk = bignum::ec_keygen(c);
        k.ec_sk.append(sk);
    }
    return k;
}

// --- Parsing ----------------------------------------------------------------

fn x509_detail::parse_rsa_private(k: x509::PrivateKey&, d: const u8[:], t: asn1::Tlv) -> bool {
    let f, ok = asn1::children_of(d, t, asn1::SEQUENCE);
    if !ok || f.len != 9 { return false; }
    let v, okv = asn1::read_i64(d, f[0]);
    if !okv || v != 0 { return false; }                  // two-prime keys only
    let n, ok1 = asn1::read_uint(d, f[1]);
    let e, ok2 = asn1::read_uint(d, f[2]);
    let dd, ok3 = asn1::read_uint(d, f[3]);
    let p, ok4 = asn1::read_uint(d, f[4]);
    let q, ok5 = asn1::read_uint(d, f[5]);
    if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 { return false; }
    let rk, okk = bignum::rsa_key_from_bytes(n, e, dd, p, q);    // in constant time
    if !okk { return false; }
    k.rsa = rk;
    k.kind = x509::KEY_RSA;
    return true;
}

// ECPrivateKey ::= SEQUENCE { 1, privateKey OCTET STRING, [0] curve OPTIONAL, [1] public OPTIONAL }
fn x509_detail::parse_ec_private(k: x509::PrivateKey&, d: const u8[:], t: asn1::Tlv, curve: i64) -> bool {
    let f, ok = asn1::children_of(d, t, asn1::SEQUENCE);
    if !ok || f.len < 2 || f.len > 4 { return false; }
    let v, okv = asn1::read_i64(d, f[0]);
    let sk, oks = asn1::read_octets(d, f[1]);
    if !okv || v != 1 || !oks { return false; }
    var kind = curve;
    for x in f[2..] {
        if x.tag == asn1::ctx(0, true) {
            let o, oko = asn1::explicit(d, x);
            let named = ec_named_curve(d, o);
            if named == x509::KEY_UNKNOWN || (kind != x509::KEY_UNKNOWN && kind != named) { return false; }
            kind = named;
        } else if x.tag != asn1::ctx(1, true) {
            return false;
        }
    }
    if !x509::is_ec(kind) { return false; }
    let c = x509::curve_of_key(kind);
    if sk.len != c.len { return false; }
    let scalar, okc = bignum::ec_scalar(c, sk);
    if !okc { return false; }
    k.ec_sk.clear();
    k.ec_sk.append(sk);
    k.kind = kind;
    return true;
}

// ML-DSA-PrivateKey ::= CHOICE { seed [0] IMPLICIT OCTET STRING (SIZE (32)),
// expandedKey OCTET STRING, both SEQUENCE { seed, expandedKey } }.
fn x509_detail::parse_mldsa_private(k: x509::PrivateKey&, d: const u8[:], t: asn1::Tlv, set: i64) -> bool {
    var seed: u8[>..] = [];
    if t.tag == asn1::ctx(0, false) {
        seed.append(d[t.off..t.end]);
    } else if t.tag == asn1::SEQUENCE {
        let f, ok = asn1::children(d, t);
        if !ok || f.len != 2 { return false; }
        let s, ok1 = asn1::read_octets(d, f[0]);
        let e, ok2 = asn1::read_octets(d, f[1]);
        if !ok1 || !ok2 || s.len != 32 || e.len != bignum::mldsa_sk_len(set) { return false; }
        if bignum::mldsa_expand_key(set, s) != e { return false; }
        seed.append(s);
    } else {
        return false;
    }
    if seed.len != 32 { return false; }
    for i in 32 { k.seed[i] = seed[i]; }
    k.kind = x509::mldsa_kind(set);
    return true;
}

// ML-KEM-PrivateKey (RFC 9935) ::= CHOICE { seed [0] IMPLICIT OCTET STRING
// (SIZE (64)), expandedKey OCTET STRING, both SEQUENCE { seed, expandedKey } }:
// both only when the seed gives that key; the expanded key alone when the
// hash of its encapsulation key inside it checks.
fn x509_detail::parse_mlkem_private(k: x509::PrivateKey&, d: const u8[:], t: asn1::Tlv, n: i64) -> bool {
    var seed: u8[>..] = [];
    var dk:   u8[>..] = [];
    if t.tag == asn1::ctx(0, false) {
        seed.append(d[t.off..t.end]);
    } else if t.tag == asn1::OCTET_STRING {
        dk.append(d[t.off..t.end]);
    } else if t.tag == asn1::SEQUENCE {
        let f, ok = asn1::children(d, t);
        if !ok || f.len != 2 { return false; }
        let s, ok1 = asn1::read_octets(d, f[0]);
        let e, ok2 = asn1::read_octets(d, f[1]);
        if !ok1 || !ok2 { return false; }
        seed.append(s);
        dk.append(e);
    } else {
        return false;
    }
    if seed.len > 0 {
        if seed.len != 64 { return false; }
        let full, ek = bignum::mlkem_key_from_seed(n, seed);
        if dk.len > 0 && (dk.len != full.len || bignum::ct_eq_bytes(dk, full) != 1) { return false; }
        dk.clear();
        dk.append(full);
    } else {
        if dk.len != bignum::mlkem_dk_len(n) { return false; }
        let h = bignum::sha3(256, dk[384 * n..768 * n + 32]);
        if h[..] != dk[768 * n + 32..768 * n + 64] { return false; }
    }
    k.kem_seed.clear();
    k.kem_seed.append(seed);
    k.kem_dk.clear();
    k.kem_dk.append(dk);
    k.kind = mlkem_kind(n);
    return true;
}

// A DSA key from its parameters and x, with y = g^x mod p.
fn dsa_private(k: PrivateKey&, p: const u8[:], q: const u8[:], g: const u8[:], x: const u8[:], y: const u8[:] = "") -> bool {
    let pub, okp = bignum::dsa_key_from(p, q, g, g);    // checks p, q and g first
    if !okp || x.len > q.len { return false; }
    let gx = bignum::ffdh_modexp(g, x, p);
    if y.len > 0 && bignum::cmp(bignum::from_bytes_be(gx), bignum::from_bytes_be(y)) != 0 { return false; }
    let dk, ok = bignum::dsa_key_from(p, q, g, gx, x);
    if !ok { return false; }
    k.dsa = dk;
    k.kind = KEY_DSA;
    return true;
}

// DSAPrivateKey (openssl's "DSA PRIVATE KEY") ::= SEQUENCE { 0, p, q, g, y, x }.
fn x509_detail::parse_dsa_legacy(k: x509::PrivateKey&, d: const u8[:], f: const asn1::Tlv[:]) -> bool {
    let v, okv = asn1::read_i64(d, f[0]);
    let p, ok1 = asn1::read_uint(d, f[1]);
    let q, ok2 = asn1::read_uint(d, f[2]);
    let g, ok3 = asn1::read_uint(d, f[3]);
    let y, ok4 = asn1::read_uint(d, f[4]);
    let x, ok5 = asn1::read_uint(d, f[5]);
    if !okv || v != 0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 { return false; }
    return x509::dsa_private(k, p, q, g, x, y);
}

// A private key in PKCS #8, SEC 1, PKCS #1 or openssl's DSA DER
// (ParsePKCS8PrivateKey, ParseECPrivateKey and ParsePKCS1PrivateKey in one),
// and OK; ERR_MALFORMED, or ERR_UNSUPPORTED_ALGORITHM for a key of a kind or
// curve x509 does not know.
fn parse_private_key(d: const u8[:]) -> PrivateKey, i64 {
    var k = empty_key();
    let top, ok = asn1::parse(d);
    let f, okf = asn1::children_of(d, top, asn1::SEQUENCE);
    if !ok || !okf || f.len < 2 { return k, ERR_MALFORMED; }
    if f.len >= 3 && f[1].tag == asn1::SEQUENCE && f[2].tag == asn1::OCTET_STRING {
        // PrivateKeyInfo: version 0 (or 1 with a public key), algorithm, key.
        let alg, oka = asn1::children(d, f[1]);
        if !oka || alg.len < 1 { return k, ERR_MALFORMED; }
        // SLH-DSA's privateKey holds the 4n key bytes themselves (RFC 9909),
        // no inner encoding. PK.root is taken as it is: checking it against
        // the seeds would cost a key generation (bignum::slhdsa_check_key).
        let slh = x509_detail::slhdsa_set_of_oid(d, alg[0]);
        if slh != 0 {
            let raw = d[f[2].off..f[2].end];
            if alg.len != 1 || raw.len != bignum::slhdsa_sk_len(slh) { return k, ERR_MALFORMED; }
            k.slh.append(raw);
            k.kind = slhdsa_kind(slh);
            return k, OK;
        }
        let inner, oki = asn1::read(d, f[2].off, f[2].end);
        if !oki || inner.end != f[2].end { return k, ERR_MALFORMED; }
        if asn1::oid_is(d, alg[0], "1.2.840.113549.1.1.1") {
            if alg.len != 2 || !asn1::read_null(d, alg[1]) { return k, ERR_MALFORMED; }
            let okr = x509_detail::parse_rsa_private(k, d, inner);
            return k, if okr { OK } else { ERR_MALFORMED };
        }
        if asn1::oid_is(d, alg[0], "1.3.101.112") {
            let seed, okseed = asn1::read_octets(d, inner);
            if alg.len != 1 || !okseed || seed.len != 32 { return k, ERR_MALFORMED; }
            for i in 32 { k.seed[i] = seed[i]; }
            k.kind = KEY_ED25519;
            return k, OK;
        }
        if asn1::oid_is(d, alg[0], "1.3.101.113") || asn1::oid_is(d, alg[0], "1.3.101.111") {
            let ed = asn1::oid_is(d, alg[0], "1.3.101.113");
            let raw, okraw = asn1::read_octets(d, inner);
            if alg.len != 1 || !okraw || raw.len != (if ed { 57 } else { 56 }) { return k, ERR_MALFORMED; }
            k.key448.append(raw);
            k.kind = if ed { KEY_ED448 } else { KEY_X448 };
            return k, OK;
        }
        let kem = x509_detail::mlkem_k_of_oid(d, alg[0]);
        if kem != 0 {
            if alg.len != 1 { return k, ERR_MALFORMED; }
            let okk = x509_detail::parse_mlkem_private(k, d, inner, kem);
            return k, if okk { OK } else { ERR_MALFORMED };
        }
        let set = x509_detail::mldsa_set_of_oid(d, alg[0]);
        if set != 0 {
            if alg.len != 1 { return k, ERR_MALFORMED; }
            let okm = x509_detail::parse_mldsa_private(k, d, inner, set);
            return k, if okm { OK } else { ERR_MALFORMED };
        }
        if asn1::oid_is(d, alg[0], "1.2.840.10040.4.1") {
            if alg.len != 2 { return k, ERR_MALFORMED; }
            let p, q, g, okp = x509_detail::dss_parms(d, alg[1]);
            let x, okx = asn1::read_uint(d, inner);
            if !okp || !okx { return k, ERR_MALFORMED; }
            let okd = dsa_private(k, p, q, g, x);
            return k, if okd { OK } else { ERR_MALFORMED };
        }
        if asn1::oid_is(d, alg[0], "1.2.840.10045.2.1") && alg.len == 2 {
            let curve = x509_detail::ec_named_curve(d, alg[1]);
            if curve == KEY_UNKNOWN { return k, ERR_UNSUPPORTED_ALGORITHM; }
            let oke = x509_detail::parse_ec_private(k, d, inner, curve);
            return k, if oke { OK } else { ERR_MALFORMED };
        }
        return k, ERR_UNSUPPORTED_ALGORITHM;
    }
    if f.len == 9 { let okr = x509_detail::parse_rsa_private(k, d, top); return k, if okr { OK } else { ERR_MALFORMED }; }
    if f.len == 6 { let okd = x509_detail::parse_dsa_legacy(k, d, f); return k, if okd { OK } else { ERR_MALFORMED }; }
    if f[1].tag == asn1::OCTET_STRING { let oke = x509_detail::parse_ec_private(k, d, top, KEY_UNKNOWN); return k, if oke { OK } else { ERR_MALFORMED }; }
    return k, ERR_MALFORMED;
}

// The first private key in a PEM text ("PRIVATE KEY", "EC PRIVATE KEY",
// "RSA PRIVATE KEY" or "DSA PRIVATE KEY"), and OK; else the error of the
// last block that held one, or ERR_MALFORMED.
fn parse_private_key_pem(text: const u8[:]) -> PrivateKey, i64 {
    let ders, ok = asn1::pem_decode(text, "");
    var e = ERR_MALFORMED;
    for d in ders {
        let k, ek = parse_private_key(d);
        if ek == OK { return k, OK; }
        e = ek;
    }
    return empty_key(), e;
}

// --- Marshalling ------------------------------------------------------------

fn x509_detail::seq(out: u8[>..]&, content: const u8[:]) { asn1::put(out, asn1::SEQUENCE, content); }

// The public key as its subjectPublicKey contents: RSAPublicKey DER, the
// uncompressed EC point, the Ed25519, Ed448, X448 or ML-DSA key, or the DSA
// INTEGER y.
fn public_key_bytes(k: const PrivateKey&) -> u8[>..] {
    var out: u8[>..] = [];
    if is_external(k) {
        let t, ok = asn1::parse(k.spki);
        let p, okc = asn1::children(k.spki, t);
        let bits, unused, okb = asn1::read_bits(k.spki, p[1]);
        out.append(bits);
    } else if k.kind == KEY_RSA {
        var body: u8[>..] = [];
        asn1::put_uint(body, bignum::rsa_n(k.rsa));
        asn1::put_uint(body, bignum::rsa_e(k.rsa));
        x509_detail::seq(out, body);
    } else if k.kind == KEY_ED25519 {
        out.append(bignum::ed25519_public(k.seed));
    } else if k.kind == KEY_ED448 {
        out.append(bignum::ed448_public(k.key448));
    } else if k.kind == KEY_X448 {
        out.append(bignum::x448_base(k.key448));
    } else if is_mldsa(k.kind) {
        out = bignum::mldsa_public_key(mldsa_set(k.kind), k.seed);
    } else if is_slhdsa(k.kind) {
        out = bignum::slhdsa_public_key(slhdsa_set(k.kind), k.slh);
    } else if x509_detail::is_mlkem(k.kind) {
        let n = x509_detail::mlkem_k(k.kind);
        out.append(k.kem_dk[384 * n..768 * n + 32]);       // ek, inside dk
    } else if k.kind == KEY_DSA {
        asn1::put_uint(out, bignum::dsa_y(k.dsa));
    } else {
        let c = curve_of_key(k.kind);
        out = bignum::ec_public_key(c, k.ec_sk);
    }
    return out;
}

fn mldsa_oid(set: i64) -> const u8[:] {
    if set == 44 { "2.16.840.1.101.3.4.3.17" } else if set == 65 { "2.16.840.1.101.3.4.3.18" } else { "2.16.840.1.101.3.4.3.19" }
}

// The public key's AlgorithmIdentifier.
fn x509_detail::key_alg_id(k: const x509::PrivateKey&) -> u8[>..] {
    let kind = k.kind;
    var body: u8[>..] = [];
    if x509::is_external(k) {
        let t, ok = asn1::parse(k.spki);
        let p, okc = asn1::children(k.spki, t);
        var out: u8[>..] = [];
        out.append(k.spki[p[0].start..p[0].end]);
        return out;
    }
    if kind == x509::KEY_RSA {
        asn1::put_oid(body, "1.2.840.113549.1.1.1");
        asn1::put_null(body);
    } else if kind == x509::KEY_ED25519 {
        asn1::put_oid(body, "1.3.101.112");
    } else if kind == x509::KEY_ED448 {
        asn1::put_oid(body, "1.3.101.113");
    } else if kind == x509::KEY_X448 {
        asn1::put_oid(body, "1.3.101.111");
    } else if x509::is_mldsa(kind) {
        asn1::put_oid(body, x509::mldsa_oid(x509::mldsa_set(kind)));
    } else if x509::is_slhdsa(kind) {
        asn1::put_oid(body, slhdsa_oid(x509::slhdsa_set(kind)));
    } else if is_mlkem(kind) {
        asn1::put_oid(body, mlkem_oid(mlkem_k(kind)));
    } else if kind == x509::KEY_DSA {
        asn1::put_oid(body, "1.2.840.10040.4.1");
        var params: u8[>..] = [];
        asn1::put_uint(params, bignum::dsa_p(k.dsa));
        asn1::put_uint(params, bignum::dsa_q(k.dsa));
        asn1::put_uint(params, bignum::dsa_g(k.dsa));
        seq(body, params);
    } else {
        asn1::put_oid(body, "1.2.840.10045.2.1");
        asn1::put_oid(body, x509::curve_oid(kind));
    }
    var out: u8[>..] = [];
    seq(out, body);
    return out;
}

// SubjectPublicKeyInfo (MarshalPKIXPublicKey).
fn marshal_public_key(k: const PrivateKey&) -> u8[>..] {
    if is_external(k) { var out: u8[>..] = []; out.append(k.spki); return out; }
    var body = x509_detail::key_alg_id(k);
    asn1::put_bits(body, public_key_bytes(k));
    var out: u8[>..] = [];
    x509_detail::seq(out, body);
    return out;
}

// RSAPrivateKey (MarshalPKCS1PrivateKey). False, writing nothing, for a
// key that is not RSA, is held elsewhere, or lacks its primes (PKCS #1
// holds them).
fn marshal_pkcs1(k: const PrivateKey&) -> u8[>..], bool {
    if k.kind != KEY_RSA || is_external(k) || !bignum::rsa_has_primes(k.rsa) { return [], false; }
    var body: u8[>..] = [];
    asn1::put_i64(body, 0);
    asn1::put_uint(body, bignum::rsa_n(k.rsa));
    asn1::put_uint(body, bignum::rsa_e(k.rsa));
    asn1::put_uint(body, bignum::rsa_d(k.rsa));
    asn1::put_uint(body, bignum::rsa_p(k.rsa));
    asn1::put_uint(body, bignum::rsa_q(k.rsa));
    asn1::put_uint(body, bignum::rsa_dp(k.rsa));
    asn1::put_uint(body, bignum::rsa_dq(k.rsa));
    asn1::put_uint(body, bignum::rsa_qinv(k.rsa));
    var out: u8[>..] = [];
    x509_detail::seq(out, body);
    return out, true;
}

// ECPrivateKey (MarshalECPrivateKey): with the curve when standalone,
// without it inside PKCS #8; the public key always.
fn x509_detail::marshal_ec(k: const x509::PrivateKey&, with_curve: bool) -> u8[>..] {
    assert(x509::is_ec(k.kind));
    var body: u8[>..] = [];
    asn1::put_i64(body, 1);
    asn1::put_octets(body, k.ec_sk);
    if with_curve {
        var o: u8[>..] = [];
        asn1::put_oid(o, x509::curve_oid(k.kind));
        asn1::put(body, asn1::ctx(0, true), o);
    }
    var pk: u8[>..] = [];
    asn1::put_bits(pk, x509::public_key_bytes(k));
    asn1::put(body, asn1::ctx(1, true), pk);
    var out: u8[>..] = [];
    seq(out, body);
    return out;
}

// ECPrivateKey with its curve; false, writing nothing, for a key that is
// not EC or is held elsewhere.
fn marshal_sec1(k: const PrivateKey&) -> u8[>..], bool {
    if !is_ec(k.kind) || is_external(k) { return [], false; }
    return x509_detail::marshal_ec(k, true), true;
}

// PrivateKeyInfo (MarshalPKCS8PrivateKey). False, writing nothing, for a
// key held elsewhere (it has no private part here) or an RSA key without
// its primes.
fn marshal_pkcs8(k: const PrivateKey&) -> u8[>..], bool {
    if is_external(k) { return [], false; }
    var body: u8[>..] = [];
    asn1::put_i64(body, 0);
    body.append(x509_detail::key_alg_id(k));
    var inner: u8[>..] = [];
    if k.kind == KEY_RSA {
        let p1, ok = marshal_pkcs1(k);
        if !ok { return [], false; }
        inner = copy(p1);
    }
    else if k.kind == KEY_ED25519 { asn1::put_octets(inner, k.seed); }
    else if k.kind == KEY_ED448 || k.kind == KEY_X448 { asn1::put_octets(inner, k.key448); }
    else if is_mldsa(k.kind) { asn1::put(inner, asn1::ctx(0, false), k.seed); }
    else if is_slhdsa(k.kind) { inner.append(k.slh); }
    else if x509_detail::is_mlkem(k.kind) {
        // The seed alone when known (as Go writes it), else the expanded key.
        if k.kem_seed.len == 64 { asn1::put(inner, asn1::ctx(0, false), k.kem_seed); } else { asn1::put_octets(inner, k.kem_dk); }
    }
    else if k.kind == KEY_DSA { asn1::put_uint(inner, bignum::dsa_x(k.dsa)); }
    else { inner = x509_detail::marshal_ec(k, false); }
    asn1::put_octets(body, inner);
    var out: u8[>..] = [];
    x509_detail::seq(out, body);
    return out, true;
}

// --- Signing ------------------------------------------------------------------

// The signature algorithm a key signs with by default: PKCS #1 v1.5 with
// SHA-256 for RSA (as Go), ECDSA with the curve's hash (SHA-256 for P-224,
// as Go; SHA-256, -384 and -512 for brainpoolP256r1, P384r1 and P512r1),
// Ed25519, Ed448, ML-DSA of the key's set, DSA with SHA-256 (as openssl).
// SIG_UNKNOWN for a key that does not sign (ML-KEM, X448).
fn default_sig(kind: i64) -> i64, i64 {
    if kind == KEY_RSA { return SIG_RSA_PKCS1, 256; }
    if kind == KEY_ED25519 { return SIG_ED25519, 0; }
    if kind == KEY_ED448 { return SIG_ED448, 0; }
    if kind == KEY_X448 || x509_detail::is_mlkem(kind) { return SIG_UNKNOWN, 0; }
    if is_mldsa(kind) { return SIG_MLDSA, mldsa_set(kind); }
    if is_slhdsa(kind) { return SIG_SLHDSA, slhdsa_set(kind); }
    if kind == KEY_DSA { return SIG_DSA, 256; }
    return SIG_ECDSA, x509_detail::ec_hash_of_key(kind);
}

fn hash_oid(h: i64) -> const u8[:] {
    if h == 256 { "2.16.840.1.101.3.4.2.1" } else if h == 384 { "2.16.840.1.101.3.4.2.2" } else { "2.16.840.1.101.3.4.2.3" }
}

// The AlgorithmIdentifier of a signature algorithm and hash.
fn sig_alg_id(alg: i64, h: i64) -> u8[>..] {
    var body: u8[>..] = [];
    if alg == SIG_RSA_PKCS1 {
        asn1::put_oid(body, if h == 256 { "1.2.840.113549.1.1.11" } else if h == 384 { "1.2.840.113549.1.1.12" } else { "1.2.840.113549.1.1.13" });
        asn1::put_null(body);
    } else if alg == SIG_ECDSA {
        asn1::put_oid(body, if h == 256 { "1.2.840.10045.4.3.2" } else if h == 384 { "1.2.840.10045.4.3.3" } else { "1.2.840.10045.4.3.4" });
    } else if alg == SIG_ED25519 {
        asn1::put_oid(body, "1.3.101.112");
    } else if alg == SIG_ED448 {
        asn1::put_oid(body, "1.3.101.113");
    } else if alg == SIG_MLDSA {
        asn1::put_oid(body, mldsa_oid(h));
    } else if alg == SIG_SLHDSA {
        asn1::put_oid(body, x509_detail::slhdsa_oid(h));
    } else if alg == SIG_DSA {
        asn1::put_oid(body, if h == 224 { "2.16.840.1.101.3.4.3.1" } else if h == 256 { "2.16.840.1.101.3.4.3.2" }
                            else if h == 384 { "2.16.840.1.101.3.4.3.3" } else { "2.16.840.1.101.3.4.3.4" });
    } else {
        // RSASSA-PSS-params: the hash, MGF1 over it, a salt as long as it.
        asn1::put_oid(body, "1.2.840.113549.1.1.10");
        var hid: u8[>..] = [];
        var hb: u8[>..] = [];
        asn1::put_oid(hb, hash_oid(h));
        asn1::put_null(hb);
        x509_detail::seq(hid, hb);
        var params: u8[>..] = [];
        asn1::put(params, asn1::ctx(0, true), hid);
        var mgf: u8[>..] = [];
        asn1::put_oid(mgf, "1.2.840.113549.1.1.8");
        mgf.append(hid);
        var mgfs: u8[>..] = [];
        x509_detail::seq(mgfs, mgf);
        asn1::put(params, asn1::ctx(1, true), mgfs);
        var salt: u8[>..] = [];
        asn1::put_i64(salt, h / 8);
        asn1::put(params, asn1::ctx(2, true), salt);
        x509_detail::seq(body, params);
    }
    var out: u8[>..] = [];
    x509_detail::seq(out, body);
    return out;
}

// Whether a key can sign with an algorithm.
fn sig_fits_key(kind: i64, alg: i64, h: i64) -> bool {
    if alg == SIG_RSA_PKCS1 || alg == SIG_RSA_PSS { return kind == KEY_RSA && (h == 256 || h == 384 || h == 512); }
    if alg == SIG_ECDSA { return is_ec(kind) && (h == 256 || h == 384 || h == 512); }
    if alg == SIG_ED25519 { return kind == KEY_ED25519; }
    if alg == SIG_ED448 { return kind == KEY_ED448; }
    if alg == SIG_MLDSA { return is_mldsa(kind) && mldsa_set(kind) == h; }
    if alg == SIG_SLHDSA { return is_slhdsa(kind) && slhdsa_set(kind) == h; }
    if alg == SIG_DSA { return kind == KEY_DSA && (h == 224 || h == 256 || h == 384 || h == 512); }
    return false;
}

// A signature over msg and true: PKCS #1 v1.5 or PSS (salt as long as the
// hash), ECDSA or DSA as a DER SEQUENCE (RFC 6979 nonces), Ed25519, Ed448
// (the empty context), or
// ML-DSA or SLH-DSA (hedged, with the empty context; an SLH-DSA "s" key
// takes seconds). Empty and false for a key held elsewhere (sign with a
// signer below), a key that cannot sign with alg and h, a fault in RSA's
// private operation (as Go's Sign returns an error), or an RSA key too
// small for the hash.
fn sign(k: const PrivateKey&, alg: i64, h: i64, msg: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    if !sig_fits_key(k.kind, alg, h) || is_external(k) { return out, false; }
    if alg == SIG_ED25519 { out.append(bignum::ed25519_sign(k.seed, msg)); return out, true; }
    if alg == SIG_ED448 { out.append(bignum::ed448_sign(k.key448, msg)); return out, true; }
    if alg == SIG_MLDSA {
        let s, ok = bignum::mldsa_sign(h, k.seed, msg);
        out.append(s);
        return out, ok;
    }
    if alg == SIG_SLHDSA {
        let s, ok = bignum::slhdsa_sign(h, k.slh, msg);
        out.append(s);
        return out, ok;
    }
    let s, ok = sign_digest(k, alg, h, bignum::hash_bits(h, msg));
    return s, ok;
}

// The same over a digest made by the hash h, as Go's crypto.Signer takes
// one: RSA, ECDSA and DSA; empty and false for Ed25519, Ed448, ML-DSA and SLH-DSA, which
// sign messages, not digests, and for a digest of another length.
fn sign_digest(k: const PrivateKey&, alg: i64, h: i64, digest: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    if !sig_fits_key(k.kind, alg, h) || is_external(k) { return out, false; }
    if alg == SIG_ED25519 || alg == SIG_ED448 || alg == SIG_MLDSA || alg == SIG_SLHDSA || digest.len != bignum::hash_len(h) { return out, false; }
    if alg == SIG_RSA_PKCS1 {
        let s, ok = bignum::rsa_sign_pkcs1_digest(k.rsa, digest, h);
        return s, ok;
    }
    if alg == SIG_RSA_PSS {
        let s, ok = bignum::rsa_sign_pss_digest(k.rsa, digest, h, -1);
        return s, ok;
    }
    if alg == SIG_DSA {
        out.append(bignum::dsa_sig_to_der(bignum::dsa_sign_deterministic(k.dsa, digest, h)));
    } else {
        let c = curve_of_key(k.kind);
        out.append(bignum::ecdsa_sig_to_der(bignum::ecdsa_sign_digest(c, k.ec_sk, digest, h)));
    }
    return out, true;
}

// --- Keys held elsewhere, and signers --------------------------------------
//
// A signer is a function, or a block, that the calls which sign (TLS's
// feed, create_csr, cms_sign, jws's sign, ssh's) take as their last
// argument, as Go's crypto.Signer:
//
//   F(key: const PrivateKey&, req: const SignRequest&) -> u8[>..]
//
// It is asked only for a key held elsewhere (key is its external_key; a
// key in memory signs itself), and returns the signature as sign would
// (RSA as is, ECDSA and DSA as a DER SEQUENCE of r and s), or nothing when
// it cannot sign. A block may name the caller's locals, such as an open TPM
// or PKCS#11 session:
//
//   tls::feed(c, cfg, input, out, app) { k, req => tpm2::sign_data(t, key, s, req) }

// What a signer is asked for. alg is one of SIG_*; hash is the hash
// (hash_bits' numbers), or ML-DSA's and SLH-DSA's parameter set; data is
// the digest by hash of what is signed, as Go's Sign takes it, or the
// message itself for the algorithms that sign messages (Ed25519, Ed448,
// ML-DSA, SLH-DSA). The defaulted fields say how, and new ones may come
// with defaults, so a signer reads those it knows: salt_len is RSA-PSS's
// salt length (-1: the hash's), and context is ML-DSA's and SLH-DSA's
// context (empty: none).
struct SignRequest {
    alg:      i64,
    hash:     i64,
    data:     const u8[:],
    salt_len: i64         = -1,
    context:  const u8[:] = "",
}

// Whether alg signs the message itself rather than a digest of it.
fn signs_message(alg: i64) -> bool {
    alg == SIG_ED25519 || alg == SIG_ED448 || alg == SIG_MLDSA || alg == SIG_SLHDSA
}

// What a signer is given to sign msg with alg and h: the message, or its
// digest.
fn data_to_sign(alg: i64, h: i64, msg: const u8[:]) -> u8[>..] {
    if signs_message(alg) { var out: u8[>..] = []; out.append(msg); return out; }
    return bignum::hash_bits(h, msg);
}

// The signer for keys in memory, what a signer of a TPM's or a token's
// does with the key it holds: it signs req.data with k as req asks, with
// req's salt length for RSA-PSS and req's context for ML-DSA and SLH-DSA.
// Empty when it cannot sign: a key held elsewhere, a key that cannot sign
// with req.alg, or a salt length or context the algorithm does not take.
fn sign_data(k: const PrivateKey&, req: const SignRequest&) -> u8[>..] {
    let alg = req.alg;
    let h = req.hash;
    if !sig_fits_key(k.kind, alg, h) || is_external(k) { return []; }
    if req.salt_len != -1 && alg != SIG_RSA_PSS { return []; }
    if req.context.len > 0 && alg != SIG_MLDSA && alg != SIG_SLHDSA { return []; }
    if alg == SIG_MLDSA {
        let s, ok = bignum::mldsa_sign(h, k.seed, req.data, req.context);
        if !ok { return []; }
        return s;
    }
    if alg == SIG_SLHDSA {
        let s, ok = bignum::slhdsa_sign(h, k.slh, req.data, req.context);
        if !ok { return []; }
        return s;
    }
    if alg == SIG_RSA_PSS && req.salt_len != -1 {
        if req.data.len != bignum::hash_len(h) { return []; }
        let s, ok = bignum::rsa_sign_pss_digest(k.rsa, req.data, h, req.salt_len);
        if !ok { return []; }
        return s;
    }
    if signs_message(alg) {
        var s, ok = sign(k, alg, h, req.data);
        if !ok { s.clear(); }
        return s;
    }
    var s, ok = sign_digest(k, alg, h, req.data);
    if !ok { s.clear(); }
    return s;
}

// Signs msg as sign does, with signer F for a key held elsewhere: what the
// calls that take a signer use. A key in memory signs itself, and F is not
// asked; for a key held elsewhere F is given a SignRequest whose data is
// msg's digest, or msg for the algorithms that sign messages. Empty and
// false when the key cannot sign with alg and h, or F cannot sign.
fn sign<F>(k: const PrivateKey&, alg: i64, h: i64, msg: const u8[:]) -> u8[>..], bool {
    if !is_external(k) {
        let s, ok = sign(k, alg, h, msg);
        return s, ok;
    }
    if !sig_fits_key(k.kind, alg, h) { return [], false; }
    let d = data_to_sign(alg, h, msg);
    let req = SignRequest { alg: alg, hash: h, data: d };
    let s = F(k, req);
    return s, s.len > 0;
}

// Whether k is a key held elsewhere: a public key alone.
fn is_external(k: const PrivateKey&) -> bool { k.spki.len > 0 }

// A key held elsewhere, from its SubjectPublicKeyInfo (DER): what a
// configuration takes in place of the private key, its kind and public key
// known. False for one that does not parse, of a kind x509 does not know,
// or longer than 3000 bytes.
fn external_key(spki: const u8[:]) -> PrivateKey, bool {
    var k = empty_key();
    let t, ok = asn1::parse(spki);
    if !ok || spki.len > 3000 { return k, false; }
    let kind, key, okk = spki_of(spki, t);
    if !okk || kind == KEY_UNKNOWN { return k, false; }
    k.kind = kind;
    k.spki.append(spki);
    return k, true;
}

// The key held elsewhere whose certificate is c: its public key.
fn external_key(c: const Cert&) -> PrivateKey, bool {
    let k, ok = external_key(c.der[c.spki.start..c.spki.end]);
    return k, ok;
}
