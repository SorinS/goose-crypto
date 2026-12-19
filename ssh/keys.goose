// ssh.keys: SSH public keys and signatures (RFC 4253 §6.6, RFC 5656,
// RFC 8332, RFC 8709) and the files keys come in: authorized_keys lines,
// OpenSSH's private key format (openssh-key-v1, passphrase-protected or
// not) and the PEM ones x509
// reads (PKCS #8, PKCS #1, SEC 1), with fingerprints. The key types are
// Ed25519, ECDSA on P-256, P-384 and P-521, and RSA, signing as
// rsa-sha2-256, rsa-sha2-512 or (legacy) ssh-rsa; a private key is an
// x509::PrivateKey with its public key beside it.

namespace ssh;

import std;
import base64;
import ssh;
import bignum;
import bignum.ec;
import bignum.ed25519;
import bignum.rsa;
import bignum.hmac;
import bignum.md5;
import bignum.aes;
import bignum.modes;
import bignum.gcm;
import bignum.chacha20;
import bignum.bcrypt;
import bignum.ct;
import os;
import asn1;
import x509;
import x509.keys;

// Signature algorithm names.
let SIG_ED25519: const u8[:] = "ssh-ed25519";
let SIG_ECDSA_P256: const u8[:] = "ecdsa-sha2-nistp256";
let SIG_ECDSA_P384: const u8[:] = "ecdsa-sha2-nistp384";
let SIG_ECDSA_P521: const u8[:] = "ecdsa-sha2-nistp521";
let SIG_RSA_SHA256: const u8[:] = "rsa-sha2-256";
let SIG_RSA_SHA512: const u8[:] = "rsa-sha2-512";
let SIG_RSA_SHA1: const u8[:] = "ssh-rsa";

// A public key: its kind (x509's KEY_* for the types SSH has), its wire
// blob, and its parts: the Ed25519 key or the EC point, or RSA's n and e.
struct PublicKey { kind: i64, point: u8[..133], n: u8[..1024], e: u8[..1024], blob: u8[..2200] }

fn ssh_detail::no_public_key() -> ssh::PublicKey { ssh::PublicKey { kind: x509::KEY_UNKNOWN, point: [], n: [], e: [], blob: [] } }

// A private key, its public key, and a comment.
struct PrivateKey { key: x509::PrivateKey, public: PublicKey, comment: u8[..1024] }

// The key type name of a blob ("ssh-ed25519", "ecdsa-sha2-nistp256",
// "ssh-rsa"), which is also its default signature algorithm.
fn key_type(kind: i64) -> const u8[:] {
    if kind == x509::KEY_ED25519 { return SIG_ED25519; }
    if kind == x509::KEY_EC_P256 { return SIG_ECDSA_P256; }
    if kind == x509::KEY_EC_P384 { return SIG_ECDSA_P384; }
    if kind == x509::KEY_EC_P521 { return SIG_ECDSA_P521; }
    if kind == x509::KEY_RSA { return SIG_RSA_SHA1; }
    return "";
}

// RFC 5656's curve identifier, and bignum's curve, of an ECDSA kind.
fn ssh_detail::curve_name(kind: i64) -> const u8[:] {
    assert(is_ecdsa(kind));
    if kind == x509::KEY_EC_P256 { "nistp256" } else if kind == x509::KEY_EC_P384 { "nistp384" } else { "nistp521" }
}

fn ssh_detail::curve_of(kind: i64) -> bignum::Curve {
    assert(is_ecdsa(kind));
    if kind == x509::KEY_EC_P256 { bignum::p256() } else if kind == x509::KEY_EC_P384 { bignum::p384() } else { bignum::p521() }
}

fn ssh_detail::is_ecdsa(kind: i64) -> bool { kind == x509::KEY_EC_P256 || kind == x509::KEY_EC_P384 || kind == x509::KEY_EC_P521 }

// The kind a key type name stands for; KEY_UNKNOWN for others.
fn ssh_detail::kind_of_type(name: const u8[:]) -> i64 {
    if name == ssh::SIG_ED25519 { return x509::KEY_ED25519; }
    if name == ssh::SIG_ECDSA_P256 { return x509::KEY_EC_P256; }
    if name == ssh::SIG_ECDSA_P384 { return x509::KEY_EC_P384; }
    if name == ssh::SIG_ECDSA_P521 { return x509::KEY_EC_P521; }
    if name == ssh::SIG_RSA_SHA1 { return x509::KEY_RSA; }
    return x509::KEY_UNKNOWN;
}

// Whether a signature algorithm suits a key kind.
fn sig_fits(kind: i64, alg: const u8[:]) -> bool {
    if kind == x509::KEY_RSA { return alg == SIG_RSA_SHA256 || alg == SIG_RSA_SHA512 || alg == SIG_RSA_SHA1; }
    return kind != x509::KEY_UNKNOWN && alg == key_type(kind);
}

// The kind of key a signature algorithm needs.
fn ssh_detail::kind_of_sig(alg: const u8[:]) -> i64 {
    if alg == ssh::SIG_RSA_SHA256 || alg == ssh::SIG_RSA_SHA512 { return x509::KEY_RSA; }
    return kind_of_type(alg);
}

// --- Numbers --------------------------------------------------------------------

// A magnitude left-padded with zeros to n bytes; false if it is longer.
fn ssh_detail::pad_be(mag: const u8[:], n: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    var i = 0;
    while i < mag.len && mag[i] == 0 { i++; }
    let body = mag[i..];
    if body.len > n { return out, false; }
    out.resize(n - body.len, 0);
    out.append(body);
    return out, true;
}

// --- Public keys ----------------------------------------------------------------

// The blob of a key from its parts.
fn ssh_detail::make_blob(k: ssh::PublicKey&) {
    var b: u8[>..] = [];
    ssh::put_string(b, ssh::key_type(k.kind));
    if k.kind == x509::KEY_ED25519 {
        ssh::put_string(b, k.point);
    } else if is_ecdsa(k.kind) {
        ssh::put_string(b, curve_name(k.kind));
        ssh::put_string(b, k.point);
    } else {
        put_mpint(b, k.e);
        put_mpint(b, k.n);
    }
    k.blob.clear();
    k.blob.append(b);
}

// A public key blob (RFC 4253 §6.6): one of the four types, with an EC
// point uncompressed on its curve, and an RSA key of 1024 to 8192 bits
// (Go's lower bound) with an odd exponent.
fn parse_public_key(blob: const u8[:]) -> PublicKey, bool {
    var k = ssh_detail::no_public_key();
    if blob.len > k.blob.cap { return k, false; }
    var r = rd(blob);
    let t = get_string(r, blob);
    let kind = ssh_detail::kind_of_type(bytes(t, blob));
    if r.bad || kind == x509::KEY_UNKNOWN { return k, false; }
    k.kind = kind;
    if kind == x509::KEY_ED25519 {
        let p = get_string(r, blob);
        if !ssh_detail::done(r) || p.end - p.pos != 32 { return k, false; }
        k.point.append(bytes(p, blob));
    } else if ssh_detail::is_ecdsa(kind) {
        let cn = get_string(r, blob);
        let p = get_string(r, blob);
        if !ssh_detail::done(r) || bytes(cn, blob) != ssh_detail::curve_name(kind) { return k, false; }
        let c = ssh_detail::curve_of(kind);
        if p.end - p.pos != 2 * c.len + 1 || blob[p.pos] != 4 { return k, false; }
        k.point.append(bytes(p, blob));
        // On the curve: an ECDH with any scalar refuses a point that is not.
        var one: u8[>..] = [];
        one.resize(c.len, 0);
        one[c.len - 1] = 1;
        let s, ok = bignum::ecdh_shared(c, one, k.point);
        if !ok { return k, false; }
    } else {
        let e, oke = ssh_detail::get_mpint(r, blob);
        let n, okn = ssh_detail::get_mpint(r, blob);
        if !ssh_detail::done(r) || !oke || !okn { return k, false; }
        let nb = bytes(n, blob);
        let bits = 8 * nb.len - (if nb.len > 0 { ::clz(nb[0]) - 56 } else { 0 });
        if bits < 1024 || bits > 8192 || nb.len > k.n.cap || e.end - e.pos > k.e.cap { return k, false; }
        k.e.append(bytes(e, blob));
        k.n.append(nb);
        let pub, okp = bignum::rsa_public_from(bignum::from_bytes_be(k.n), bignum::from_bytes_be(k.e));
        if !okp { return k, false; }
    }
    k.blob.append(blob);
    return k, true;
}

// The public key of a private key, or of one held elsewhere
// (x509::external_key).
fn ssh_detail::public_of(key: const x509::PrivateKey&) -> ssh::PublicKey, bool {
    var k = no_public_key();
    k.kind = key.kind;
    if x509::is_external(key) {
        let b = x509::public_key_bytes(key);
        if key.kind == x509::KEY_ED25519 || is_ecdsa(key.kind) {
            k.point.append(b);
        } else if key.kind == x509::KEY_RSA {
            // RSAPublicKey ::= SEQUENCE { modulus, publicExponent }
            let t, ok = asn1::parse(b);
            let f, okc = asn1::children(b, t);
            if !ok || !okc || f.len != 2 { return k, false; }
            let n, okn = asn1::read_uint(b, f[0]);
            let e, oke = asn1::read_uint(b, f[1]);
            if !okn || !oke { return k, false; }
            k.n.append(n);
            k.e.append(e);
        } else {
            return k, false;
        }
    } else if key.kind == x509::KEY_ED25519 {
        k.point.append(bignum::ed25519_public(key.seed));
    } else if is_ecdsa(key.kind) {
        let c = curve_of(key.kind);
        k.point.append(bignum::ec_public_key(c, key.ec_sk));
    } else if key.kind == x509::KEY_RSA {
        k.n.append(bignum::rsa_n(key.rsa));
        k.e.append(bignum::rsa_e(key.rsa));
    } else {
        return k, false;
    }
    make_blob(k);
    return k, true;
}

// --- Signatures -----------------------------------------------------------------

fn ssh_detail::rsa_hash(alg: const u8[:]) -> i64 {
    if alg == ssh::SIG_RSA_SHA512 { 512 } else if alg == ssh::SIG_RSA_SHA1 { 160 } else { 256 }
}

// A signature blob over data: string algorithm, string signature, where
// ECDSA's is mpint r, mpint s. Empty and false for a key held elsewhere
// (sign with a signer below), an algorithm the key cannot sign with, or a
// fault in RSA's private operation (as Go's Signer returns an error).
fn sign(k: const PrivateKey&, alg: const u8[:], data: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    if x509::is_external(k.key) || !sig_fits(k.key.kind, alg) { return out, false; }
    put_string(out, alg);
    if k.key.kind == x509::KEY_ED25519 {
        put_string(out, bignum::ed25519_sign(k.key.seed, data));
    } else if ssh_detail::is_ecdsa(k.key.kind) {
        let c = ssh_detail::curve_of(k.key.kind);
        let raw = bignum::ecdsa_sign(c, k.key.ec_sk, data);
        var rs: u8[>..] = [];
        ssh_detail::put_mpint(rs, raw[..c.len]);
        ssh_detail::put_mpint(rs, raw[c.len..]);
        put_string(out, rs);
    } else {
        let s, ok = bignum::rsa_sign_pkcs1(k.key.rsa, data, ssh_detail::rsa_hash(alg));
        if !ok { out.clear(); return out, false; }
        put_string(out, s);
    }
    return out, true;
}

// x509's algorithm and hash for an SSH signature algorithm on a key kind.
fn ssh_detail::x509_alg(kind: i64, alg: const u8[:]) -> i64, i64 {
    if kind == x509::KEY_ED25519 { return x509::SIG_ED25519, 0; }
    if is_ecdsa(kind) {
        return x509::SIG_ECDSA, if kind == x509::KEY_EC_P256 { 256 } else if kind == x509::KEY_EC_P384 { 384 } else { 512 };
    }
    return x509::SIG_RSA_PKCS1, rsa_hash(alg);
}

// The same, with signer F for a key held elsewhere (k.key its
// x509::external_key; x509's signer contract): a key in memory signs
// itself and F is not asked. F gets x509's SignRequest, its algorithm and
// hash and the digest (the message, for Ed25519); its ECDSA signature, DER,
// becomes SSH's mpint r, mpint s. ssh-rsa's SHA-1 is not asked of a
// signer: false.
fn sign<F>(k: const PrivateKey&, alg: const u8[:], data: const u8[:]) -> u8[>..], bool {
    if !x509::is_external(k.key) {
        let s, ok = sign(k, alg, data);
        return s, ok;
    }
    var out: u8[>..] = [];
    if !sig_fits(k.key.kind, alg) { return out, false; }
    let xa, h = ssh_detail::x509_alg(k.key.kind, alg);
    let sig, ok = x509::sign(k.key, xa, h, data, F);
    if !ok { return out, false; }
    put_string(out, alg);
    if ssh_detail::is_ecdsa(k.key.kind) {
        let c = ssh_detail::curve_of(k.key.kind);
        let raw, okr = bignum::ecdsa_sig_from_der(c, sig);
        if !okr { out.clear(); return out, false; }
        var rs: u8[>..] = [];
        ssh_detail::put_mpint(rs, raw[..c.len]);
        ssh_detail::put_mpint(rs, raw[c.len..]);
        put_string(out, rs);
    } else {
        put_string(out, sig);
    }
    return out, true;
}

// Whether sig is a signature blob by k over data with algorithm alg
// (which the caller names: the negotiated host key algorithm, or the one
// a userauth request states).
fn verify(k: const PublicKey&, alg: const u8[:], data: const u8[:], sig: const u8[:]) -> bool {
    var r = rd(sig);
    let a = get_string(r, sig);
    let s = get_string(r, sig);
    if !ssh_detail::done(r) || bytes(a, sig) != alg || !sig_fits(k.kind, alg) { return false; }
    let raw = bytes(s, sig);
    if k.kind == x509::KEY_ED25519 {
        return raw.len == 64 && bignum::ed25519_verify(k.point, data, raw);
    }
    if ssh_detail::is_ecdsa(k.kind) {
        let c = ssh_detail::curve_of(k.kind);
        var q = rd(raw);
        let rr, okr = ssh_detail::get_mpint(q, raw);
        let ss, oks = ssh_detail::get_mpint(q, raw);
        if !ssh_detail::done(q) || !okr || !oks { return false; }
        let rp, ok1 = ssh_detail::pad_be(bytes(rr, raw), c.len);
        let sp, ok2 = ssh_detail::pad_be(bytes(ss, raw), c.len);
        if !ok1 || !ok2 { return false; }
        var rs: u8[>..] = [];
        rs.append(rp);
        rs.append(sp);
        return bignum::ecdsa_verify(c, k.point, data, rs);
    }
    if k.kind == x509::KEY_RSA {
        let pub, okp = bignum::rsa_public_from(bignum::from_bytes_be(k.n), bignum::from_bytes_be(k.e));
        if !okp { return false; }
        // A signature shorter than the modulus is left-padded, as OpenSSH
        // and Go take it.
        let padded, okl = ssh_detail::pad_be(raw, bignum::rsa_size(pub));
        return okl && bignum::rsa_verify_pkcs1(pub, data, padded, ssh_detail::rsa_hash(alg));
    }
    return false;
}

// --- Text forms -------------------------------------------------------------------

// "type base64 comment" (authorized_keys, .pub files), with a newline.
fn marshal_authorized_key(k: const PublicKey&, comment: const u8[:] = "") -> u8[>..] {
    var out: u8[>..] = [];
    out.append(key_type(k.kind));
    out.push(' ');
    base64::encode(out, k.blob);
    if comment.len > 0 {
        out.push(' ');
        out.append(comment);
    }
    out.push('\n');
    return out;
}

fn ssh_detail::is_space(c: u8) -> bool { c == ' ' || c == '\t' }

// One authorized_keys line, read: its key, comment and options (a
// comma-separated list, quoted values allowed), as written.
struct AuthorizedKey { key: PublicKey, comment: u8[..1024], options: u8[>..] }

// One authorized_keys line (sshd(8) AUTHORIZED_KEYS FILE FORMAT): options,
// the key type, the base64 blob and a comment. False for a blank line, a
// comment, one that does not hold a key, or a comment past 1024 bytes.
fn parse_authorized_key(line: const u8[:]) -> AuthorizedKey, bool {
    let k, options, comment, ok = ssh_detail::parse_authorized_line(line);
    var a = AuthorizedKey { key: k, comment: [], options: [] };
    if !ok || comment.len > a.comment.cap { return a, false; }
    a.comment.append(comment);
    a.options.append(options);
    return a, true;
}

fn ssh_detail::parse_authorized_line(line: const u8[:]) -> ssh::PublicKey, u8[>..], u8[>..], bool {
    var options: u8[>..] = [];
    var comment: u8[>..] = [];
    var i = 0;
    while i < line.len && ssh_detail::is_space(line[i]) { i++; }
    if i == line.len || line[i] == '#' || line[i] == '\n' || line[i] == '\r' { return ssh_detail::no_public_key(), options, comment, false; }
    // Options come first when the first word is not a key type.
    var j = i;
    while j < line.len && !ssh_detail::is_space(line[j]) { j++; }
    if ssh_detail::kind_of_type(line[i..j]) == x509::KEY_UNKNOWN {
        var quoted = false;
        j = i;
        while j < line.len && (quoted || !ssh_detail::is_space(line[j])) {
            if line[j] == '"' { quoted = !quoted; }
            else if line[j] == '\\' && quoted && j + 1 < line.len { j++; }
            j++;
        }
        if quoted { return ssh_detail::no_public_key(), options, comment, false; }
        options.append(line[i..j]);
        i = j;
        while i < line.len && ssh_detail::is_space(line[i]) { i++; }
        j = i;
        while j < line.len && !ssh_detail::is_space(line[j]) { j++; }
    }
    let kind = ssh_detail::kind_of_type(line[i..j]);
    i = j;
    while i < line.len && ssh_detail::is_space(line[i]) { i++; }
    j = i;
    while j < line.len && !ssh_detail::is_space(line[j]) && line[j] != '\n' && line[j] != '\r' { j++; }
    var blob: u8[>..] = [];
    if kind == x509::KEY_UNKNOWN || !base64::decode(blob, line[i..j]) { return ssh_detail::no_public_key(), options, comment, false; }
    let k, ok = ssh::parse_public_key(blob);
    if !ok || k.kind != kind { return ssh_detail::no_public_key(), options, comment, false; }
    i = j;
    while i < line.len && ssh_detail::is_space(line[i]) { i++; }
    var e = line.len;
    while e > i && (line[e - 1] == '\n' || line[e - 1] == '\r' || ssh_detail::is_space(line[e - 1])) { e--; }
    comment.append(line[i..e]);
    return k, options, comment, true;
}

// The SHA-256 fingerprint, as ssh-keygen -l shows it: "SHA256:" and the
// base64 of the blob's hash without padding.
fn fingerprint_sha256(k: const PublicKey&) -> u8[>..] {
    var out: u8[>..] = [];
    out.append("SHA256:");
    base64::encode(out, bignum::sha256(k.blob));
    while out[out.len - 1] == '=' { out.resize(out.len - 1); }
    return out;
}

// The legacy MD5 fingerprint: the hash's bytes in hex, colon-separated.
fn fingerprint_md5(k: const PublicKey&) -> u8[>..] {
    var out: u8[>..] = [];
    let h = bignum::md5(k.blob);
    for i in 16 {
        if i > 0 { out.push(':'); }
        format_uint(out, h[i], 16, 2, '0');
    }
    return out;
}

// --- Private keys ---------------------------------------------------------------

let OPENSSH_MAGIC: const u8[:] = "openssh-key-v1\x00";

// A private key from its x509 form, with its public key, and its comment
// (one longer than 1024 bytes left out: never a part of it).
fn private_key(key: const x509::PrivateKey&, comment: const u8[:] = "") -> PrivateKey, bool {
    let pub, ok = ssh_detail::public_of(key);
    var k = PrivateKey { key: key, public: pub, comment: [] };
    if comment.len <= k.comment.cap { k.comment.append(comment); }
    return k, ok;
}

fn no_private_key() -> PrivateKey {
    let key = x509::empty_key();
    let k, ok = private_key(key);
    return k;
}

// A fresh key of a kind (x509::KEY_ED25519, KEY_EC_P256/384/521, KEY_RSA
// with `bits`, a multiple of 64 from 1024 to 8192); false for another kind
// or size.
fn generate_key(kind: i64, bits: i64 = 3072) -> PrivateKey, bool {
    var key = x509::empty_key();
    if kind != x509::KEY_ED25519 && !ssh_detail::is_ecdsa(kind) &&
       (kind != x509::KEY_RSA || bits % 64 != 0 || bits < 1024 || bits > 8192) {
        return no_private_key(), false;
    }
    key.kind = kind;
    if kind == x509::KEY_ED25519 {
        assert(::random_bytes(key.seed));
    } else if ssh_detail::is_ecdsa(kind) {
        let c = ssh_detail::curve_of(kind);
        var sk: u8[>..] = [];
        sk.resize(c.len, 0);
        loop {
            assert(::random_bytes(sk));
            let s, ok = bignum::ec_scalar(c, sk);
            if ok { break; }
        }
        key.ec_sk.append(sk);
    } else {
        key.rsa = bignum::rsa_keygen(bits);
    }
    let k, ok = private_key(key);
    assert(ok);
    return k, true;
}

// Errors of parse_private_key.
let KEY_FILE_OK: i64 = 0;
let KEY_FILE_MALFORMED: i64 = 1;
let KEY_FILE_UNSUPPORTED: i64 = 2;           // a key type or cipher this package lacks
let KEY_FILE_ENCRYPTED: i64 = 3;             // a passphrase is needed
let KEY_FILE_BAD_PASSPHRASE: i64 = 4;

// A private key file: OpenSSH's format ("-----BEGIN OPENSSH PRIVATE
// KEY-----"), with the passphrase if it has one, or PEM PKCS #8 ("PRIVATE
// KEY"), PKCS #1 ("RSA PRIVATE KEY") or SEC 1 ("EC PRIVATE KEY"),
// unencrypted. KEY_FILE_OK, or why not: KEY_FILE_ENCRYPTED for a protected key and
// no passphrase, KEY_FILE_BAD_PASSPHRASE for the wrong one.
fn parse_private_key(text: const u8[:], passphrase: const u8[:] = "") -> PrivateKey, i64 {
    let none = no_private_key();
    let blocks, ok = asn1::pem_decode(text, "OPENSSH PRIVATE KEY");
    if ok && blocks.len == 1 { for blk in blocks { return parse_openssh_key(blk, passphrase); } }
    let labels: const u8[:][3] = ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"];
    for label in labels {
        let ders, okd = asn1::pem_decode(text, label);
        if okd && ders.len == 1 {
            for der in ders {
                let key, ek = x509::parse_private_key(der);
                if ek != x509::OK { return none, KEY_FILE_MALFORMED; }
                let k, okp = private_key(key);
                return k, if okp { KEY_FILE_OK } else { KEY_FILE_UNSUPPORTED };
            }
        }
    }
    return none, KEY_FILE_MALFORMED;
}

// The ciphers of protected key files, as OpenSSH has them (Go reads the
// AES-256 CTR and CBC ones): aes256-ctr is ssh-keygen's.
let KEY_FILE_CIPHERS: const u8[:] = "aes256-ctr,aes192-ctr,aes128-ctr,aes256-cbc,aes192-cbc,aes128-cbc,aes256-gcm@openssh.com,aes128-gcm@openssh.com,chacha20-poly1305@openssh.com";
let KEY_FILE_CIPHER: const u8[:] = "aes256-ctr";
let KEY_FILE_ROUNDS: i64 = 16;          // ssh-keygen's bcrypt_pbkdf rounds

// A key file cipher's key, IV and tag lengths and block size.
fn key_file_cipher(name: const u8[:]) -> i64, i64, i64, i64, bool {
    if !ssh_detail::has_name(KEY_FILE_CIPHERS, name) { return 0, 0, 0, 0, false; }
    if name == "chacha20-poly1305@openssh.com" { return 64, 0, 16, 8, true; }
    let klen: i64 = if name.starts_with("aes128") { 16 } else if name.starts_with("aes192") { 24 } else { 32 };
    if name.ends_with("-gcm@openssh.com") { return klen, 12, 16, 16, true; }
    return klen, 16, 0, 16, true;
}

// The private section en- or decrypted in place under key || IV (as
// OpenSSH's cipher_crypt with sequence number 0 and no AAD), returning
// the tag, or checking it; false for a tag that does not match.
fn ssh_detail::key_file_crypt(name: const u8[:], kiv: const u8[:], data: u8[:], encrypt: bool, tag: u8[16]&) -> bool {
    let klen, ivlen, taglen, bs, ok = ssh::key_file_cipher(name);
    assert(ok && kiv.len == klen + ivlen);
    let key = kiv[..klen];
    let iv = kiv[klen..];
    if name == "chacha20-poly1305@openssh.com" {
        let nonce: u8[12] = [0; 12];
        let poly_key = bignum::chacha20_block(key[..32], 0, nonce);
        if !encrypt && bignum::ct_eq_bytes(bignum::poly1305(poly_key[..32], data), tag) == 0 { return false; }
        bignum::chacha20_xor(key[..32], 1, nonce, data);
        if encrypt { tag = bignum::poly1305(poly_key[..32], data); }
        return true;
    }
    if name.ends_with("-gcm@openssh.com") {
        let g = bignum::aes_gcm_init(key);
        if encrypt { tag = bignum::aes_gcm_encrypt(g, iv, "", data); return true; }
        return bignum::aes_gcm_decrypt(g, iv, "", data, tag);
    }
    let a = bignum::aes_init(key);
    if name.ends_with("-ctr") {
        bignum::aes_ctr(a, iv, data);
    } else if encrypt {
        bignum::cbc_encrypt(a, iv, data);
    } else {
        bignum::cbc_decrypt(a, iv, data);
    }
    return true;
}

// The openssh-key-v1 structure (PROTOCOL.key): the cipher, KDF and its
// options, one public key, and the private section (encrypted, a tag
// after it for an AEAD) with its check words, the key and its comment,
// and padding 1, 2, 3, ...
fn parse_openssh_key(b: const u8[:], passphrase: const u8[:]) -> PrivateKey, i64 {
    let none = no_private_key();
    if b.len < OPENSSH_MAGIC.len || b[..OPENSSH_MAGIC.len] != OPENSSH_MAGIC { return none, KEY_FILE_MALFORMED; }
    var r = rd_at(OPENSSH_MAGIC.len, b.len);
    let cipher = get_string(r, b);
    let kdf = get_string(r, b);
    let kdf_opts = get_string(r, b);
    let n = get_u32(r, b);
    let pub = get_string(r, b);
    let priv = get_string(r, b);
    if r.bad || n != 1 { return none, KEY_FILE_MALFORMED; }
    let cn = bytes(cipher, b);
    if cn == "none" && bytes(kdf, b) == "none" {
        if !ssh_detail::done(r) { return none, KEY_FILE_MALFORMED; }
        return ssh_detail::parse_openssh_private(b, priv, bytes(pub, b));
    }
    let klen, ivlen, taglen, bs, okc = key_file_cipher(cn);
    if bytes(kdf, b) != "bcrypt" || !okc { return none, if cn == "none" || bytes(kdf, b) == "none" { KEY_FILE_MALFORMED } else { KEY_FILE_UNSUPPORTED }; }
    var o = kdf_opts;
    let salt = get_string(o, b);
    let rounds = get_u32(o, b);
    if !ssh_detail::done(o) || salt.pos == salt.end || rounds == 0 || (priv.end - priv.pos) % bs != 0 || r.end - r.pos != taglen {
        return none, KEY_FILE_MALFORMED;
    }
    if passphrase.len == 0 { return none, KEY_FILE_ENCRYPTED; }
    let kiv, okk = bignum::bcrypt_pbkdf(passphrase, bytes(salt, b), rounds, klen + ivlen);
    if !okk { return none, KEY_FILE_MALFORMED; }
    var dec: u8[>..] = [];
    dec.append(bytes(priv, b));
    var tag: u8[16] = [0; 16];
    for i in taglen { tag[i] = b[r.pos + i]; }
    if !ssh_detail::key_file_crypt(cn, kiv, dec, false, tag) { return none, KEY_FILE_BAD_PASSPHRASE; }
    return ssh_detail::parse_openssh_private(dec, rd(dec), bytes(pub, b));
}

fn ssh_detail::parse_openssh_private(b: const u8[:], priv: ssh::Rd, pub_blob: const u8[:]) -> ssh::PrivateKey, i64 {
    let none = ssh::no_private_key();
    var p = priv;
    let c1 = ssh::get_u32(p, b);
    let c2 = ssh::get_u32(p, b);
    if p.bad || c1 != c2 { return none, ssh::KEY_FILE_BAD_PASSPHRASE; }
    let t = ssh::get_string(p, b);
    let kind = kind_of_type(ssh::bytes(t, b));
    var key = x509::empty_key();
    key.kind = kind;
    if kind == x509::KEY_ED25519 {
        let pk = ssh::get_string(p, b);
        let sk = ssh::get_string(p, b);
        if p.bad || pk.end - pk.pos != 32 || sk.end - sk.pos != 64 { return none, ssh::KEY_FILE_MALFORMED; }
        for i in 32 { key.seed[i] = b[sk.pos + i]; }
    } else if is_ecdsa(kind) {
        let cn = ssh::get_string(p, b);
        let q = ssh::get_string(p, b);
        let d, okd = get_mpint(p, b);
        let c = curve_of(kind);
        let sk, okp = pad_be(ssh::bytes(d, b), c.len);
        if p.bad || !okd || !okp || ssh::bytes(cn, b) != curve_name(kind) { return none, ssh::KEY_FILE_MALFORMED; }
        // 1 <= d < n, as the PKCS#8 and SEC 1 readers hold it.
        let sc, oks = bignum::ec_scalar(c, sk);
        if !oks { return none, ssh::KEY_FILE_MALFORMED; }
        key.ec_sk.append(sk);
    } else if kind == x509::KEY_RSA {
        let n, ok1 = get_mpint(p, b);
        let e, ok2 = get_mpint(p, b);
        let d, ok3 = get_mpint(p, b);
        let iqmp, ok4 = get_mpint(p, b);
        let pp, ok5 = get_mpint(p, b);
        let qq, ok6 = get_mpint(p, b);
        if p.bad || !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) { return none, ssh::KEY_FILE_MALFORMED; }
        let rk, okr = bignum::rsa_key_from(bignum::from_bytes_be(ssh::bytes(n, b)), bignum::from_bytes_be(ssh::bytes(e, b)),
                                           bignum::from_bytes_be(ssh::bytes(d, b)), bignum::from_bytes_be(ssh::bytes(pp, b)),
                                           bignum::from_bytes_be(ssh::bytes(qq, b)));
        if !okr { return none, ssh::KEY_FILE_MALFORMED; }
        key.rsa = rk;
    } else {
        return none, ssh::KEY_FILE_UNSUPPORTED;
    }
    let comment = ssh::get_string(p, b);
    // The padding: 1, 2, 3, ... to the cipher's block size.
    var i: u8 = 1;
    while p.pos < p.end {
        if ssh::get_u8(p, b) != i { return none, ssh::KEY_FILE_MALFORMED; }
        i++;
    }
    if p.bad { return none, ssh::KEY_FILE_MALFORMED; }
    let k, okk = ssh::private_key(key, ssh::bytes(comment, b));
    // The private part must be the key the public part names.
    if !okk || k.public.blob[..] != pub_blob { return none, ssh::KEY_FILE_MALFORMED; }
    return k, ssh::KEY_FILE_OK;
}

// A key in OpenSSH's format as ssh-keygen writes it: unencrypted, or with
// a passphrase under a key file cipher and bcrypt_pbkdf with a random
// 16-byte salt and this many rounds. False, writing nothing, for a key
// held elsewhere (it has no private part here), an RSA key without its
// primes, or with a passphrase, a cipher key_file_cipher does not know or
// rounds below 1.
fn marshal_private_key(k: const PrivateKey&, passphrase: const u8[:] = "", cipher: const u8[:] = KEY_FILE_CIPHER,
                       rounds: i64 = KEY_FILE_ROUNDS) -> u8[>..], bool {
    let klen, ivlen, taglen, bs0, okc = key_file_cipher(cipher);
    if x509::is_external(k.key) || (passphrase.len > 0 && (!okc || rounds < 1)) ||
       (k.key.kind == x509::KEY_RSA && !bignum::rsa_has_primes(k.key.rsa)) {
        return [], false;
    }
    let bs = if passphrase.len > 0 { bs0 } else { 8 };
    var salt: u8[16] = [0; 16];
    var b: u8[>..] = [];
    b.append(OPENSSH_MAGIC);
    if passphrase.len > 0 {
        assert(::random_bytes(salt));
        put_string(b, cipher);
        put_string(b, "bcrypt");
        let mark = ssh_detail::begin_string(b);
        put_string(b, salt);
        put_u32(b, rounds as! u32);
        ssh_detail::end_string(b, mark);
    } else {
        put_string(b, "none");
        put_string(b, "none");
        put_string(b, "");
    }
    put_u32(b, 1);
    put_string(b, k.public.blob);
    var p: u8[>..] = [];
    var check: u8[4] = [0; 4];
    assert(::random_bytes(check));
    p.append(check);
    p.append(check);
    put_string(p, key_type(k.key.kind));
    if k.key.kind == x509::KEY_ED25519 {
        put_string(p, k.public.point);
        var sk: u8[>..] = [];
        sk.append(k.key.seed);
        sk.append(k.public.point);
        put_string(p, sk);
    } else if ssh_detail::is_ecdsa(k.key.kind) {
        put_string(p, ssh_detail::curve_name(k.key.kind));
        put_string(p, k.public.point);
        ssh_detail::put_mpint(p, k.key.ec_sk);
    } else {
        ssh_detail::put_mpint(p, k.public.n);
        ssh_detail::put_mpint(p, k.public.e);
        ssh_detail::put_mpint(p, bignum::rsa_d(k.key.rsa));
        ssh_detail::put_mpint(p, bignum::rsa_qinv(k.key.rsa));
        ssh_detail::put_mpint(p, bignum::rsa_p(k.key.rsa));
        ssh_detail::put_mpint(p, bignum::rsa_q(k.key.rsa));
    }
    put_string(p, k.comment);
    var i: u8 = 1;
    while p.len % bs != 0 { p.push(i); i++; }
    if passphrase.len > 0 {
        let kiv, okk = bignum::bcrypt_pbkdf(passphrase, salt, rounds, klen + ivlen);
        var tag: u8[16] = [0; 16];
        let x = ssh_detail::key_file_crypt(cipher, kiv, p, true, tag);
        put_string(b, p);
        b.append(tag[..taglen]);
    } else {
        put_string(b, p);
    }
    var out: u8[>..] = [];
    out.append("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    var text: u8[>..] = [];
    base64::encode(text, b);
    var off = 0;
    while off < text.len {
        let n = ::min(70, text.len - off);
        out.append(text[off..off + n]);
        out.push('\n');
        off += n;
    }
    out.append("-----END OPENSSH PRIVATE KEY-----\n");
    return out, true;
}
