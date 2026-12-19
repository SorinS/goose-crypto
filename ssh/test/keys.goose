// ssh's wire encoding and ssh.keys, against ssh-keygen and Go
// (vectors/keys.txt, scripts/gen_keys.py):
// - mpints, strings and name-lists, and negotiation;
// - every key file parses (OpenSSH's format, PEM PKCS #1, SEC 1, PKCS #8)
//   to the public key of its .pub line, with ssh-keygen's fingerprints;
// - Go's signatures verify, for every algorithm of each key; this
//   package's verify too, and a changed byte, another algorithm or
//   another key does not;
// - passphrase-protected keys, ssh-keygen's under every key file cipher
//   and Go's: KEY_ENCRYPTED without the passphrase, KEY_BAD_PASSPHRASE
//   with another, the key with it; written here under each cipher, read
//   back; a changed tag or a truncated file refused;
// - authorized_keys lines with options and comments, and keys written in
//   OpenSSH's format read back.
import std;
import crypto from "../..";
import crypto.ssh;
import crypto.bignum;
import crypto.asn1;
import crypto.x509;
import crypto.ssh.keys;
import crypto.ssh.conn;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; if failures <= 20 { print("FAIL ", what); } }
}

fn unhex(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i = 0;
    while i + 1 < s.len {
        let v, ok = parse_int(s[i..i + 2], 16);
        out.push(v as! u8);
        i += 2;
    }
    return out;
}

fn hex(b: const u8[:]) -> u8[>..] {
    var o: u8[>..] = [];
    for x in b { format_uint(o, x, 16, 2, '0'); }
    return o;
}

// The vector files, by name.
fn key_file(name: const u8[:]) -> const u8[:] {
    if name == "ed25519" { return embed_file("vectors/key_ed25519"); }
    if name == "ecdsa256" { return embed_file("vectors/key_ecdsa256"); }
    if name == "ecdsa384" { return embed_file("vectors/key_ecdsa384"); }
    if name == "ecdsa521" { return embed_file("vectors/key_ecdsa521"); }
    if name == "rsa2048" { return embed_file("vectors/key_rsa2048"); }
    if name == "rsa3072" { return embed_file("vectors/key_rsa3072"); }
    if name == "rsa_pem" { return embed_file("vectors/key_rsa_pem"); }
    if name == "rsa_pkcs8" { return embed_file("vectors/key_rsa_pkcs8"); }
    if name == "ecdsa256_sec1" { return embed_file("vectors/key_ecdsa256_sec1"); }
    if name == "ecdsa384_pkcs8" { return embed_file("vectors/key_ecdsa384_pkcs8"); }
    return embed_file("vectors/key_ed25519_pkcs8");
}

fn enc_file(name: const u8[:]) -> const u8[:] {
    if name == "ed25519_aes256ctr" { return embed_file("vectors/key_ed25519_aes256ctr"); }
    if name == "ed25519_aes192ctr" { return embed_file("vectors/key_ed25519_aes192ctr"); }
    if name == "ed25519_aes128ctr" { return embed_file("vectors/key_ed25519_aes128ctr"); }
    if name == "ed25519_aes256cbc" { return embed_file("vectors/key_ed25519_aes256cbc"); }
    if name == "ed25519_aes192cbc" { return embed_file("vectors/key_ed25519_aes192cbc"); }
    if name == "ed25519_aes128cbc" { return embed_file("vectors/key_ed25519_aes128cbc"); }
    if name == "ed25519_aes256gcm" { return embed_file("vectors/key_ed25519_aes256gcm"); }
    if name == "ed25519_aes128gcm" { return embed_file("vectors/key_ed25519_aes128gcm"); }
    if name == "ed25519_chacha" { return embed_file("vectors/key_ed25519_chacha"); }
    if name == "ecdsa384_enc" { return embed_file("vectors/key_ecdsa384_enc"); }
    if name == "rsa2048_enc" { return embed_file("vectors/key_rsa2048_enc"); }
    return embed_file("vectors/key_rsa3072_go");
}

fn pub_file(name: const u8[:]) -> const u8[:] {
    if name == "ed25519" { return embed_file("vectors/key_ed25519.pub"); }
    if name == "ecdsa256" { return embed_file("vectors/key_ecdsa256.pub"); }
    if name == "ecdsa384" { return embed_file("vectors/key_ecdsa384.pub"); }
    if name == "ecdsa521" { return embed_file("vectors/key_ecdsa521.pub"); }
    if name == "rsa2048" { return embed_file("vectors/key_rsa2048.pub"); }
    if name == "rsa3072" { return embed_file("vectors/key_rsa3072.pub"); }
    if name == "rsa_pem" { return embed_file("vectors/key_rsa_pem.pub"); }
    if name == "rsa_pkcs8" { return embed_file("vectors/key_rsa_pkcs8.pub"); }
    if name == "ecdsa256_sec1" { return embed_file("vectors/key_ecdsa256_sec1.pub"); }
    if name == "ecdsa384_pkcs8" { return embed_file("vectors/key_ecdsa384_pkcs8.pub"); }
    return embed_file("vectors/key_ed25519_pkcs8.pub");
}

fn wire() {
    var b: u8[>..] = [];
    ssh_detail::put_mpint(b, unhex("00"));
    ssh_detail::put_mpint(b, unhex("0080"));
    ssh_detail::put_mpint(b, unhex("09a378f9b2e332a7"));
    ssh_detail::put_mpint(b, unhex("7f"));
    // RFC 4251 §5's examples: 0, 0x80 (a zero byte added), 0x9a378f9b2e332a7.
    check("mpints", hex(b) == str("00000000", "000000020080", "0000000809a378f9b2e332a7", "000000017f"));
    var r = ssh::rd(b);
    let z, ok0 = ssh_detail::get_mpint(r, b);
    let x80, ok1 = ssh_detail::get_mpint(r, b);
    let big, ok2 = ssh_detail::get_mpint(r, b);
    let x7f, ok3 = ssh_detail::get_mpint(r, b);
    check("mpints back", ok0 && ok1 && ok2 && ok3 && ssh_detail::done(r) && z.end == z.pos &&
          hex(ssh::bytes(x80, b)) == "80" && hex(ssh::bytes(big, b)) == "09a378f9b2e332a7");
    let neg = unhex("00000001ff");
    var rn = ssh::rd(neg);
    let n1, okn = ssh_detail::get_mpint(rn, neg);
    check("negative mpint", !okn);
    let lead = unhex("000000020001");
    var rl = ssh::rd(lead);
    let l1, okl = ssh_detail::get_mpint(rl, lead);
    check("non-minimal mpint", !okl);
    let short = unhex("00000005abcd");
    var rs = ssh::rd(short);
    let s1 = ssh::get_string(rs, short);
    check("string past the end", rs.bad);
    check("negotiate", ssh::negotiate("a,b,c", "c,b") == "b" && ssh::negotiate("a", "b").len == 0 &&
          ssh::negotiate("curve25519-sha256,ecdh-sha2-nistp256", "ecdh-sha2-nistp256,curve25519-sha256") ==
          "curve25519-sha256");
    check("has_name", ssh_detail::has_name("aa,bb", "bb") && !ssh_detail::has_name("aa,bbb", "bb") && !ssh_detail::has_name("", "a"));
}

fn pem(der: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    asn1::pem_encode(out, "OPENSSH PRIVATE KEY", der);
    return out;
}

// An "enc" line: name, key name, cipher, rounds, passphrase ('+' for ' ').
fn encrypted(w: const u8[:][:]) {
    let text = enc_file(w[1]);
    let base, eb = ssh::parse_private_key(key_file(w[2]));
    var pass: u8[>..] = [];
    for c in w[5] { pass.push(if c == '+' { ' ' } else { c }); }
    let k0, e0 = ssh::parse_private_key(text);
    check(str("needs a passphrase ", w[1]), e0 == ssh::KEY_FILE_ENCRYPTED);
    let k1, e1 = ssh::parse_private_key(text, "wrong horse");
    check(str("wrong passphrase ", w[1]), e1 == ssh::KEY_FILE_BAD_PASSPHRASE);
    let k, e = ssh::parse_private_key(text, pass);
    let comment = if w[1] == "rsa3072_go" { str("test ", w[1]) } else { str("test ", w[2]) };
    check(str("passphrase ", w[1]), e == ssh::KEY_FILE_OK && eb == ssh::KEY_FILE_OK && k.public.blob[..] == base.public.blob[..] &&
          k.comment == comment);
    if e != ssh::KEY_FILE_OK { return; }
    let salg = if k.key.kind == x509::KEY_RSA { "rsa-sha2-256" } else { ssh::key_type(k.key.kind) };
    let s, oks = ssh::sign(k, salg, "data");
    let sb, oksb = ssh::sign(base, salg, "data");
    check(str("signs ", w[1]), oks && oksb && (s == sb || ssh_detail::is_ecdsa(k.key.kind)));
    // Written here under the same cipher, read back.
    let mine = ssh::marshal_private_key(k, "another one", w[3], 1);
    let k2, e2 = ssh::parse_private_key(mine, "another one");
    let k3, e3 = ssh::parse_private_key(mine, pass);
    check(str("written ", w[3]), e2 == ssh::KEY_FILE_OK && k2.public.blob[..] == k.public.blob[..] && k2.comment == k.comment &&
          e3 == ssh::KEY_FILE_BAD_PASSPHRASE);
    // A changed tag (the last byte of an AEAD's file) or the file cut short.
    let blocks, okb = asn1::pem_decode(mine, "OPENSSH PRIVATE KEY");
    for blk in blocks {
        var bad = copy(blk);
        bad[bad.len - 1] ^= 1;
        let k4, e4 = ssh::parse_private_key(pem(bad), "another one");
        check(str("changed ", w[3]), if w[3].ends_with("@openssh.com") { e4 == ssh::KEY_FILE_BAD_PASSPHRASE } else { e4 != ssh::KEY_FILE_OK });
        let k5, e5 = ssh::parse_private_key(pem(blk[..blk.len - 1]), "another one");
        check(str("cut short ", w[3]), e5 == ssh::KEY_FILE_MALFORMED);
    }
}

fn keys() {
    let data = unhex("7468652064617461207369676e656420666f72207373682e6b65797327207465737473");
    var other = ssh::generate_key(x509::KEY_ED25519);
    for line in split(embed_file("vectors/keys.txt"), '\n') {
        let w = words(line);
        if w.len == 6 && w[0] == "enc" { encrypted(w); continue; }
        if w.len < 5 { continue; }
        let k, e = ssh::parse_private_key(key_file(w[1]));
        check(str("parse ", w[1]), e == ssh::KEY_FILE_OK);
        if e != ssh::KEY_FILE_OK { continue; }
        let pub_ak, okp = ssh::parse_authorized_key(pub_file(w[1]));
        let pub = pub_ak.key;
        let opts = pub_ak.options;
        let comment = pub_ak.comment;
        check(str("pub line ", w[1]), okp && comment == str("test ", w[1]) && opts.len == 0);
        if w[0] == "key" {
            check(str("public key ", w[1]), k.public.blob[..] == pub.blob[..] && ssh::key_type(k.key.kind) == w[2]);
            check(str("sha256 ", w[1]), ssh::fingerprint_sha256(pub) == w[3]);
            check(str("md5 ", w[1]), ssh::fingerprint_md5(pub) == w[4]);
            // The authorized_keys line, as ssh-keygen wrote it.
            let fields = words(pub_file(w[1]));
            let mine = ssh::marshal_authorized_key(pub, str("test ", w[1]));
            check(str("line ", w[1]), words(mine)[1] == fields[1]);
            // Written in OpenSSH's format, read back.
            let text = ssh::marshal_private_key(k);
            let k2, e2 = ssh::parse_private_key(text);
            check(str("round trip ", w[1]), e2 == ssh::KEY_FILE_OK && k2.public.blob[..] == k.public.blob[..] &&
                  k2.comment == k.comment);
            continue;
        }
        // A signature by Go.
        let alg = w[2];
        let sig = unhex(w[4]);
        check(str("go sig ", w[1], " ", alg), ssh::verify(pub, alg, data, sig));
        var bad = copy(sig);
        bad[bad.len - 1] ^= 1;
        check(str("changed sig ", w[1], " ", alg), !ssh::verify(pub, alg, data, bad));
        check(str("other data ", w[1], " ", alg), !ssh::verify(pub, alg, "other", sig));
        check(str("other key ", w[1], " ", alg), !ssh::verify(other.public, alg, data, sig));
        let wrong: const u8[:] = if alg == "rsa-sha2-256" { "rsa-sha2-512" } else { "rsa-sha2-256" };
        check(str("named otherwise ", w[1], " ", alg), !ssh::verify(pub, wrong, data, sig));
        // One of this package's, checked here and by Go (scripts/go_interop.py).
        let mine, okm = ssh::sign(k, alg, data);
        check(str("own sig ", w[1], " ", alg), okm && ssh::verify(pub, alg, data, mine));
        // Ed25519 and RSA PKCS #1 v1.5 are deterministic: the same signature
        // as Go's (whose ECDSA is randomized, unlike RFC 6979's here).
        if !alg.starts_with("ecdsa") { check(str("same as go ", w[1], " ", alg), mine == sig); }
    }
}

fn lines() {
    let pub = embed_file("vectors/key_ed25519.pub");
    let f = words(pub);
    let with_opts = str("command=\"echo \\\"hi there\\\"\",no-pty,from=\"10.0.0.0/8\" ", f[0], " ", f[1], " some comment\n");
    let k_ak, ok = ssh::parse_authorized_key(with_opts);
    let k = k_ak.key;
    let opts = k_ak.options;
    let comment = k_ak.comment;
    check("options", ok && opts == "command=\"echo \\\"hi there\\\"\",no-pty,from=\"10.0.0.0/8\"" && comment == "some comment");
    let k2_ak, ok2 = ssh::parse_authorized_key(str(f[0], " ", f[1]));
    let k2 = k2_ak.key;
    let o2 = k2_ak.options;
    let c2 = k2_ak.comment;
    check("no comment", ok2 && c2.len == 0);
    let k3_ak, ok3 = ssh::parse_authorized_key("# a comment line");
    let k3 = k3_ak.key;
    let o3 = k3_ak.options;
    let c3 = k3_ak.comment;
    check("comment line", !ok3);
    let k4_ak, ok4 = ssh::parse_authorized_key(str("ssh-rsa ", f[1]));
    let k4 = k4_ak.key;
    let o4 = k4_ak.options;
    let c4 = k4_ak.comment;
    check("type mismatch", !ok4);
    let k5_ak, ok5 = ssh::parse_authorized_key(str(f[0], " AAAA!!!"));
    let k5 = k5_ak.key;
    let o5 = k5_ak.options;
    let c5 = k5_ak.comment;
    check("bad base64", !ok5);
    let k6, e6 = ssh::parse_private_key("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n");
    check("malformed key", e6 == ssh::KEY_FILE_MALFORMED);
    // Fresh keys of each kind sign and verify.
    let kinds: i64[5] = [x509::KEY_ED25519, x509::KEY_EC_P256, x509::KEY_EC_P384, x509::KEY_EC_P521, x509::KEY_RSA];
    for kind in kinds {
        let g = ssh::generate_key(kind, 2048);
        let alg: const u8[:] = if kind == x509::KEY_RSA { "rsa-sha2-256" } else { ssh::key_type(kind) };
        let s, oks = ssh::sign(g, alg, "hello");
        let p, okp = ssh::parse_public_key(g.public.blob);
        check(str("generated ", ssh::key_type(kind)), oks && okp && ssh::verify(p, alg, "hello", s));
    }
}

fn put_str(w: u8[>..]&, s: const u8[:]) {
    let n = s.len as! u32;
    w.push((n >> 24) as! u8); w.push(((n >> 16) & 255) as! u8); w.push(((n >> 8) & 255) as! u8); w.push((n & 255) as! u8);
    w.append(s);
}

// An unencrypted OpenSSH file for a P-256 public key with private scalar
// d's bytes (an mpint's).
fn ecdsa_file(pub_blob: const u8[:], d: const u8[:]) -> u8[>..] {
    var priv: u8[>..] = [];
    priv.append([0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78]);
    priv.append(pub_blob);                      // type, curve, point
    put_str(priv, d);
    put_str(priv, "");
    var fill: u8 = 1;
    while priv.len % 8 != 0 { priv.push(fill); fill++; }
    var w: u8[>..] = [];
    w.append("openssh-key-v1");
    w.push(0);
    put_str(w, "none");
    put_str(w, "none");
    put_str(w, "");
    w.append([0, 0, 0, 1]);
    put_str(w, pub_blob);
    put_str(w, priv);
    return pem(w);
}

// An ECDSA scalar outside 1 <= d < n is refused, not taken to the curve.
fn ecdsa_scalar_range() {
    // A key whose scalar's mpint is its bytes as they are (top bit clear).
    var g = ssh::generate_key(x509::KEY_EC_P256);
    while g.key.ec_sk[0] >= 0x80 || g.key.ec_sk[0] == 0 { g = ssh::generate_key(x509::KEY_EC_P256); }
    let ok_k, ok_e = ssh::parse_private_key(ecdsa_file(g.public.blob[..], g.key.ec_sk[..]));
    check("ecdsa scalar in range", ok_e == ssh::KEY_FILE_OK);
    let n = unhex("00ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    let k1, e1 = ssh::parse_private_key(ecdsa_file(g.public.blob[..], n));
    check("ecdsa scalar n", e1 == ssh::KEY_FILE_MALFORMED);
    let k2, e2 = ssh::parse_private_key(ecdsa_file(g.public.blob[..], ""));
    check("ecdsa scalar 0", e2 == ssh::KEY_FILE_MALFORMED);
}

// What ssh cannot do with its input is refused, where it aborted or wrote
// garbage: kinds and sizes generate_key does not make, key files for a key
// held elsewhere or under an unknown cipher, an algorithm the key cannot
// sign with, names and a password past their fields.
fn refusals() {
    let gx, okgx = ssh::generate_key(x509::KEY_X448);
    let gr, okgr = ssh::generate_key(x509::KEY_RSA, 1000);
    check("generate_key: another kind or size", !okgx && !okgr);
    let k, okk = ssh::generate_key(x509::KEY_ED25519);
    let f1, okf1 = ssh::marshal_private_key(k, "pw", "rot13");
    let f2, okf2 = ssh::marshal_private_key(k, "pw", "aes256-ctr", 0);
    check("marshal_private_key: cipher, rounds", okk && !okf1 && f1.len == 0 && !okf2 && f2.len == 0);
    let x, okx = x509::external_key(x509::marshal_public_key(k.key));
    let held, okh = ssh::private_key(x);
    let f3, okf3 = ssh::marshal_private_key(held);
    let s1, oks1 = ssh::sign(held, ssh::SIG_ED25519, "data");
    check("a key held elsewhere: no key file, no plain signature", okx && okh && !okf3 && f3.len == 0 && !oks1);
    let s2, oks2 = ssh::sign(k, ssh::SIG_RSA_SHA256, "data");
    check("sign: an algorithm the key cannot sign with", !oks2 && s2.len == 0);
    var asked = 0;
    let s3, oks3 = ssh::sign(k, ssh::SIG_ED25519, "data") { kk, req => asked++; x509::sign_data(kk, req) };
    let s4, oks4 = ssh::sign(held, ssh::SIG_ED25519, "data") { kk, req => asked++; x509::sign_data(k.key, req) };
    check("sign<F>: F only for a key held elsewhere", oks3 && oks4 && asked == 1 &&
          ssh::verify(k.public, ssh::SIG_ED25519, "data", s3) && ssh::verify(k.public, ssh::SIG_ED25519, "data", s4));
    var long_name: u8[>..] = [];
    long_name.resize(256, 'a');
    let c1, okc1 = ssh::client_config(long_name, "example.com");
    var c2, okc2 = ssh::client_config("alice", "example.com");
    var long_pw: u8[>..] = [];
    long_pw.resize(257, 'p');
    var long_comment: u8[>..] = [];
    long_comment.append(ssh::marshal_authorized_key(k.public, ""));
    long_comment.pop();
    long_comment.push(' ');
    for i in 1100 { long_comment.push('c'); }
    let ak, okak = ssh::parse_authorized_key(long_comment);
    check("parse_authorized_key: a comment past 1024 bytes", !okak);
    var fixed, okf = ssh::client_config("alice", "example.com");
    fixed.host_key_check = ssh::HOST_KEY_CHECK_FIXED;
    fixed.fixed_host_key.append(k.public.blob);
    let other, oko = ssh::generate_key(x509::KEY_ED25519);
    check("check_host_key: a code, and its words", okf && oko && ssh::check_host_key(fixed, k.public) == ssh::HOST_KEY_OK &&
          ssh::check_host_key(fixed, other.public) == ssh::HOST_KEY_MISMATCH &&
          ssh::host_key_text(ssh::HOST_KEY_MISMATCH) == "host key mismatch");
    check("client_config and set_password: past their fields", !okc1 && okc2 && !ssh::set_password(c2, long_pw) &&
          !c2.has_password && ssh::set_password(c2, "pw"));
}

fn main() {
    wire();
    ecdsa_scalar_range();
    keys();
    lines();
    refusals();
    print("keys: ", checks, " checks, ", failures, " failed");
    if failures > 0 { exit(1); }
}
