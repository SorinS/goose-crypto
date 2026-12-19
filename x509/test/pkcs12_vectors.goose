// vectors/pkcs12.txt: PKCS #12 files from openssl (scripts/pkcs12_vectors.py)
// for an RSA and a P-256 key with their chain, under openssl 3's default
// PBES2 with AES-256 and a SHA-256 MAC, AES-128 with SHA-1, the legacy RC2
// and 3DES PBEs Go's x/crypto/pkcs12 reads, 2-key 3DES, 128-bit RC2, no
// encryption, no MAC and a SHA-512 MAC; empty, ASCII and non-ASCII
// passwords. Each decodes to openssl's key and certificates; a wrong
// password and a changed byte are refused, and so is a file without a MAC
// under any password but the empty one. Each key and its certificates
// are encoded again with pkcs12_encode and read back.
import std;
import crypto from "../..";
import crypto.x509;
import crypto.asn1;
import crypto.bignum;
import crypto.x509.keys;
import crypto.x509.pkcs12;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; if failures <= 10 { print("FAIL ", what); } }
}

fn unhex(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    if s == "-" { return out; }
    var i = 0;
    while i < s.len {
        let v, ok = parse_int(s[i..i + 2], 16);
        assert(ok);
        out.push(v as! u8);
        i += 2;
    }
    return out;
}

// pfx with its MacData digest n bytes longer (shorter for n < 0), every
// enclosing length rewritten: a digest that is not the hash's length.
fn mac_resized(pfx: const u8[:], n: i64) -> u8[>..] {
    let top, okt = asn1::read(pfx, 0, pfx.len);
    let p, okp = asn1::children_of(pfx, top, asn1::SEQUENCE);
    let md, okmd = asn1::children_of(pfx, p[2], asn1::SEQUENCE);
    let di, okdi = asn1::children_of(pfx, md[0], asn1::SEQUENCE);
    let d = pfx[di[1].off..di[1].end];
    var digest: u8[>..] = [];
    digest.append(d[..::min(d.len, d.len + n)]);
    while digest.len < d.len + n { digest.push(0); }
    var dinfo: u8[>..] = [];
    dinfo.append(pfx[di[0].start..di[0].end]);
    asn1::put_octets(dinfo, digest);
    var mac: u8[>..] = [];
    asn1::put(mac, asn1::SEQUENCE, dinfo);
    for t in md[1..] { mac.append(pfx[t.start..t.end]); }
    var body: u8[>..] = [];
    body.append(pfx[p[0].start..p[0].end]);
    body.append(pfx[p[1].start..p[1].end]);
    asn1::put(body, asn1::SEQUENCE, mac);
    var out: u8[>..] = [];
    asn1::put(out, asn1::SEQUENCE, body);
    return out;
}

fn main() {
    for line in split(embed_file("vectors/pkcs12.txt"), '\n') {
        let w = words(line);
        if w.len == 0 { continue; }
        let label = w[1];
        let pw = unhex(w[2]);
        let want_key, okw_e = x509::parse_private_key(unhex(w[3]));
        let okw = okw_e == x509::OK;
        let pfx = unhex(w[5]);
        let key, certs, e = x509::pkcs12_decode(pfx, pw);
        if (label == "rsa-nomac" || label == "p256-nomac") && pw.len > 0 {
            // No MAC to hold the file to a password: refused, as in Go.
            check("no MAC under a password", e == x509::ERR_BAD_PASSWORD && key.len == 0 && certs.len == 0);
            continue;
        }
        let k, okk_e = x509::parse_private_key(key);
        let okk = okk_e == x509::OK;
        check(label, okw && e == x509::OK && okk && x509::marshal_pkcs8(k) == x509::marshal_pkcs8(want_key));
        // The same certificates, in either order (openssl writes the
        // leaf's bag last when it has a key id).
        let want = unhex(w[4]);
        let first, ok1 = asn1::read(want, 0, want.len);
        var swapped: u8[>..] = [];
        swapped.append(want[first.end..]);
        swapped.append(want[..first.end]);
        check("certificates", certs == want || certs == swapped);
        var wrong: u8[>..] = [];
        wrong.append(pw);
        wrong.push('x');
        let k2, c2, e2 = x509::pkcs12_decode(pfx, wrong);
        let nomac = label == "rsa-nomac" || label == "p256-nomac";
        let plain = label == "rsa-plain" || label == "p256-plain";
        // Without a MAC or encryption a password cannot be wrong; with
        // encryption but no MAC it shows as bad padding or a broken key,
        // or (rarely) a key that does not parse.
        if !plain || !nomac {
            let pk2, okp2_e = x509::parse_private_key(k2);
            let okp2 = okp2_e == x509::OK;
            check("wrong password", e2 != x509::OK || (nomac && !okp2) || plain);
        }
        var bad: u8[>..] = [];
        bad.append(pfx);
        bad[bad.len / 2] ^= 1;
        let k3, c3, e3 = x509::pkcs12_decode(bad, pw);
        check("changed", e3 != x509::OK || nomac);
        // Encoded again here (PBES2, AES-256, a SHA-256 MAC; 16 rounds to
        // keep the test short) and decoded to the same key and certificates.
        if okk {
            let again, ee = x509::pkcs12_encode(key, want, pw, 16);
            let k4, c4, e4 = x509::pkcs12_decode(again, pw);
            let kk4, okk4_e = x509::parse_private_key(k4);
            let okk4 = okk4_e == x509::OK;
            check("encoded and read back", ee == x509::OK && e4 == x509::OK && okk4 &&
                  x509::marshal_pkcs8(kk4) == x509::marshal_pkcs8(k) && c4 == want);
            let k5, c5, e5 = x509::pkcs12_decode(again, wrong);
            check("encoded: a wrong password refused", e5 == x509::ERR_BAD_PASSWORD);
        }
    }
    let lone, el = x509::pkcs12_encode("", "", "pw", 16);
    let k6, c6, e6 = x509::pkcs12_decode(lone, "pw");
    check("encoded empty", el == x509::OK && e6 == x509::OK && k6.len == 0 && c6.len == 0);
    // A MAC of another length than its hash's is malformed, under the right
    // password too (it is compared with the computed one only when it fits).
    let k7, c7, e7 = x509::pkcs12_decode(mac_resized(lone, 0), "pw");
    check("rebuilt unchanged", e7 == x509::OK);
    let k8, c8, e8 = x509::pkcs12_decode(mac_resized(lone, -1), "pw");
    check("a short MAC", e8 == x509::ERR_MALFORMED && k8.len == 0 && c8.len == 0);
    let k9, c9, e9 = x509::pkcs12_decode(mac_resized(lone, 1), "pw");
    check("a long MAC", e9 == x509::ERR_MALFORMED);
    let bmp, ok = x509_detail::bmp_password("a\xc3\xa9");
    check("bmp password", ok && bmp == "\x00a\x00\xe9\x00\x00");
    let bmp2, ok2 = x509_detail::bmp_password("\xf0\x9f\x98\x80");
    check("past U+FFFF", !ok2);
    print("pkcs12 vectors: ", checks, " checks, ", failures, " failed");
    assert(failures == 0);
}
