// x509.create: making certificates, certificate requests and CRLs, as
// Go's x509.CreateCertificate, CreateCertificateRequest and
// CreateRevocationList do. A Template holds a certificate's fields; names
// are built from RFC 4514 text, SANs and name constraints with small
// builders, and the issuer is a parsed Cert (or none, for a self-signed
// one) with its private key.

namespace x509;

import std;
import x509;
import asn1;
import x509.keys;
import bignum;
import bignum.sha1;
import os;

// --- Names --------------------------------------------------------------------

fn x509_detail::attr_oid(name: const u8[:]) -> const u8[:] {
    if name == "CN" { return "2.5.4.3"; }
    if name == "C" { return "2.5.4.6"; }
    if name == "L" { return "2.5.4.7"; }
    if name == "ST" { return "2.5.4.8"; }
    if name == "street" { return "2.5.4.9"; }
    if name == "O" { return "2.5.4.10"; }
    if name == "OU" { return "2.5.4.11"; }
    if name == "serialNumber" { return "2.5.4.5"; }
    if name == "SN" { return "2.5.4.4"; }
    if name == "GN" { return "2.5.4.42"; }
    if name == "title" { return "2.5.4.12"; }
    if name == "organizationIdentifier" { return "2.5.4.97"; }
    if name == "DC" { return "0.9.2342.19200300.100.1.25"; }
    if name == "UID" { return "0.9.2342.19200300.100.1.1"; }
    if name == "emailAddress" { return "1.2.840.113549.1.9.1"; }
    return "";
}

// One AttributeTypeAndValue. Values are PrintableString where they fit,
// else UTF8String; emailAddress and DC are IA5String; C and serialNumber
// must be printable.
fn x509_detail::put_atv(out: u8[>..]&, oid: const u8[:], value: const u8[:]) -> bool {
    var body: u8[>..] = [];
    asn1::put_oid(body, oid);
    if oid == "1.2.840.113549.1.9.1" || oid == "0.9.2342.19200300.100.1.25" {
        for c in value { if c >= 0x80 { return false; } }
        asn1::put(body, asn1::IA5_STRING, value);
    } else if asn1::printable_ok(value) {
        asn1::put(body, asn1::PRINTABLE_STRING, value);
    } else {
        if oid == "2.5.4.6" || oid == "2.5.4.5" || !asn1::utf8_valid(value) { return false; }
        asn1::put(body, asn1::UTF8_STRING, value);
    }
    asn1::put(out, asn1::SEQUENCE, body);
    return true;
}

// A Name from RFC 4514 text, most specific first ("CN=example.com,O=Ex,C=US"),
// with `+` for multi-valued RDNs and backslash escapes; the empty text is
// the empty Name. False for an attribute without a known short name.
fn name_der(text: const u8[:]) -> u8[>..], bool {
    var rdns: u8[][>..] = [];
    var rdn: u8[>..] = [];
    var key: u8[>..] = [];
    var val: u8[>..] = [];
    var in_value = false;
    var ok = true;
    var i = 0;
    while i <= text.len {
        let end = i == text.len;
        let c: u8 = if end { 0 } else { text[i] };
        if !end && c == '\\' && i + 1 < text.len {
            val.push(text[i + 1]);
            i += 2;
            continue;
        }
        if !in_value && !end && c == '=' { in_value = true; i++; continue; }
        if end || c == ',' || c == '+' {
            if key.len > 0 || val.len > 0 {
                let oid = x509_detail::attr_oid(key);
                if oid.len == 0 || !in_value || !x509_detail::put_atv(rdn, oid, val) { rdns.clear(); var bad: u8[>..] = []; return bad, false; }
            }
            key.clear();
            val.clear();
            in_value = false;
            if (end || c == ',') && rdn.len > 0 {
                var set: u8[>..] = [];
                asn1::put(set, asn1::SET, rdn);
                rdns.push(copy(set));
                rdn.clear();
            }
            i++;
            continue;
        }
        if in_value { val.push(c); } else { key.push(c); }
        i++;
    }
    // The text is most specific first; the DER sequence is the reverse.
    var body: u8[>..] = [];
    var n = rdns.len;
    while n > 0 {
        n--;
        var k = 0;
        for r in rdns { if k == n { body.append(r); } k++; }
    }
    var out: u8[>..] = [];
    asn1::put(out, asn1::SEQUENCE, body);
    return out, true;
}

// --- General names --------------------------------------------------------------

// Builders for a GeneralNames list (subjectAltName) or GeneralSubtrees
// (name constraints): each appends one entry to `list`, a Template's
// field or any byte array of the caller's, bounded or growable.
fn add_dns<T>(list: T&, name: const u8[:]) {
    var e: u8[>..] = [];
    asn1::put(e, asn1::ctx(2, false), name);
    list.append(e);
}

fn add_email<T>(list: T&, mailbox: const u8[:]) {
    var e: u8[>..] = [];
    asn1::put(e, asn1::ctx(1, false), mailbox);
    list.append(e);
}

fn add_uri<T>(list: T&, uri: const u8[:]) {
    var e: u8[>..] = [];
    asn1::put(e, asn1::ctx(6, false), uri);
    list.append(e);
}

// An address (4 or 16 bytes); in name constraints, the address followed
// by its mask.
fn add_ip<T>(list: T&, addr: const u8[:]) {
    var e: u8[>..] = [];
    asn1::put(e, asn1::ctx(7, false), addr);
    list.append(e);
}

fn add_dirname<T>(list: T&, name: const u8[:]) {
    var e: u8[>..] = [];
    asn1::put(e, asn1::ctx(4, true), name);
    list.append(e);
}

// --- Certificates -----------------------------------------------------------------

// A certificate's fields, each with a default. A zero `sig_alg` means the
// issuer key's default; an empty `serial` (a magnitude) a random 16-byte
// one. `subject` is Name DER (template fills it from text).
// `basic_constraints` writes the extension (always for a CA); `path_len` -1
// means none. `key_usage` and `ext_key_usage` (KU_* and EKU_* masks) are
// left out at 0. SAN and the name constraints' subtrees (filled by the
// add_* builders), the policies (dotted OIDs, up to 16) and the CRL URLs
// (up to 4) are left out when empty. `extra` holds more Extension
// elements, DER, to append as they are.
struct Template {
    serial:            u8[..20]        = [],
    not_before:        i64             = 0,
    not_after:         i64             = 0,
    subject:           u8[..2048]      = [],
    sig_alg:           i64             = 0,
    sig_hash:          i64             = 0,
    basic_constraints: bool            = false,
    is_ca:             bool            = false,
    path_len:          i64             = -1,
    key_usage:         u32             = 0,
    ext_key_usage:     u32             = 0,
    san:               u8[..4096]      = [],
    permitted:         u8[..4096]      = [],
    excluded:          u8[..4096]      = [],
    policies:          u8[..128][..16] = [],
    crl_urls:          u8[..512][..4]  = [],
    extra:             u8[>..]         = [],
}

fn template(subject_text: const u8[:], not_before: i64, not_after: i64) -> Template, bool {
    var t = Template { not_before: not_before, not_after: not_after, .. };
    let n, ok = name_der(subject_text);
    if ok { t.subject.append(n); }
    return t, ok;
}

// An Extension (its OID, criticality, and the value's DER as the OCTET
// STRING's content), appended to out; false, writing nothing, for an OID
// that is not dotted text.
fn put_ext(out: u8[>..]&, oid: const u8[:], critical: bool, value: const u8[:]) -> bool {
    var body: u8[>..] = [];
    if !asn1::put_oid(body, oid) { return false; }
    if critical { asn1::put_bool(body, true); }
    asn1::put_octets(body, value);
    asn1::put(out, asn1::SEQUENCE, body);
    return true;
}

// A BIT STRING of the lowest `nbits` bits of mask, bit i of the mask as
// the string's bit i, with DER's trailing zeros dropped.
fn x509_detail::put_named_bits(out: u8[>..]&, mask: u32) {
    var bytes: u8[2] = [0; 2];
    var last = -1;
    for i in 9 {
        if mask & (1 << (i as u32)) != 0 {
            bytes[i / 8] = bytes[i / 8] | (0x80 >> (i % 8)) as! u8;
            last = i;
        }
    }
    let n = last / 8 + 1;
    let unused = 7 - last % 8;
    asn1::put_bits(out, bytes[..n], unused);
}

fn x509_detail::eku_oid(bit: u32) -> const u8[:] {
    if bit == x509::EKU_ANY { return "2.5.29.37.0"; }
    if bit == x509::EKU_SERVER_AUTH { return "1.3.6.1.5.5.7.3.1"; }
    if bit == x509::EKU_CLIENT_AUTH { return "1.3.6.1.5.5.7.3.2"; }
    if bit == x509::EKU_CODE_SIGNING { return "1.3.6.1.5.5.7.3.3"; }
    if bit == x509::EKU_EMAIL_PROTECTION { return "1.3.6.1.5.5.7.3.4"; }
    if bit == x509::EKU_TIME_STAMPING { return "1.3.6.1.5.5.7.3.8"; }
    return "1.3.6.1.5.5.7.3.9";
}

// The key identifier of a public key: the SHA-1 of its subjectPublicKey
// (RFC 5280 §4.2.1.2, method 1), as Go and openssl make it.
fn x509_detail::key_id(spki: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let t, ok = asn1::parse(spki);
    let p, okp = asn1::children_of(spki, t, asn1::SEQUENCE);
    if !ok || !okp || p.len != 2 { return out, false; }
    let bits, unused, okb = asn1::read_bits(spki, p[1]);
    if !okb { return out, false; }
    out.append(bignum::sha1(bits));
    return out, true;
}

fn x509_detail::put_extensions(out: u8[>..]&, t: const x509::Template&, spki: const u8[:], issuer_key_id: const u8[:]) -> bool {
    var exts: u8[>..] = [];
    if t.basic_constraints || t.is_ca {
        var bc: u8[>..] = [];
        if t.is_ca { asn1::put_bool(bc, true); }
        if t.is_ca && t.path_len >= 0 { asn1::put_i64(bc, t.path_len); }
        var v: u8[>..] = [];
        asn1::put(v, asn1::SEQUENCE, bc);
        x509::put_ext(exts, "2.5.29.19", true, v);
    }
    if t.key_usage != 0 {
        var v: u8[>..] = [];
        put_named_bits(v, t.key_usage);
        x509::put_ext(exts, "2.5.29.15", true, v);
    }
    if t.ext_key_usage != 0 {
        var body: u8[>..] = [];
        for i in 8 {
            let bit: u32 = 1 << (i as u32);
            if t.ext_key_usage & bit != 0 && bit != x509::EKU_OTHER { asn1::put_oid(body, eku_oid(bit)); }
        }
        var v: u8[>..] = [];
        asn1::put(v, asn1::SEQUENCE, body);
        x509::put_ext(exts, "2.5.29.37", false, v);
    }
    let ski, oks = key_id(spki);
    if !oks { return false; }
    var skiv: u8[>..] = [];
    asn1::put_octets(skiv, ski);
    x509::put_ext(exts, "2.5.29.14", false, skiv);
    if issuer_key_id.len > 0 {
        var aki: u8[>..] = [];
        asn1::put(aki, asn1::ctx(0, false), issuer_key_id);
        var v: u8[>..] = [];
        asn1::put(v, asn1::SEQUENCE, aki);
        x509::put_ext(exts, "2.5.29.35", false, v);
    }
    if t.san.len > 0 {
        var v: u8[>..] = [];
        asn1::put(v, asn1::SEQUENCE, t.san);
        // Critical when the subject is empty (RFC 5280 §4.2.1.6).
        x509::put_ext(exts, "2.5.29.17", t.subject.len <= 2, v);
    }
    if t.permitted.len > 0 || t.excluded.len > 0 {
        var body: u8[>..] = [];
        for which in 2 {
            let list = if which == 0 { t.permitted[..] } else { t.excluded[..] };
            if list.len == 0 { continue; }
            // Each GeneralName becomes a GeneralSubtree.
            var subs: u8[>..] = [];
            var off = 0;
            while off < list.len {
                let g, okg = asn1::read(list, off, list.len);
                if !okg { return false; }
                asn1::put(subs, asn1::SEQUENCE, list[g.start..g.end]);
                off = g.end;
            }
            asn1::put(body, asn1::ctx(which as! u32, true), subs);
        }
        var v: u8[>..] = [];
        asn1::put(v, asn1::SEQUENCE, body);
        x509::put_ext(exts, "2.5.29.30", true, v);
    }
    if t.policies.len > 0 {
        var body: u8[>..] = [];
        for oid in t.policies {
            let enc, oke = asn1::oid_encode(oid);
            if !oke { return false; }
            var pi: u8[>..] = [];
            asn1::put(pi, asn1::OID, enc);
            asn1::put(body, asn1::SEQUENCE, pi);
        }
        var v: u8[>..] = [];
        asn1::put(v, asn1::SEQUENCE, body);
        x509::put_ext(exts, "2.5.29.32", false, v);
    }
    if t.crl_urls.len > 0 {
        var body: u8[>..] = [];
        for url in t.crl_urls {
            if url.len == 0 { return false; }
            for c in url { if c >= 0x80 { return false; } }        // an IA5String
            var gn: u8[>..] = [];
            asn1::put(gn, asn1::ctx(6, false), url);
            var full: u8[>..] = [];
            asn1::put(full, asn1::ctx(0, true), gn);
            var dpn: u8[>..] = [];
            asn1::put(dpn, asn1::ctx(0, true), full);
            asn1::put(body, asn1::SEQUENCE, dpn);
        }
        var v: u8[>..] = [];
        asn1::put(v, asn1::SEQUENCE, body);
        x509::put_ext(exts, "2.5.29.31", false, v);
    }
    exts.append(t.extra);
    var seq3: u8[>..] = [];
    asn1::put(seq3, asn1::SEQUENCE, exts);
    asn1::put(out, asn1::ctx(3, true), seq3);
    return true;
}

// Signs a to-be-signed SEQUENCE: tbs, AlgorithmIdentifier, BIT STRING;
// empty and false when signing fails.
fn x509_detail::signed(tbs: const u8[:], alg_id: const u8[:], key: const x509::PrivateKey&, alg: i64, h: i64) -> u8[>..], bool {
    let r0, r1 = signed(tbs, alg_id, key, alg, h, x509::sign_data);
    return r0, r1;
}

fn x509_detail::signed<F>(tbs: const u8[:], alg_id: const u8[:], key: const x509::PrivateKey&, alg: i64, h: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let sig, ok = x509::sign(key, alg, h, tbs, F);
    if !ok { return out, false; }
    var body: u8[>..] = [];
    body.append(tbs);
    body.append(alg_id);
    asn1::put_bits(body, sig);
    asn1::put(out, asn1::SEQUENCE, body);
    return out, true;
}

fn x509_detail::pick_alg(t_alg: i64, t_hash: i64, key: const x509::PrivateKey&) -> i64, i64 {
    if t_alg != 0 { return t_alg, t_hash; }
    return x509::default_sig(key.kind);
}

// A certificate for the public key `spki` (SubjectPublicKeyInfo DER),
// issued by `issuer` with `issuer_key`, its key. OK, or why not:
// ERR_NOT_CA or ERR_KEY_USAGE when the issuer may not sign certificates,
// ERR_KEY_MISMATCH when issuer_key is not its key, ERR_MALFORMED
// for a template or key that will not encode, ERR_UNSUPPORTED_ALGORITHM
// when the key cannot sign with the algorithm asked for.
fn create_certificate(t: const Template&, spki: const u8[:], issuer: const Cert&,
                      issuer_key: const PrivateKey&) -> u8[>..], i64 {
    let r0, r1 = x509_detail::create_certificate_impl(t, spki, issuer, false, issuer_key, sign_data);
    return r0, r1;
}

fn create_certificate<F>(t: const Template&, spki: const u8[:], issuer: const Cert&,
                         issuer_key: const PrivateKey&) -> u8[>..], i64 {
    let r0, r1 = x509_detail::create_certificate_impl(t, spki, issuer, false, issuer_key, F);
    return r0, r1;
}

// A self-signed certificate: issued by its own subject with `key`, the
// private key of spki.
fn create_certificate(t: const Template&, spki: const u8[:], key: const PrivateKey&) -> u8[>..], i64 {
    let none = empty_cert();
    let r0, r1 = x509_detail::create_certificate_impl(t, spki, none, true, key, sign_data);
    return r0, r1;
}

fn create_certificate<F>(t: const Template&, spki: const u8[:], key: const PrivateKey&) -> u8[>..], i64 {
    let none = empty_cert();
    let r0, r1 = x509_detail::create_certificate_impl(t, spki, none, true, key, F);
    return r0, r1;
}

fn x509_detail::create_certificate_impl<F>(t: const x509::Template&, spki: const u8[:], issuer: const x509::Cert&, self_signed: bool,
                              issuer_key: const x509::PrivateKey&) -> u8[>..], i64 {
    var none: u8[>..] = [];
    let alg, h = x509_detail::pick_alg(t.sig_alg, t.sig_hash, issuer_key);
    if !x509::sig_fits_key(issuer_key.kind, alg, h) { return none, x509::ERR_UNSUPPORTED_ALGORITHM; }
    var issuer_name: u8[>..] = [];
    var issuer_kid: u8[>..] = [];
    if self_signed {
        issuer_name.append(t.subject);
        let kid, okk = x509_detail::key_id(spki);
        if !okk { return none, x509::ERR_MALFORMED; }
        issuer_kid = copy(kid);
        // The key must be the subject's own.
        if x509::marshal_public_key(issuer_key) != spki { return none, x509::ERR_KEY_MISMATCH; }
    } else {
        if !issuer.is_ca { return none, x509::ERR_NOT_CA; }
        if issuer.has_key_usage && issuer.key_usage & x509::KU_KEY_CERT_SIGN == 0 { return none, x509::ERR_KEY_USAGE; }
        issuer_name.append(issuer.der[issuer.subject.start..issuer.subject.end]);
        if issuer.ski.end > issuer.ski.off { issuer_kid.append(issuer.der[issuer.ski.off..issuer.ski.end]); }
        if x509::marshal_public_key(issuer_key) != issuer.der[issuer.spki.start..issuer.spki.end] { return none, x509::ERR_KEY_MISMATCH; }
    }
    var serial: u8[>..] = [];
    serial.append(t.serial);
    if serial.len == 0 {
        serial.resize(16, 0);
        assert(::random_bytes(serial));
        serial[0] = (serial[0] & 0x7f) | 0x01;               // positive, and 16 bytes long
    }
    let alg_id = x509::sig_alg_id(alg, h);
    var tbs: u8[>..] = [];
    var v3: u8[>..] = [];
    asn1::put_i64(v3, 2);
    asn1::put(tbs, asn1::ctx(0, true), v3);
    asn1::put_uint(tbs, serial);
    tbs.append(alg_id);
    tbs.append(issuer_name);
    var validity: u8[>..] = [];
    if !asn1::put_time(validity, t.not_before) || !asn1::put_time(validity, t.not_after) { return none, x509::ERR_MALFORMED; }
    asn1::put(tbs, asn1::SEQUENCE, validity);
    if t.subject.len == 0 { asn1::put(tbs, asn1::SEQUENCE, ""); } else { tbs.append(t.subject); }
    tbs.append(spki);
    if !x509_detail::put_extensions(tbs, t, spki, issuer_kid) { return none, x509::ERR_MALFORMED; }
    var tbs_seq: u8[>..] = [];
    asn1::put(tbs_seq, asn1::SEQUENCE, tbs);
    var cert, oks = x509_detail::signed(tbs_seq, alg_id, issuer_key, alg, h, F);
    if !oks { return none, x509::ERR_SIGNING; }
    // What was made must parse; and, signed by a signer (a key held
    // elsewhere), its signature must verify, as Go checks a crypto.Signer's.
    let c, pe = x509::parse(cert);
    var e2 = pe;
    if e2 == x509::OK && x509::is_external(issuer_key) {
        if self_signed { e2 = x509::check_signature(c, c); }
        else { e2 = x509::check_signature(c, issuer); }
        if e2 != x509::OK { e2 = x509::ERR_BAD_SIGNATURE; }
    }
    if e2 != x509::OK { cert.clear(); }
    return cert, e2;
}

// --- Certificate requests (PKCS #10, RFC 2986) ------------------------------------

struct Csr {
    subject: asn1::Tlv, spki: asn1::Tlv, key_type: i64, key: asn1::Tlv,
    info: asn1::Tlv, sig_alg: i64, sig_hash: i64, pss_salt: i64, sig: asn1::Tlv,
    has_san: bool, san: asn1::Tlv,
    der: u8[>..],
}

// A request for subject (Name DER) and the SAN entries in `san` (a
// GeneralNames builder's contents; empty for none), signed by key.
fn create_csr(subject: const u8[:], san: const u8[:], key: const PrivateKey&) -> u8[>..], i64 {
    let r0, r1 = create_csr(subject, san, key, sign_data);
    return r0, r1;
}

fn create_csr<F>(subject: const u8[:], san: const u8[:], key: const PrivateKey&) -> u8[>..], i64 {
    let csr, e = create_csr(subject, san, key, "", F);
    return csr, e;
}

// A request with more attributes: `more` holds whole Attribute elements
// (SEQUENCE { type, SET OF value }) laid end to end, put after the
// extensionRequest: challengePassword for SCEP (RFC 8894 §3.3.1), what an
// EST server's /csrattrs asks for (RFC 7030 §4.5).
fn create_csr(subject: const u8[:], san: const u8[:], key: const PrivateKey&, more: const u8[:]) -> u8[>..], i64 {
    let r0, r1 = create_csr(subject, san, key, more, sign_data);
    return r0, r1;
}

fn create_csr<F>(subject: const u8[:], san: const u8[:], key: const PrivateKey&, more: const u8[:]) -> u8[>..], i64 {
    let alg, h = default_sig(key.kind);
    if !sig_fits_key(key.kind, alg, h) { return [], ERR_UNSUPPORTED_ALGORITHM; }    // ML-KEM, X448: no signatures
    var info: u8[>..] = [];
    asn1::put_i64(info, 0);
    info.append(subject);
    info.append(marshal_public_key(key));
    var attrs: u8[>..] = [];
    if san.len > 0 {
        // extensionRequest (PKCS #9): a SET holding the Extensions.
        var v: u8[>..] = [];
        asn1::put(v, asn1::SEQUENCE, san);
        var exts: u8[>..] = [];
        put_ext(exts, "2.5.29.17", false, v);
        var extseq: u8[>..] = [];
        asn1::put(extseq, asn1::SEQUENCE, exts);
        var attr: u8[>..] = [];
        asn1::put_oid(attr, "1.2.840.113549.1.9.14");
        asn1::put(attr, asn1::SET, extseq);
        asn1::put(attrs, asn1::SEQUENCE, attr);
    }
    attrs.append(more);
    asn1::put(info, asn1::ctx(0, true), attrs);
    var info_seq: u8[>..] = [];
    asn1::put(info_seq, asn1::SEQUENCE, info);
    var csr, ok = x509_detail::signed(info_seq, sig_alg_id(alg, h), key, alg, h, F);
    if !ok { return csr, ERR_SIGNING; }
    if is_external(key) {                       // a signer's signature must verify
        let r, e = parse_csr(csr);
        if e != OK || check_csr(r) != OK { csr.clear(); return csr, ERR_BAD_SIGNATURE; }
    }
    return csr, OK;
}

fn parse_csr(der: const u8[:]) -> Csr, i64 {
    var r = Csr { subject: asn1::no_tlv(), spki: asn1::no_tlv(), key_type: KEY_UNKNOWN, key: asn1::no_tlv(), info: asn1::no_tlv(),
                  sig_alg: SIG_UNKNOWN, sig_hash: 0, pss_salt: 0, sig: asn1::no_tlv(), has_san: false, san: asn1::no_tlv(), der: [] };
    r.der.append(der);
    let d = r.der[..];
    let top, ok = asn1::parse(d);
    let parts, okp = asn1::children_of(d, top, asn1::SEQUENCE);
    if !ok || !okp || parts.len != 3 || parts[2].tag != asn1::BIT_STRING { return r, ERR_MALFORMED; }
    r.info = parts[0];
    r.sig = parts[2];
    let alg, h, salt = x509_detail::sig_alg_of(d, parts[1]);
    r.sig_alg = alg;
    r.sig_hash = h;
    r.pss_salt = salt;
    let f, okf = asn1::children_of(d, parts[0], asn1::SEQUENCE);
    if !okf || f.len != 4 || f[3].tag != asn1::ctx(0, true) { return r, ERR_MALFORMED; }
    let v, okv = asn1::read_i64(d, f[0]);
    if !okv || v != 0 { return r, ERR_MALFORMED; }
    r.subject = f[1];
    r.spki = f[2];
    let kind, key, okk = spki_of(d, f[2]);
    if !okk { return r, ERR_MALFORMED; }
    r.key_type = kind;
    r.key = key;
    let attrs, oka = asn1::children(d, f[3]);
    if !oka { return r, ERR_MALFORMED; }
    for a in attrs {
        let p, okat = asn1::children_of(d, a, asn1::SEQUENCE);
        if !okat || p.len != 2 || p[1].tag != asn1::SET { return r, ERR_MALFORMED; }
        if !asn1::oid_is(d, p[0], "1.2.840.113549.1.9.14") { continue; }
        let vals, okvals = asn1::children(d, p[1]);
        if !okvals || vals.len != 1 { return r, ERR_MALFORMED; }
        let exts, okx = asn1::children_of(d, vals[0], asn1::SEQUENCE);
        if !okx { return r, ERR_MALFORMED; }
        for e in exts {
            let ef, okef = asn1::children_of(d, e, asn1::SEQUENCE);
            if !okef || ef.len < 2 { return r, ERR_MALFORMED; }
            if asn1::oid_is(d, ef[0], "2.5.29.17") {
                let val = ef[ef.len - 1];
                let inner, oki = asn1::read(d, val.off, val.end);
                if !oki { return r, ERR_MALFORMED; }
                r.has_san = true;
                r.san = inner;
            }
        }
    }
    return r, OK;
}

// The one value of a request's attribute `oid` (a dotted OID), and 1; 0
// when absent; -1 when there more than once or with other than one value.
fn csr_attribute(r: const Csr&, oid: const u8[:]) -> asn1::Tlv, i64 {
    let d = r.der[..];
    let f, okf = asn1::children_of(d, r.info, asn1::SEQUENCE);
    if !okf || f.len != 4 { return asn1::no_tlv(), -1; }
    let attrs, oka = asn1::children(d, f[3]);
    if !oka { return asn1::no_tlv(), -1; }
    var found = asn1::no_tlv();
    var n: i64 = 0;
    for a in attrs {
        let p, okp = asn1::children_of(d, a, asn1::SEQUENCE);
        if !okp || p.len != 2 { return asn1::no_tlv(), -1; }
        if !asn1::oid_is(d, p[0], oid) { continue; }
        let vals, okv = asn1::children(d, p[1]);
        if !okv || vals.len != 1 || n > 0 { return asn1::no_tlv(), -1; }
        for v in vals { found = v; }
        n = 1;
    }
    return found, n;
}

// Whether the request is signed by the key it carries (CheckSignature).
fn check_csr(r: const Csr&) -> i64 {
    // verify takes a Cert; a stand-in holding the request's key does.
    var holder = empty_cert();
    holder.der.append(r.der);
    holder.key_type = r.key_type;
    holder.key = r.key;
    holder.spki = r.spki;                          // DSA's parameters are there
    let d = r.der[..];
    let sig, ok = key_bytes(d, r.sig);
    if !ok { return ERR_MALFORMED; }
    if r.sig_alg == SIG_UNKNOWN { return ERR_UNSUPPORTED_ALGORITHM; }
    return verify(holder, r.sig_alg, r.sig_hash, r.pss_salt, d[r.info.start..r.info.end], sig);
}

fn csr_dns_names(r: const Csr&) -> u8[][>..] {
    var holder = empty_cert();
    holder.der.append(r.der);
    holder.has_san = r.has_san;
    holder.san = r.san;
    return dns_names(holder);
}

// --- CRLs -------------------------------------------------------------------------

// One revoked certificate: its serial (big-endian magnitude), when, and
// why (a REASON_* value, or -1 for none given).
struct Revoked { serial: u8[..20] = [], time: i64 = 0, reason: i64 = -1 }

// A v2 CRL from `issuer` and its key, with an authority key identifier
// and a CRL number. OK, or ERR_KEY_USAGE (the issuer may not sign CRLs),
// ERR_KEY_MISMATCH (key is not the issuer's), ERR_UNSUPPORTED_ALGORITHM,
// ERR_MALFORMED (a time asn1::put_time cannot write) or ERR_SIGNING.
fn create_crl(issuer: const Cert&, key: const PrivateKey&, entries: const Revoked[:], this_update: i64,
              next_update: i64, number: i64) -> u8[>..], i64 {
    let r0, r1 = create_crl(issuer, key, entries, this_update, next_update, number, sign_data);
    return r0, r1;
}

fn create_crl<F>(issuer: const Cert&, key: const PrivateKey&, entries: const Revoked[:], this_update: i64,
              next_update: i64, number: i64) -> u8[>..], i64 {
    var none: u8[>..] = [];
    if issuer.has_key_usage && issuer.key_usage & KU_CRL_SIGN == 0 { return none, ERR_KEY_USAGE; }
    if marshal_public_key(key) != issuer.der[issuer.spki.start..issuer.spki.end] { return none, ERR_KEY_MISMATCH; }
    let alg, h = default_sig(key.kind);
    if !sig_fits_key(key.kind, alg, h) { return none, ERR_UNSUPPORTED_ALGORITHM; }
    let alg_id = sig_alg_id(alg, h);
    var tbs: u8[>..] = [];
    asn1::put_i64(tbs, 1);
    tbs.append(alg_id);
    tbs.append(issuer.der[issuer.subject.start..issuer.subject.end]);
    if !asn1::put_time(tbs, this_update) || !asn1::put_time(tbs, next_update) { return none, ERR_MALFORMED; }
    if entries.len > 0 {
        var list: u8[>..] = [];
        for r in entries {
            var ent: u8[>..] = [];
            asn1::put_uint(ent, r.serial);
            if !asn1::put_time(ent, r.time) { return none, ERR_MALFORMED; }
            if r.reason >= 0 {
                var reason: u8[>..] = [];
                asn1::put_i64(reason, r.reason, asn1::ENUMERATED);
                var ext: u8[>..] = [];
                put_ext(ext, "2.5.29.21", false, reason);
                asn1::put(ent, asn1::SEQUENCE, ext);
            }
            asn1::put(list, asn1::SEQUENCE, ent);
        }
        asn1::put(tbs, asn1::SEQUENCE, list);
    }
    var exts: u8[>..] = [];
    if issuer.ski.end > issuer.ski.off {
        var aki: u8[>..] = [];
        asn1::put(aki, asn1::ctx(0, false), issuer.der[issuer.ski.off..issuer.ski.end]);
        var v: u8[>..] = [];
        asn1::put(v, asn1::SEQUENCE, aki);
        put_ext(exts, "2.5.29.35", false, v);
    }
    var num: u8[>..] = [];
    asn1::put_i64(num, number);
    put_ext(exts, "2.5.29.20", false, num);
    var extseq: u8[>..] = [];
    asn1::put(extseq, asn1::SEQUENCE, exts);
    asn1::put(tbs, asn1::ctx(0, true), extseq);
    var tbs_seq: u8[>..] = [];
    asn1::put(tbs_seq, asn1::SEQUENCE, tbs);
    let crl, ok = x509_detail::signed(tbs_seq, alg_id, key, alg, h, F);
    return crl, if ok { OK } else { ERR_SIGNING };
}
