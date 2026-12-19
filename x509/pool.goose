// x509.pool: sets of certificates, as Go's x509.CertPool, indexed by
// subject and subject key identifier so that path building looks up the
// possible issuers of a certificate instead of trying every one; loading
// them from PEM or DER files, from a directory, and from the system's
// root store (SystemCertPool).
//
// A pool keeps its certificates back to back in one growable buffer, each
// once (a certificate added again is ignored), each after a header of four
// little-endian u32s: hashes of its subject, its key identifier and its
// whole DER, and the DER's length. An empty pool takes no room, and a pool
// grows with what it holds; lookups walk the headers.

namespace x509;

import std;
import os;
import x509;
import asn1;

// A header's size and its fields' offsets.
let x509_detail::POOL_HEADER: i64 = 16;
let x509_detail::PH_SUBJECT:  i64 = 0;
let x509_detail::PH_KEY_ID:   i64 = 4; // 0 without a subjectKeyIdentifier
let x509_detail::PH_WHOLE:    i64 = 8;
let x509_detail::PH_LEN:      i64 = 12;

// Its fields are not API: pool_len, pool_der, pool_cert, pool_contains and
// pool_issuers read a pool.
struct CertPool {
    n:    i64     = 0,
    data: u8[>..] = [],   // headers and DER, one certificate after another
}

fn new_pool() -> CertPool { CertPool { .. } }

fn x509_detail::pool_hash(b: const u8[:]) -> u32 { hash(b) as! u32 }

fn pool_len(p: const CertPool&) -> i64 { p.n }

fn x509_detail::pool_u32(p: const x509::CertPool&, off: i64) -> u32 {
    p.data[off] | (p.data[off + 1] as u32) << 8 | (p.data[off + 2] as u32) << 16 | (p.data[off + 3] as u32) << 24
}

fn x509_detail::pool_put_u32(p: x509::CertPool&, v: u32) {
    for k in 4 { p.data.push((v >> (8 * k) as u32) as! u8); }
}

// Where the header after the one at off is.
fn x509_detail::pool_next(p: const x509::CertPool&, off: i64) -> i64 { off + POOL_HEADER + pool_u32(p, off + PH_LEN) }

fn x509_detail::pool_der_at(p: const x509::CertPool&, off: i64) -> const u8[:] { p.data[off + POOL_HEADER..pool_next(p, off)] }

// Where the i-th certificate's header is.
fn x509_detail::pool_at(p: const x509::CertPool&, i: i64) -> i64 {
    var off = 0;
    for k in i { off = pool_next(p, off); }
    return off;
}

// The DER of the i-th certificate, in the order they were added.
fn pool_der(p: const CertPool&, i: i64) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(x509_detail::pool_der_at(p, x509_detail::pool_at(p, i)));
    return out;
}

// The i-th certificate, parsed.
fn pool_cert(p: const CertPool&, i: i64) -> Cert {
    let c, e = parse(x509_detail::pool_der_at(p, x509_detail::pool_at(p, i)));
    assert(e == OK);
    return c;
}

// The index of a certificate in the pool, or -1.
fn x509_detail::pool_find(p: const x509::CertPool&, der: const u8[:]) -> i64 {
    let h = pool_hash(der);
    var off = 0;
    for i in p.n {
        if pool_u32(p, off + PH_WHOLE) == h && pool_der_at(p, off) == der { return i; }
        off = pool_next(p, off);
    }
    return -1;
}

fn pool_contains(p: const CertPool&, der: const u8[:]) -> bool { x509_detail::pool_find(p, der) >= 0 }

// The pool_add family returns how many certificates were new to the pool
// (one held already counts 0), or -1 for input it cannot take.

// Adds a parsed certificate (AddCert): 1, 0 if the pool held it already,
// or -1 if it is too large for its header.
fn pool_add_cert(p: CertPool&, c: const Cert&) -> i64 {
    let d = c.der[..];
    if pool_contains(p, d) { return 0; }
    if d.len > 0xffffffff { return -1; }
    x509_detail::pool_put_u32(p, x509_detail::pool_hash(d[c.subject.start..c.subject.end]));
    x509_detail::pool_put_u32(p, if c.ski.end > c.ski.start { x509_detail::pool_hash(d[c.ski.off..c.ski.end]) } else { 0 });
    x509_detail::pool_put_u32(p, x509_detail::pool_hash(d));
    x509_detail::pool_put_u32(p, d.len as! u32);
    p.data.append(d);
    p.n++;
    return 1;
}

// Adds a certificate given as DER: 1, 0 if the pool held it already, or -1
// if it does not parse or is too large.
fn pool_add(p: CertPool&, der: const u8[:]) -> i64 {
    let c, e = parse(der);
    if e != OK { return -1; }
    return pool_add_cert(p, c);
}

// Adds every certificate of a concatenation of DER certificates (the form
// the rest of this package takes lists in): how many were new, or -1 if
// one is malformed (those before it stay added).
fn pool_add_concatenated(p: CertPool&, list: const u8[:]) -> i64 {
    var off = 0;
    var added = 0;
    while off < list.len {
        let t, ok = asn1::read(list, off, list.len);
        if !ok { return -1; }
        let n = pool_add(p, list[t.start..t.end]);
        if n < 0 { return -1; }
        added += n;
        off = t.end;
    }
    return added;
}

// A pool of a concatenation of DER certificates; false if one is malformed.
fn pool_of(list: const u8[:]) -> CertPool, bool {
    var p = new_pool();
    let n = pool_add_concatenated(p, list);
    return p, n >= 0;
}

// The certificates of a pool, DER concatenated.
fn pool_concatenated(p: const CertPool&) -> u8[>..] {
    var out: u8[>..] = [];
    var off = 0;
    for i in p.n {
        out.append(x509_detail::pool_der_at(p, off));
        off = x509_detail::pool_next(p, off);
    }
    return out;
}

// Adds the CERTIFICATE blocks of a PEM text (AppendCertsFromPEM), skipping
// any that do not parse: how many were new.
fn pool_add_pem(p: CertPool&, text: const u8[:]) -> i64 {
    let ders, ok = asn1::pem_decode(text, "CERTIFICATE");
    var added = 0;
    for d in ders {
        let n = pool_add(p, d);
        if n > 0 { added += n; }
    }
    return added;
}

fn x509_detail::looks_pem(b: const u8[:]) -> bool {
    let tag = "-----BEGIN";
    if b.len < tag.len { return false; }
    for i in 0..b.len - tag.len + 1 {
        if b[i..i + tag.len] == tag { return true; }
    }
    return false;
}

// Adds the certificates of a file, PEM (any number) or a single DER
// certificate: how many were new (0 for a file that holds none), or -1 if
// the file cannot be read.
fn pool_add_file(p: CertPool&, path: const u8[:]) -> i64 {
    var b: u8[>..] = [];
    if !read_file(path, b) { return -1; }
    if x509_detail::looks_pem(b) { return pool_add_pem(p, b); }
    let n = pool_add(p, b);
    return if n < 0 { 0 } else { n };
}

fn x509_detail::join_path(dir: const u8[:], name: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(dir);
    if dir.len > 0 && dir[dir.len - 1] != '/' { out.push('/'); }
    out.append(name);
    return out;
}

// Adds the certificates of every file in a directory (not its
// subdirectories), as openssl's and Go's certificate directories hold
// them: PEM or DER, hashed names or any others, files that hold no
// certificate skipped. A certificate reached under two names (the
// c_rehash links) is added once. How many were new, or -1 if the
// directory cannot be read.
fn pool_add_dir(p: CertPool&, dir: const u8[:]) -> i64 {
    var names: u8[>..] = [];
    if !list_dir(dir, names) { return -1; }
    var added = 0;
    for name in split(names, '\n') {
        if name.len == 0 { continue; }
        let path = x509_detail::join_path(dir, name);
        if !file_exists(path) { continue; }
        let n = pool_add_file(p, path);
        if n > 0 { added += n; }
    }
    return added;
}

// --- Path building's view of a pool -------------------------------------------

// What path building needs of a certificate, read from it once: where its
// DER is, the parts it is compared by (offsets into that DER), and what
// an issuer is checked for. A Cert carries its DER and so cannot be an
// array element; a Link is fixed in size, and a pool's links are an array
// beside it, each filled when path building first meets its certificate
// (verify_pools would otherwise parse every candidate at every step).
struct x509_detail::Link {
    at:                    i64,       // its header's offset in the pool; -1 outside one
    state:                 i64,       // LINK_UNREAD, LINK_OK or LINK_BAD
    issuer:                asn1::Tlv,
    subject:               asn1::Tlv,
    spki:                  asn1::Tlv,
    has_san:               bool,
    san:                   asn1::Tlv,
    ski:                   asn1::Tlv,
    aki:                   asn1::Tlv,
    self_issued:           bool,
    unknown_critical:      bool,
    not_before:            i64,
    not_after:             i64,
    has_basic_constraints: bool,
    is_ca:                 bool,
    path_len:              i64,
    has_key_usage:         bool,
    key_usage:             u32,
    eku_allowed:           u32,       // EKU_* masks; all of them without an extendedKeyUsage
}

let x509_detail::LINK_UNREAD: i64 = 0;
let x509_detail::LINK_OK:     i64 = 1;
let x509_detail::LINK_BAD:    i64 = 2;           // does not parse

fn x509_detail::link_of(c: const x509::Cert&, at: i64) -> Link {
    Link {
        at:                    at,
        state:                 LINK_OK,
        issuer:                c.issuer,
        subject:               c.subject,
        spki:                  c.spki,
        has_san:               c.has_san,
        san:                   c.san,
        ski:                   c.ski,
        aki:                   c.aki,
        self_issued:           x509::self_issued(c),
        unknown_critical:      c.unknown_critical,
        not_before:            c.not_before,
        not_after:             c.not_after,
        has_basic_constraints: c.has_basic_constraints,
        is_ca:                 c.is_ca,
        path_len:              c.path_len,
        has_key_usage:         c.has_key_usage,
        key_usage:             c.key_usage,
        eku_allowed:           if !c.has_ext_key_usage || c.ext_key_usage & x509::EKU_ANY != 0 { 0xffffffff } else { c.ext_key_usage },
    }
}

// A pool's links, none read yet: one walk over its headers.
fn x509_detail::pool_links(p: const x509::CertPool&) -> Link[>..] {
    var out: Link[>..] = [];
    let none = x509::empty_cert();
    var u = link_of(none, 0);
    u.state = LINK_UNREAD;
    var off = 0;
    for i in p.n {
        u.at = off;
        out.push(u);
        off = pool_next(p, off);
    }
    return out;
}

// Fills the i-th link from its certificate, if it was not yet.
fn x509_detail::read_link(p: const x509::CertPool&, links: Link[>..]&, i: i64) {
    if links[i].state != LINK_UNREAD { return; }
    let at = links[i].at;
    let c, e = x509::parse(pool_der_at(p, at));
    if e != x509::OK { links[i].state = LINK_BAD; return; }
    links[i] = link_of(c, at);
}

// The possible issuers in a pool of the certificate whose DER and link
// these are: the indexes of those whose subject is its issuer, those whose
// key identifier matches its authority key identifier first (as Go orders
// them). Over all the calls with one array of links, each certificate is
// parsed at most once. False if more than `cap` share the name (no cap if
// it is negative).
fn x509_detail::issuers_of(p: const x509::CertPool&, links: Link[>..]&, d: const u8[:], l: Link, cap: i64) -> i64[>..], bool {
    var first: i64[>..] = [];
    var rest:  i64[>..] = [];
    let name = d[l.issuer.start..l.issuer.end];
    let h = pool_hash(name);
    let has_aki = l.aki.end > l.aki.start;
    let aki = d[l.aki.off..l.aki.end];
    let hk = if has_aki { pool_hash(aki) } else { 0 };
    for i in p.n {
        let at = links[i].at;
        if pool_u32(p, at + PH_SUBJECT) != h { continue; }
        read_link(p, links, i);
        if links[i].state != LINK_OK { continue; }
        let cd = pool_der_at(p, at);
        if cd[links[i].subject.start..links[i].subject.end] != name { continue; }
        if cap >= 0 && first.len + rest.len == cap { return first, false; }
        let ski = links[i].ski;
        if has_aki && pool_u32(p, at + PH_KEY_ID) == hk && cd[ski.off..ski.end] == aki { first.push(i); } else { rest.push(i); }
    }
    first.append(rest);
    return first, true;
}

// The possible issuers of c in the pool, as issuers_of orders them.
fn pool_issuers(p: const CertPool&, c: const Cert&) -> i64[>..] {
    var links = x509_detail::pool_links(p);
    let out, ok = x509_detail::issuers_of(p, links, c.der[..], x509_detail::link_of(c, -1), -1);
    return out;
}

// --- The system's roots ------------------------------------------------------

// Where the systems keep their bundles and directories, as Go looks for
// them (x509's root_linux.go and root_bsd.go; macOS keeps its
// roots in /etc/ssl/cert.pem too). The first bundle that can be read is
// used.
let x509_detail::ROOT_FILES = [
    "/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Gentoo, Arch
    "/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora, RHEL 6
    "/etc/ssl/ca-bundle.pem",                            // openSUSE
    "/etc/pki/tls/cacert.pem",                           // OpenELEC
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
    "/etc/ssl/cert.pem",                                 // Alpine, macOS, OpenBSD
    "/usr/local/etc/ssl/cert.pem",                       // FreeBSD
    "/usr/local/share/certs/ca-root-nss.crt",            // DragonFly
    "/etc/openssl/certs/ca-certificates.crt",            // NetBSD
];

let x509_detail::ROOT_DIRS = [
    "/etc/ssl/certs",                // SLES10, SLES11
    "/etc/pki/tls/certs",            // Fedora, RHEL
    "/usr/local/share/certs",        // FreeBSD
    "/etc/openssl/certs",            // NetBSD
];

// The system's root store where it is not a file (Windows: the Root store,
// x509/src/roots.c): its certificates' DER back to back in out, as far as
// out holds them, and the bytes all of them take; 0 elsewhere.
extern fn x509_detail::store_roots(out: u8[:]) -> i64 = "gsx_win_roots";
// The separator of $SSL_CERT_DIR's directories: ';' on Windows, ':' elsewhere.
extern fn x509_detail::list_sep() -> u8 = "gsx_list_sep";

// Adds the certificates of the system's root store (store_roots), each that
// parses; how many were added, 0 where the system has no such store.
fn x509_detail::pool_add_store(p: x509::CertPool&) -> i64 {
    var buf: u8[>..] = [];
    var need = x509_detail::store_roots(buf);
    // The store may gain certificates between the two calls: a few tries.
    for tries in 4 {
        if need <= buf.len { break; }
        for i in need - buf.len + 4096 { buf.push(0); }
        need = x509_detail::store_roots(buf);
    }
    let before = p.n;
    var off = 0;
    while off < need && need <= buf.len {
        let t, ok = asn1::read(buf, off, need);
        if !ok { break; }
        x509::pool_add(p, buf[t.start..t.end]);
        off = t.end;
    }
    return p.n - before;
}

// Loads the system's roots, as Go's SystemCertPool: where $SSL_CERT_FILE or
// $SSL_CERT_DIR is set, the file it names (else the first bundle of
// ROOT_FILES that can be read) and every directory it lists, separated by
// ':', or ';' on Windows (else ROOT_DIRS); where neither is, the system's
// root store if it has one (Windows, pool_add_store), else those bundles
// and directories. False if no certificate was found. On Windows that is the Root store as it
// stands: Windows fetches some roots only when its own verifier first needs
// them, and those are not there yet.
fn load_system_roots() -> CertPool, bool {
    var p = new_pool();
    var file: u8[>..] = [];
    var dirs: u8[>..] = [];
    let have_file = env("SSL_CERT_FILE", file);
    let have_dirs = env("SSL_CERT_DIR", dirs);
    if !have_file && !have_dirs && x509_detail::pool_add_store(p) > 0 { return p, true; }
    if have_file {
        let n = pool_add_file(p, file);
    } else {
        for f in x509_detail::ROOT_FILES {
            if pool_add_file(p, f) >= 0 { break; }
        }
    }
    if have_dirs {
        for d in split(dirs, x509_detail::list_sep()) {
            if d.len > 0 { let n = pool_add_dir(p, d); }
        }
    } else {
        for d in x509_detail::ROOT_DIRS { let n = pool_add_dir(p, d); }
    }
    return p, p.n > 0;
}

var x509_detail::SYSTEM_ROOTS_LOADED = false;
var x509_detail::SYSTEM_ROOTS_OK = false;
var x509_detail::SYSTEM_ROOTS = x509::CertPool { n: 0, data: [] };

// The system's roots (SystemCertPool): loaded the first time, then a copy
// of what was loaded, which the caller may add to.
fn system_roots() -> CertPool, bool {
    x509_detail::load_system_roots_once();
    return copy(x509_detail::SYSTEM_ROOTS), x509_detail::SYSTEM_ROOTS_OK;
}

fn x509_detail::load_system_roots_once() {
    if SYSTEM_ROOTS_LOADED { return; }
    let p, ok = x509::load_system_roots();
    SYSTEM_ROOTS = copy(p);
    SYSTEM_ROOTS_OK = ok;
    SYSTEM_ROOTS_LOADED = true;
}
