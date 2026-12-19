// Serial numbers in one form, their magnitude: a certificate whose serial
// has its top bit set, so that its INTEGER carries a sign octet, through
// serial_bytes and serial_hex, a CRL entry, and an OCSP request, response
// and check.
import std;
import crypto from "../..";
import crypto.x509;
import crypto.x509.keys;
import crypto.x509.create;
import crypto.x509.crl;
import crypto.x509.ocsp;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; print("FAIL ", what); }
}

let NOW: i64 = 1793000000;
let DAY: i64 = 86400;

fn main() {
    let ca_key = x509::generate_key(x509::KEY_EC_P256);
    var ct, okc = x509::template("CN=Serials CA", NOW - DAY, NOW + 365 * DAY);
    ct.is_ca = true;
    ct.key_usage = x509::KU_KEY_CERT_SIGN | x509::KU_CRL_SIGN;
    let ca_der, eca = x509::create_certificate(ct, x509::marshal_public_key(ca_key), ca_key);
    let ca, epa = x509::parse(ca_der);
    check("CA", okc && eca == x509::OK && epa == x509::OK);

    // A serial whose top bit is set: DER writes it 00 80 01 02.
    let k = x509::generate_key(x509::KEY_EC_P256);
    var t, okt = x509::template("CN=serial.example.com", NOW - DAY, NOW + 90 * DAY);
    t.serial.append("\x80\x01\x02");
    let der, e = x509::create_certificate(t, x509::marshal_public_key(k), ca, ca_key);
    let c, ep = x509::parse(der);
    check("leaf", okt && e == x509::OK && ep == x509::OK);
    check("DER has the sign octet", c.der[c.serial.off..c.serial.end] == "\x00\x80\x01\x02");
    check("serial_bytes", x509::serial_bytes(c) == "\x80\x01\x02");
    check("serial_hex", x509::serial_hex(c) == "800102");

    // A CRL that lists it by serial_bytes.
    var entries: x509::Revoked[>..] = [];
    var serial:  u8[..20]           = [];
    serial.append(x509::serial_bytes(c));
    entries.push(x509::Revoked { serial: serial, time: NOW - 3600, reason: x509::REASON_KEY_COMPROMISE });
    let crl, ec = x509::create_crl(ca, ca_key, entries, NOW - 60, NOW + 7 * DAY, 1);
    let pc, epc = x509::parse_crl(crl);
    check("CRL", ec == x509::OK && epc == x509::OK && x509::check_crl(pc, ca, NOW) == x509::OK);
    let listed, reason = x509::crl_lookup(pc, c);
    check("CRL lists it", listed && reason == x509::REASON_KEY_COMPROMISE);

    // OCSP: the request's CertID, a response made from it, and the checks.
    let req = x509::ocsp_create_request(c, ca);
    let id, er = x509::ocsp_parse_request(req);
    check("request", er == x509::OK && id.serial[..] == "\x80\x01\x02");
    let tpl = x509::ocsp_template(x509::OCSP_STATUS_GOOD, id.serial, NOW - 60);
    let resp, ers = x509::ocsp_create_response(ca, ca, ca_key, tpl, NOW - 60, false);
    check("response", ers == x509::OK);
    let r, epr = x509::ocsp_parse_response(resp, x509::serial_bytes(c));
    check("response for the serial", epr == x509::OK && r.id.serial[..] == "\x80\x01\x02");
    let r2, epr2 = x509::ocsp_parse_response(resp, c.der[c.serial.off..c.serial.end]);
    check("leading zeros ignored", epr2 == x509::OK);
    let r3, epr3 = x509::ocsp_parse_response(resp, "\x01\x02");
    check("another serial", epr3 == x509::ERR_REVOCATION_UNKNOWN);
    check("response checked", x509::ocsp_check_response(r, c, ca, NOW) == x509::OK);

    print("serials: ", checks, " checks, ", failures, " failed");
    if failures > 0 { exit(1); }
}
