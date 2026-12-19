# asn1

ASN.1 DER (X.690) for the Goose language: a strict reader that never
copies, typed decoders, a writer, PEM, and a dump. It has no dependencies.
It is the base of [x509](../x509), and works as well for keys,
CSRs, CMS or anything else in DER.

```goose
import crypto from "SorinS/goose-crypto@v1.0.0";   // or a path to goose-crypto.git
import crypto.asn1;

let ders, ok = asn1::pem_decode(text, "CERTIFICATE");
for der in ders {
    let cert, okc = asn1::parse(der);                    // the one element filling der
    let parts, okp = asn1::children_of(der, cert, asn1::SEQUENCE);
    let tbs = parts[0];                                  // offsets into der
    let fields, okf = asn1::children(der, tbs);
    let serial, oks = asn1::read_uint(der, fields[1]);
    ...
}
```

## Reading

An element is a `Tlv`: its tag, class, constructed flag and number, plus
the offsets of its header (`start`), content (`off`) and end (`end`) in
your buffer, with `content_len(t)` the content's length (`no_tlv()` is an
empty one, as a field holds before anything is read into it). `read(buf, at,
limit)` reads one element, and `parse(buf)` reads the element that must
fill `buf`. `children(buf, t)` and
`children_of(buf, t, tag)` return what a constructed element holds, which
must fill it exactly. `explicit(buf, t)` unwraps an EXPLICIT tag. Tags
compare as `t.tag == asn1::SEQUENCE`, or `asn1::ctx(0, true)` for `[0]`.
A tag number below 31 is its one identifier octet; a higher one is that
first octet (low bits 0x1f) shifted up 24 bits with the number below, so
a high-form tag never equals a one-octet tag (universal 130 is not `[2]`).
The universal tags are constants of that form: `BOOLEAN`, `INTEGER`,
`BIT_STRING`, `OCTET_STRING`, `NULL`, `OID`, `ENUMERATED`, `UTF8_STRING`,
`PRINTABLE_STRING`, `T61_STRING`, `IA5_STRING`, `UTC_TIME`,
`GENERALIZED_TIME`, `VISIBLE_STRING`, `UNIVERSAL_STRING`, `BMP_STRING`,
`SEQUENCE` and `SET` (0x30 and 0x31, the constructed bit included). A
`Tlv`'s `cls` is `CLASS_UNIVERSAL`, `CLASS_APPLICATION`, `CLASS_CONTEXT` or
`CLASS_PRIVATE`.

The reader refuses BER: indefinite lengths, lengths longer than needed,
lengths past the parent, trailing bytes, and high tag numbers that are
padded, below 31 or past 24 bits.

For a protocol that sends BER, as LDAP does (RFC 4511 §5.1), `read`,
`parse`, `children`, `children_of`, `explicit`, `read_bool` and
`read_i64` take `ber = true`: lengths in more octets than they need
(Active Directory's `84 00 00 00 nn`), any nonzero BOOLEAN as true,
integers with redundant leading octets. Lengths stay definite, and
`read_bool(buf, t, tag, true)` reads an IMPLICIT one.

| Reader | Gives | Refuses |
|---|---|---|
| `read_bool(buf, t, tag = BOOLEAN)` | `bool` | anything but 00 and ff |
| `read_i64(buf, t, tag = INTEGER)` | `i64`, also for ENUMERATED | non-minimal, more than 8 bytes |
| `read_uint` | magnitude bytes, no sign octet | negative, non-minimal |
| `read_int_bytes` | two's-complement content | non-minimal |
| `read_bits` | bytes, unused-bit count; `bit(bytes, i)` tests bit i (0 the first, most significant) | unused bits > 7 or not zero |
| `read_octets`, `read_null` | | |
| `read_oid` | dotted text, arcs up to 2^64 − 1 | padded or unfinished arcs, overflow |
| `oid_is(buf, t, "1.2.840...")` | whether t is that OID | |
| `read_time` | seconds since 1970 | anything but RFC 5280's UTCTime (1950–2049) and GeneralizedTime: Z, seconds, no fractions, real dates |
| `read_string` | UTF-8 | invalid UTF-8; PrintableString, IA5String and VisibleString outside their sets; bad BMPString (UCS-2) and UniversalString (UCS-4) |

T61String is read as Latin-1, as most decoders do. PrintableString also
accepts `*` and `&`, which are outside its set but common in real names.
`int_minimal(buf, t)` tells whether an INTEGER's content is minimal, for a
reader that takes the bytes itself, and `utf8_valid(s)` whether bytes are
well-formed UTF-8 (shortest forms, no surrogates, at most U+10FFFF).

Times are seconds since 1970 (UTC). The calendar behind them is public:
`days_from_civil(y, m, d)` gives the days since 1970-01-01,
`civil_from_days(days)` the year, month and day back, and
`days_in_month(y, m)` and `is_leap(y)` the rest.

## Writing

The writer appends to a `u8[>..]`. `put_header(out, tag, len)` and
`put(out, tag, content)` are the base. On top of them: `put_bool`,
`put_null`, `put_i64(out, v, tag = INTEGER)`, `put_uint(out, magnitude)`,
`put_bits(out, bytes, unused = 0)`, `put_octets`, `put_oid(out, "1.2.3")`,
`put_utf8_string`, `put_printable`, `put_ia5`, and `put_time(out, unix)`
(UTCTime through 2049, GeneralizedTime after, as RFC 5280 asks).
The writers of text a caller supplies return false, writing nothing, when
it doesn't fit: `put_oid` for text that isn't an OID, `put_utf8_string` for
invalid UTF-8, `put_ia5` past ASCII, `put_time` for a year outside 0 to
9999, and `put_printable` outside X.680's PrintableString set
(`printable_ok(s)` says beforehand whether a string fits, to choose between
it and `put_utf8_string`; a reader also takes `*` and `&`, which real names
carry). Build a
SEQUENCE by writing its content into a buffer of its own, then
`put(out, asn1::SEQUENCE, content)`. `oid_encode` returns an OID's content
octets.

## PEM and dumps

`pem_decode(text, label)` returns the DER of every block with that label,
or of every block when the label is `""`. The result can be iterated but
not indexed, since its elements have variable sizes. `pem_encode(out,
label, der)` writes a block. `dump(der)` prints one line per element, as
`openssl asn1parse -i` does: offset, depth, header length, content length,
`cons` or `prim`, and class:number.

## Examples

In `examples/asn1/`, run from the repository's top as `goose examples/asn1/<name>.goose`
(or from that folder); each checks its own results.

- `der_record.goose`: a record written in DER and read back with the typed readers, its `dump`, and what strict DER refuses.
- `pem_keys.goose`: an X25519 key pair as PKCS #8 and SubjectPublicKeyInfo in one PEM text, read back by label.
- `ldap_ber.goose`: an LDAP bind: the request in DER, and a response with Active Directory's long-form lengths read as BER.

## Tests

```bash
python3 scripts/run_tests.py [--native]
python3 scripts/gen_vectors.py          # regenerate vectors/der.txt with openssl
```

- `der_vectors`: 11 documents made by openssl (certificates with RSA,
  P-256, P-384 and Ed25519 keys and many extensions, PKCS #8 and SEC 1
  keys, a CSR, and an `asn1parse -genconf` document of the rarer types).
  Each must dump exactly as `openssl asn1parse` parses it. Each integer,
  OID, time and string must decode to openssl's (or Python's) value and
  re-encode to the same bytes. Each document must survive PEM and back.
- `der_reject`: BER framing, non-minimal identifiers, integers and OIDs,
  bad booleans and bit strings, impossible times, strings outside their
  sets, the writer's edge values, and PEM errors.
- `ber`: the same kinds of BER read with `ber`, and refused without it;
  indefinite lengths, lengths past the end and trailing bytes refused
  either way.

<!-- api-index -->

## API index

Every public name of `asn1`, by module: what this README describes and 1.0
keeps. (Generated from the sources by `scripts/api_index.py`.)

- **`crypto.asn1`**: types `Tlv`; constants `BOOLEAN` `INTEGER` `BIT_STRING` `OCTET_STRING` `NULL` `OID` `ENUMERATED` `UTF8_STRING` `PRINTABLE_STRING` `T61_STRING` `IA5_STRING` `UTC_TIME` `GENERALIZED_TIME` `VISIBLE_STRING` `UNIVERSAL_STRING` `BMP_STRING` `SEQUENCE` `SET` `CLASS_UNIVERSAL` `CLASS_APPLICATION` `CLASS_CONTEXT` `CLASS_PRIVATE`; `ctx` `content_len` `no_tlv` `read` `parse` `children` `children_of` `explicit` `read_bool` `read_null` `int_minimal` `read_i64` `read_uint` `read_int_bytes` `read_bits` `bit` `read_octets` `read_oid` `oid_encode` `oid_is` `is_leap` `days_in_month` `days_from_civil` `civil_from_days` `read_time` `utf8_valid` `read_string` `put_header` `put` `put_bool` `put_null` `put_i64` `put_uint` `put_bits` `put_octets` `put_oid` `put_utf8_string` `printable_ok` `put_printable` `put_ia5` `put_time` `pem_decode` `pem_encode` `dump`

<!-- /api-index -->
