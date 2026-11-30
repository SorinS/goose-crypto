// goose-crypto: the cryptography of gslib, a package of its own:
// arbitrary-precision and constant-time arithmetic and the primitives
// built on it, hashes, ciphers, AEADs, curves, signatures, key exchanges
// and post-quantum schemes (bignum), ASN.1 and PEM (asn1), X.509
// certificates, CRLs, OCSP, CMS and PKCS #12 (x509), TLS 1.2 and 1.3
// (tls), SSH and SFTP (ssh). Random bytes for keys come from goose's
// os::random_bytes. A program declares the package once and imports
// the modules it uses; each keeps its own namespace:
//
//   import crypto from "SorinS/goose-crypto@v0.9.6";
//   import crypto.bignum.sha256;          // bignum::sha256, ...
//   import crypto.tls.handshake;          // tls::client, tls::server, ...
//
// gslib's protocols (http, krb5, jwx, openpgp, mail, ...) are built
// on it, and a program that imports gslib declares this package too.
// Only the modules a program imports are compiled. This entry holds the
// version alone.

namespace crypto;

let VERSION: const u8[:] = "0.9.6";
