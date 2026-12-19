# goose-crypto

The cryptography of [gslib](https://github.com/SorinS/gslib) for
[Goose](https://github.com/aardappel/goose), as a package of its own:
arbitrary-precision and constant-time arithmetic and the primitives built
on it, ASN.1, X.509, TLS and SSH, tested together and versioned together.
gslib's protocols (http, krb5, jwx, openpgp, mail, ...) are built on
it.

| Library | What | |
|---|---|---|
| `bignum` | Integers of any size, constant-time arithmetic, and cryptography: AES, Camellia, ChaCha20, the SHA-1/2/3 and BLAKE2 hashes, HMAC, CMAC, AES Key Wrap (RFC 3394 and 5649), HKDF, PBKDF2, scrypt, Argon2, bcrypt, RSA, DSA, ECDH and ECDSA (P-224 to P-521, brainpoolP256r1/384r1/512r1), X25519, Ed25519, X448, Ed448, ML-KEM, ML-DSA, SLH-DSA, HPKE, NaCl, the legacy ciphers | [README](bignum/README.md) |
| `asn1` | DER and BER reading and writing, PEM | [README](asn1/README.md) |
| `x509` | Certificates: parsing, path building and verification, name constraints, policies, system roots, creating certificates, CSRs and CRLs, OCSP, PKCS #12; brainpool, Ed448 and X448 keys and signatures; post-quantum ML-DSA and SLH-DSA keys and signatures, ML-KEM keys, CMS with ML-DSA, Ed448 and brainpool signers and ML-KEM, X448 and brainpool recipients | [README](x509/README.md) |
| `tls` | TLS 1.3 and 1.2, client and server, without I/O: resumption, client certificates, ECH, post-quantum key exchange, X448, Brainpool and Ed448 | [README](tls/README.md) |
| `ssh` | SSH (RFC 4251-4254) without I/O, client and server, SFTP; gslib's goose-ssh, goose-sshd, goose-scp, goose-sftp-server and goose-ssh-keygen are built on it | [README](ssh/README.md) |

## Using it

A program declares the package once, in its root file, and imports the
modules it uses:

```goose
import crypto from "SorinS/goose-crypto@v1.0.0";   // or a path: import crypto from "../goose-crypto.git";
import crypto.bignum.sha256;
import crypto.x509;

fn main() {
    print(bignum::sha256("abc").len);
}
```

The tag pins a release; use v1.0.0 or a later one (`git tag` lists them),
or a commit by its full hash. A program that uses gslib declares this
package too, at the version that gslib's release asks for: the compiler
names the line to add when it is missing.

A library's module `<lib>/<m>.goose` is `import crypto.<lib>.<m>;`, and
its main module `<lib>.goose` is `import crypto.<lib>;`. Goose namespaces
are one identifier, so each library keeps its own (`bignum::`, `x509::`,
`tls::`, ...). Inside the package the same modules are `import
<lib>.<m>;`, which the compiler resolves within the package. Only the
modules a program imports are compiled.

The C, named in `crypto.build`, is two pieces:
- bignum's cpu module (`bignum/src/cpu.h` and `cpu.c`): the CPU's AES,
  carry-less multiply, SHA and 64-bit limb instructions, which goose
  leaves to packages, and the kernels built on them;
- `x509/src/roots.c`: Windows' root store, read through crypt32, and a
  stub elsewhere. An extern block would have every program open crypt32
  as it starts, also on Linux and macOS, which have none.

## The 1.0 API

1.0 is the API the 1.x releases keep. Each library's README ends with an
API index, every public name by module; what is not there is not API:

- Names in a library's `<lib>_detail` namespace (`bignum_detail::`,
  `tls_detail::`, ...) are its own helpers. Goose has no privacy, so a
  program can call them, but any release may change them.
- The fields of state structs (tls's and ssh's `Conn`, `CertPool`,
  `BigInt`, the key structs) are not API: functions read what callers
  need (`tls::last_alert(c)`, `ssh::kex_name(c)`, `bignum::rsa_n(k)`).
  Configuration and options structs (tls's and ssh's configs, x509's
  `Template`, `Options`, `OcspTemplate`) stay open, every field with a
  default, so that 1.x can add fields.

The same rules hold in all five libraries:

- Data from outside (what is parsed, decrypted or verified, a peer's
  values, a caller's names, OIDs and strings) is checked where it comes
  in, and a failure is a result: a bool, or an `ERR_*` code where there is
  more than one reason. None of it aborts. A wrong size or parameter past
  that point is a bug, and may abort.
- A key held elsewhere (a TPM, a PKCS #11 token) signs through a function
  or block given the key and an `x509::SignRequest` (algorithm, hash, the
  digest or message, a PSS salt length, a context), so that a field added
  to the request breaks no signer.
- tls and ssh have one entry point of each kind, `start` and `feed`, for
  client and server (the `client_` and `server_` forms are deprecated). `tls::feed` returns 0, or a negative number on a failure;
  positive results are kept for later, so test `< 0`.

1.x may rename a function, keeping the old name as a `deprecated`
function that warns at each call, and may add functions, constants and
defaulted fields. It does not change constants, field names, result
shapes or the order of arguments: a different shape gets a new name.

From 0.9.x, the old names that could stay are deprecated functions, so
the compiler names the new one at each call, and it catches the renamed
constants and fields and the reordered arguments. It does not catch a
result added to a function: Goose takes the first result of a call
written where one value goes (`let s = f()`, `g(f())`), so look for
these: asn1's `put_ia5`, `put_oid`, `put_printable`, `put_time` and
`put_utf8_string`; bignum's `mldsa_sign` and `slhdsa_sign` (and their
`_deterministic`, `_with` and `slhdsa_hash_` forms) and
`ed25519_verifying_key` (was `ed25519_public_key`); ssh's
`client_config`, `generate_key`, `marshal_private_key`,
`packet_cipher`, `set_password` and `sftp_get_status`; tls's `start`,
`quic_start`, `client_config`, `quic_client`, `quic_server` and
`add_alpn`; x509's `cms_attr`, `cms_set_of`, `put_ext`,
`cms_certs_only`, `cms_content_type`, `cms_unsigned`, `marshal_pkcs1`,
`marshal_sec1`, `marshal_pkcs8` and `ocsp_error_response`. And a SHA-2
context ends with its own final (`sha384_final` for `sha384_init`'s):
`sha512_final` and `sha256_final` abort on another's.

## Layout

```
crypto.goose, crypto.build    the package's entry and its sidecar
<lib>.goose                   each library's main module (tls.goose)
<lib>/*.goose                 its other modules (tls/handshake.goose)
<lib>/test, tools             its programs (excluded from the package in crypto.build)
<lib>/scripts                 its test runners, differentials, interop
<lib>/README.md               its documentation
examples/<lib>/               each library's examples (excluded too)
scripts/run_all.py            every library's unit tests
Makefile                      the checks and tests
```

The libraries were gslib's (`crypto/`, `encoding/asn1` and `entropy`)
up to its v0.9.5, and before that repositories of their own; this
repository keeps their history, and `git log --follow -- <lib>` shows it.

## Examples

`examples/` has a folder for each library, with programs for what a user
does first with each: hash and sign, make a CA, run a TLS or SSH client
and server against each other in one process. Each is short, runs from
the repository's top as

```bash
goose examples/x509/make_ca.goose
```

and checks its own results, so `make test` runs them too, with each
library's tests. Each library's README lists its examples.

## Requirements

goose.git's master from 0df078fe (#345, v2026.4-69) on: bignum copies
with `copy_from`, which #345 added (it renamed `copy_into`). Random bytes
for keys come from `os::random_bytes`, which has ProcessPrng on Windows
from ee261a4c (#346) on.

## Tests

```bash
make test                 # every library's unit tests (make test-tls: one library's)
make test-native          # also built with the C compiler
make check                # type-check every example and tool
```

The compiler is `GOOSE`, else `goose` on the PATH, else
`../goose.git/build/goose`. Each library's README has its live interop
and differential tests (OpenSSL, Go, Wycheproof, tlsfuzzer, ...);
gslib runs the ones that need its sockets, such as SSH against OpenSSH.

## License

Apache 2.0, as gslib.
