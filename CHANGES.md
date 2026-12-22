# Changes

## v1.0.0 (unreleased)

1.0 is the API the 1.x releases keep: what each library's README describes
and its API index lists. `crypto::VERSION` is `"1.0.0"`.

- Internals moved to a `<lib>_detail` namespace in every library:
  - names moved: asn1 4, bignum 875, x509 164, tls 223, ssh 110;
  - a program may still call them, but they are not API.
- The fields of state structs (`tls::Conn`, `ssh::Conn`, `CertPool`,
  `BigInt`, the key structs) are not API either; functions read what
  callers need.
- Configuration structs give every field a default, so 1.x can add fields:
  - tls's and ssh's `ClientConfig` and `ServerConfig`;
  - x509's `Template`, `Options`, `OcspTemplate` and `Revoked`.
- Data from outside is refused with a result (a bool or an `ERR_*` code)
  where several calls used to abort.
- 1.x may add names and rename with a deprecated alias. It does not
  change constants, field names, result shapes or argument order.

### Upgrading from 0.9.x

The compiler reports most of the changes below:
- names that are gone;
- deprecated names, with a warning that names the replacement;
- arguments whose types changed places;
- results that became a code (`if !ok` on an `i64` does not compile).

Check these by hand; they compile unchanged:

- **Calls that gained a result.** Goose takes the first result where one
  value goes (`let x = f()`, `g(f())`), so the new bool is dropped
  silently:
  - asn1: `put_ia5`, `put_oid`, `put_printable`, `put_time`,
    `put_utf8_string`;
  - bignum: `mldsa_sign`, `mldsa_sign_deterministic`, `mldsa_sign_with`,
    `slhdsa_sign`, `slhdsa_sign_deterministic`, `slhdsa_sign_with`,
    `slhdsa_hash_sign` and its `_deterministic` and `_with` forms,
    `ed25519_verifying_key`;
  - x509: `cms_attr`, `cms_set_of`, `put_ext`, `cms_certs_only`,
    `cms_content_type`, `cms_unsigned`, `marshal_pkcs1`, `marshal_sec1`,
    `marshal_pkcs8`, `ocsp_error_response`;
  - tls: `start`, `quic_start`, `client_config`, `quic_client`,
    `quic_server`, `add_alpn`;
  - ssh: `client_config`, `generate_key`, `marshal_private_key`,
    `packet_cipher`, `set_password`, `sftp_get_status` (new order).
- **Arguments of the same type that swapped places.**
  - `bignum::ffdh_shared(p, x, peer)`, was `(x, peer, p)`. An old call
    hands the prime over as the peer's value, which the peer check
    refuses.
  - `rsa_sign_pss`, `rsa_sign_pss_digest`, `rsa_verify_pss` and
    `rsa_verify_pss_digest` take `hash` before `salt_len`, both `i64`.
    An old call that passes a salt length passes it as the hash id:
    signing aborts on the unknown id, and verifying fails.
- **Same call, new meaning.**
  - `x509::ocsp_check_response`'s `now` is required, and 0 is a time
    (1970), not "the clock".
  - ssh delivers the connection's own events on channel -1, not 0:
    authenticated, banner, host key, password needed, global requests and
    replies, disconnect.
  - `ssh::EV_EXIT_SIGNAL`'s value says whether a core was dumped, and its
    data is the signal's name and the message (RFC 4254 §6.10).
  - x509 error codes:
    - a PKCS #12 file under a wrong password is `ERR_BAD_PASSWORD`, and an
      issuer key that is not the issuer's is `ERR_KEY_MISMATCH` (both were
      `ERR_BAD_SIGNATURE`);
    - an issuer that is not a CA is `ERR_NOT_CA` (was `ERR_KEY_USAGE`).
  - `rsa_public_op` is the constant-time operation (was
    `rsa_public_op_ct`, which the old `rsa_public_op` called, so the
    results are the same). `rsa_public_op_vartime`, the old name's new
    place, is for a public x (verification) and may branch on it in a
    later release; for now it calls `rsa_public_op`.
  - Each SHA-2 final takes the context its own init made: `sha256_final`
    and `sha512_final` abort on a SHA-224, SHA-384 or SHA-512/t context. Use
    `sha224_final`, `sha384_final`, `sha512_224_final` or `sha512_256_final`.
  - `bignum::hash_len` aborts on an id that names no hash; `hash_ok`
    tells you beforehand.
  - `tls::feed` returns 0, or a negative number on a failure. Positive
    values are reserved, so test `< 0`.

### asn1

- `read_bool(buf, t, tag = BOOLEAN, ber = false)`: `tag` comes before
  `ber`, as in `read_i64`.
- `put_ia5`, `put_oid`, `put_printable`, `put_time` and `put_utf8_string`
  return false and write nothing for text they cannot encode, where they
  aborted.
- `put_printable` keeps to X.680's set (no `*` or `&`). `printable_ok(s)`
  tells beforehand.
- New: `no_tlv()`, the empty `Tlv`, shared by x509.
- Removed: `is_tag`. `digits`, `put_utf8`, `printable_char` and
  `find_from` moved to `asn1_detail`.

### bignum

- Renamed, the old name gone:
  - key generation is `_keygen` everywhere: `x25519_keygen`, `x448_keygen`,
    `ed25519_keygen`, `ed448_keygen`, `ec_keygen`, `rsa_keygen` (was
    `rsa_generate`), `dsa_keygen` (was `dsa_generate_key`);
  - `box_keygen() -> sk, pk`, was `box_keypair() -> pk, sk`;
  - `mlkem_key_from_seed -> dk, ek`, was `mlkem_keys_from_seed -> ek, dk`.
    `mlkem_key_from_seed_into` takes `dk_out` before `ek_out`;
  - `aes_gcm_init`, `aes_gcm_encrypt`, `aes_gcm_decrypt`,
    `aes_gcm_zeroize`, `aes_ccm_encrypt`, `aes_ccm_decrypt` and
    `aes_ccm_fits`, were `gcm_*` and `ccm_*`;
  - `rsa_public_op` and `rsa_public_op_vartime` (see above);
  - `dsa_sign_digest`, `dsa_verify_digest`, were `dsa_sign`, `dsa_verify`;
  - `shamir_split_*`, `shamir_join_*` and the `_with` forms, were
    `split_*` and `join_*`;
  - `slhdsa_set_ok`, was `slhdsa_valid`;
  - `ed25519_verifying_key(pk) -> key, bool`, was `ed25519_public_key`;
  - `hmac_sha256`, `hmac_sha384`, `hmac_sha512`, `sha384` and `sha512`
    return fixed arrays (`u8[32]`, `u8[48]`, `u8[64]`). The `_32`, `_48`
    and `_64` twins are gone.
- Changed:
  - `rsa_encrypt_oaep(pub, msg, hash = 256, label = "", mgf = 0)`, and the
    same order in `rsa_decrypt_oaep`;
  - `rsa_encrypt_oaep_with_seed(pub, msg, seed, hash, label, mgf)`;
  - `rsa_sign_pss(key, msg, hash = 256, salt_len = -1)` and its digest
    and verify forms;
  - `ffdh_shared(p, x, peer)`;
  - `mldsa_sign_mu` has no flag; `mldsa_sign_mu_deterministic` is its
    deterministic form;
  - `aes_ccm_encrypt` returns the tag at its length (`u8[..16]`);
  - `aes_gcm_decrypt` takes a tag cut to 12 to 16 bytes (NIST SP 800-38D);
  - `aes_init_soft(key)` replaces `aes_init_with`, now internal.
- New:
  - `hash_ok`, `sha512_224` and `sha512_224_final`;
  - RSA key accessors `rsa_n`, `rsa_e`, `rsa_d`, `rsa_p`, `rsa_q`,
    `rsa_dp`, `rsa_dq`, `rsa_qinv`, and DSA's `dsa_p`, `dsa_q`, `dsa_g`,
    `dsa_y`, `dsa_x`;
  - `limbs(a)`, the value's limbs, as `big_of` takes them;
  - `ed25519_small_order`, `ed448_public_ok` and `curve_order`.
- Refused instead of aborting:
  - `x25519_shared` and `x448_shared` on a peer key of the wrong length;
  - `mlkem_decaps` on a bad seed;
  - ML-DSA and SLH-DSA signing with a context past 255 bytes, which now
    return `(sig, bool)`;
  - `ct_eq_bytes` on strings of different lengths, which returns 0, as Go's
    `ConstantTimeCompare` does.
- `sha3_init` and `sha3` also take the `HASH_SHA3_*` ids.

### x509

- Renamed constants, so that families no longer collide:
  - the TLS 1.3 signature schemes are `SCHEME_*` (were unprefixed, as
    `ED25519`);
  - certificate status is `OCSP_STATUS_GOOD`, `_REVOKED`, `_UNKNOWN`, and
    response status `OCSP_RESP_SUCCESS`, `_MALFORMED_REQUEST`,
    `_INTERNAL_ERROR`, `_TRY_LATER`, `_SIG_REQUIRED`, `_UNAUTHORIZED`
    (were all `OCSP_*`);
  - `CMS_CIPHER_*`, were `CMS_<cipher>`;
  - `OID_ANY_POLICY`, was `ANY_POLICY`.
- Signers:
  - a signer is `F(key, req)`, with req a `SignRequest` (algorithm, hash,
    data, `salt_len`, `context`); it was `F(key, alg, h, data)`;
  - `sign<F>` replaces `sign_with`, `verify` replaces `verify_with`,
    `cms_sign<F>` replaces `cms_sign_with`;
  - F is asked only for a key held elsewhere, and `sign_data(k, req)`
    signs a key in memory.
- CMS:
  - `cms_sign(content_type, content, signer, key, others, alg, h[, o])`:
    the certificate before the key, and an `ERR_*` code where it returned
    a bool;
  - `cms_decrypt(ber, cert, key)` and `cms_decrypt_legacy(ber, cert, key)`;
  - `cms_content_type`, `cms_unsigned` and `cms_certs_only` return a bool
    as well;
  - `cms_error_text` is `error_text`.
- Issuers are parsed certificates:
  - `create_certificate(t, spki, issuer: Cert, issuer_key)`, and
    `create_certificate(t, spki, key)` for a self-signed certificate;
  - `create_crl(issuer: Cert, ...)`.
- `create_csr(subject, san, key, more)` replaces `create_csr_attrs`.
- Results that say why:
  - `parse_private_key`, `parse_private_key_pem` and `ocsp_parse_request`
    return an `ERR_*` code (was a bool);
  - `verify_with_system_roots` and `verify_client_with_system_roots`
    return the code alone;
  - every `pool_add*` returns how many certificates were new (0 for one
    already held), or -1 for input it cannot take, and `pool_add_pem`
    replaces `pool_append_pem`;
  - `marshal_pkcs1`, `marshal_sec1`, `marshal_pkcs8` and
    `ocsp_error_response` return a bool, where they aborted or wrote an
    unreadable key.
- `Template.policies`, `Template.crl_urls` and `Options.policies` are
  lists of strings, where they were text separated by spaces. The
  `add_*` builders take any byte array by reference.
- Serial numbers are their magnitude everywhere; OCSP compares magnitudes,
  and `serial_bytes(c)` is new.
- `asn1::no_tlv` replaces `no_tlv` and `cms_no_tlv`, and
  `asn1::printable_ok` replaces `printable`.
- Writers check caller OIDs, times and elements first (`ERR_MALFORMED`),
  where they left a hole in the output.

### tls

- `start` and `feed` are the entry points for client and server. These
  are deprecated:
  - `client_start`, `client_feed` and `server_feed` (and their signer
    forms);
  - `client_config_pool`, now an overload of `client_config`.
- `start` and `quic_start` return 0, or -1 when the configuration cannot
  start a handshake: no group, no version with suites, ECH or QUIC
  without TLS 1.3, no name to check the certificate for, QUIC without
  ALPN.
- Return a bool too: `client_config` (a name past 255 bytes, a root that
  does not parse), `quic_client`, `quic_server` and `add_alpn`.
- `ClientConfig`:
  - its certificate is `chain` and `key` (were `cert_chain` and
    `cert_key`), as the server's;
  - an empty root pool means the system's roots, and the `system_roots`
    flag is gone.
- `Conn` is read through accessors. New: `last_alert`,
  `certificate_error`, `cipher_suite`, `group`, `hello_retried`,
  `certificate_scheme`, `server_name`.
- Also new: `no_conn()`, `DEFAULT_GROUPS`, `DEFAULT_SUITES` and
  `ALERT_CERTIFICATE_REVOKED`.

### ssh

- `start(c, cfg, out)` and `feed(...)` for both sides; `client_start`,
  `server_start`, `client_feed` and `server_feed` are deprecated.
- Signing:
  - `sign` signs with a key in memory;
  - `sign<F>` asks F only for a key held elsewhere;
  - `signed_by` and `sign_in_memory` are gone.
- Renamed constants:
  - `KEY_FILE_OK`, `_MALFORMED`, `_UNSUPPORTED`, `_ENCRYPTED`,
    `_BAD_PASSPHRASE` (were `KEY_*`);
  - `MAX_PACKET_LEN` (was `MAX_PACKET`), `IDENTIFICATION` (was `VERSION`),
    `KEX_ALGS` (was `KEX_DEFAULT`);
  - `SFTP_ATTR_*` and `SftpAttrs` (were `ATTR_*` and `Attrs`);
  - `HOST_KEY_CHECK_*` modes (were `HOST_KEY_ASK`, `_FIXED`, `_INSECURE`,
    `_KNOWN_HOSTS`).
- `check_host_key` returns a code (`HOST_KEY_OK`, `_UNKNOWN`, `_CHANGED`,
  `_REVOKED`, `_MISMATCH`; `host_key_text` gives the words), where it
  returned the words.
- `parse_authorized_key` returns an `AuthorizedKey` (key, comment,
  options) and a bool, where it returned four values.
- The reader or message comes first: `bytes(r, m)`, `sftp_get_status(msg,
  m)`, which also returns a bool now, and `sftp_extension(msg, m, name)`.
  The old orders are deprecated.
- Return a bool where they aborted or wrote garbage: `generate_key`,
  `marshal_private_key`, `packet_cipher`, `client_config`, `set_password`.
- `Conn` is read through accessors: `disconnect_reason`,
  `disconnect_message`, `peer_version`, `session_id`, `host_key`,
  `kex_name`, `host_key_alg`, `ciphers`, `macs`, `user`, `strict_kex`.
- Events: connection events on channel -1, and the new
  `EV_EXIT_SIGNAL` (see above).

### Fixes since v0.9.9

- Windows:
  - `system_roots()` reads the Windows Root store;
  - `$SSL_CERT_DIR` is split at `;`;
  - checkouts keep every file byte for byte (`.gitattributes`);
  - MSVC no longer puts a `/GS` stack cookie on the SHA dispatchers.
- `pkcs12_decode` refuses a MAC of the wrong length (`ERR_MALFORMED`),
  where it aborted.
- `name_der` reads organizationIdentifier.

### Older versions and gslib

- Releases are git tags, and they stay. A program pinned to
  `SorinS/goose-crypto@v0.9.9` (or any 0.9.x) builds as before until its
  pin moves.
- A program has one version of each package: its root declares it, and
  every library must ask for that one. A gslib release that asks for
  v1.0.0 needs the program's pin at v1.0.0 too.
- Before goose-crypto (gslib 0.9.4 and earlier, e.g. 0.8.0), the crypto
  was gslib's `crypto` group:
  - change `import gslib.crypto.tls.handshake;` to
    `import crypto.tls.handshake;`;
  - declare `import crypto from "SorinS/goose-crypto@v1.0.0";`;
  - the namespaces (`bignum::`, `tls::`, ...) are unchanged.
  From gslib 0.8.0 to goose-crypto 0.9.9 the public calls did not change,
  apart from internal helpers that went and wider point limbs (`ec_affine`,
  `ec_scalar`, `ec_zero`: `u32[..18]`). So the list above covers that
  upgrade too.
