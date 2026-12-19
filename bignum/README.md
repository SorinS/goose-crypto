# bignum

Arbitrary-precision integers and constant-time arithmetic for the Goose
language, written in Goose: a foundation for cryptography.

- **`bignum`**: `BigInt`, signed integers of any size. Arithmetic,
  truncating and floor division, number theory, two's-complement bit
  operations, text in bases 2–36, and bytes. Variable-time, so never use it
  on secrets.
- **`bignum.ct`**: constant-time building blocks over fixed-width limb
  slices (masks, select, swap, compare, modular add/sub, small moduli,
  exact division).
- **`bignum.mont`**: constant-time Montgomery arithmetic for an odd modulus
  (multiply, exponentiate, reduce).
- **`bignum.x25519`**: X25519 Diffie-Hellman (RFC 7748), constant time.
- **`bignum.x448`**: X448 Diffie-Hellman (RFC 7748), constant time.
- **`bignum.ec`**: P-224, P-256, P-384, P-521, secp256k1 and
  brainpoolP256r1, P384r1 and P512r1 (RFC 5639): ECDH and deterministic
  ECDSA (RFC 6979), constant time.
- **`bignum.ed25519`**: Ed25519 signatures (RFC 8032), with Ed25519ctx and
  Ed25519ph; constant-time signing.
- **`bignum.ed448`**: Ed448 signatures (RFC 8032), with contexts and
  Ed448ph; constant-time signing.
- **`bignum.mlkem`**: ML-KEM-512/768/1024 (FIPS 203), post-quantum key
  encapsulation, constant time.
- **`bignum.mldsa`**: ML-DSA-44/65/87 (FIPS 204), post-quantum signatures,
  hedged or deterministic, with contexts and external mu; constant time.
- **`bignum.slhdsa`**: SLH-DSA (FIPS 205), stateless hash-based
  signatures, all twelve SHA2 and SHAKE sets, hedged or deterministic,
  with contexts, HashSLH-DSA and the internal interface.
- **`bignum.hpke`**: HPKE (RFC 9180), all four modes, with DHKEM over
  P-256/384/521 and X25519, ML-KEM and the ML-KEM hybrids (X-Wing among
  them), HKDF and SHAKE KDFs, AES-GCM, ChaCha20-Poly1305 and export-only.
- **`bignum.rsa`**: RSA (RFC 8017): key generation, PKCS #1 v1.5 and PSS
  signatures, OAEP and PKCS #1 v1.5 encryption; everything that touches a
  private key (the private operation, loading, generating) in constant
  time.
- **`bignum.dsa`**: DSA (FIPS 186-4), for legacy keys: parameters, keys,
  random-nonce and deterministic (RFC 6979) signatures; constant-time
  keys, nonces and signing.
- **`bignum.ffdh`**: finite-field Diffie-Hellman over RFC 3526's MODP
  groups 14, 15 and 16 (2048, 3072 and 4096 bits), as SSH uses them: keys,
  the peer value's range check, and the shared secret, the secret exponent
  raised in constant time. A secret exponent is at least 224 bits (NIST SP
  800-56A, RFC 7919 §5.2).
- **`bignum.aes`**: AES-128/192/256 and CTR mode, constant time: the CPU's
  AES instructions where it has them, bitsliced elsewhere.
- **`bignum.camellia`**: Camellia-128/192/256 (RFC 3713), constant time:
  its S-box runs as the AES one's bitsliced circuit between two affine maps.
- **`bignum.cmac`**: CMAC (SP 800-38B, RFC 4493) over any 8- or 16-byte
  block cipher here: AES-CMAC, Camellia-CMAC; constant time when the
  cipher is.
- **`bignum.gcm`**: AES-GCM authenticated encryption, constant time, on the
  CPU's carry-less multiply where it has one.
- **`bignum.ccm`**: AES-CCM (SP 800-38C, RFC 3610), SMB 3's cipher,
  constant time.
- **`bignum.keywrap`**: AES Key Wrap (RFC 3394, SP 800-38F KW) and with
  padding (RFC 5649, KWP), constant time; JOSE's A*KW uses it.
- **`bignum.shamir`**: secret sharing as KMIP's Split Keys do it: XOR, and
  Shamir's polynomial sharing in GF(2^8), GF(2^16) and a prime field,
  constant time in the secret and the parts.
- **`bignum.modes`**: CBC, CFB, OFB and CTR over any of the block ciphers,
  XTS over 16-byte ones, and PKCS #7 padding.
- **`bignum.des`**: DES and triple DES, for legacy data.
- **`bignum.rc4`**: RC4, for legacy protocols only.
- **`bignum.blowfish`**, **`bignum.cast5`**, **`bignum.twofish`**,
  **`bignum.tea`** (TEA and XTEA), **`bignum.rc2`**: the legacy block
  ciphers of Go's x/crypto (and RC2 from its PKCS #12 decoder), each
  usable with `bignum.modes`. Table-driven, so not constant time.
- **`bignum.salsa20`**: Salsa20, XSalsa20 and HSalsa20.
- **`bignum.nacl`**: NaCl secretbox, box (and sealed anonymous boxes),
  sign and auth, as Go's x/crypto/nacl.
- **`bignum.chacha20`**: ChaCha20, Poly1305 and ChaCha20-Poly1305 (RFC 8439),
  and XChaCha20-Poly1305.
- **`bignum.sha256`**: SHA-256, SHA-224 and MGF1, on the CPU's SHA-256
  instructions where it has them (arm64; likewise SHA-1 and SHA-512).
- **`bignum.sha512`**: SHA-512, SHA-384, SHA-512/224 and SHA-512/256.
- **`bignum.sha1`**: SHA-1, for what still needs it.
- **`bignum.sha3`**: SHA3-224/256/384/512, SHAKE128/256 and cSHAKE.
- **`bignum.kmac`**: KMAC128 and KMAC256 (NIST SP 800-185), the keyed MAC
  over cSHAKE; OpenPGP's post-quantum key combiner uses it.
- **`bignum.md4`**, **`bignum.ripemd160`**: MD4 and RIPEMD-160, for the
  formats that still carry them.
- **`bignum.md5`**: MD5, for what still needs it.
- **`bignum.blake2`**: BLAKE2b and BLAKE2s, keyed or not, and the BLAKE2Xb and
  BLAKE2Xs XOFs.
- **`bignum.hmac`**: one-shot hashing, HMAC, HKDF and MGF1 over any of them.
- **`bignum.kdf`**: PBKDF2 and scrypt.
- **`bignum.bcrypt`**: bcrypt password hashes, as Go's x/crypto/bcrypt, and
  bcrypt_pbkdf (OpenBSD's KDF for OpenSSH's encrypted keys).
- **`bignum.argon2`**: Argon2id, Argon2i and Argon2d (RFC 9106).
- Random bytes for keys come from goose's `os::random_bytes` (getentropy, or
  ProcessPrng on Windows).

The API is what this README names. Everything else sits in the namespace
`bignum_detail` (field and limb arithmetic, rounds, tables, the internals
of each algorithm), which tests and benchmarks reach and which may change
in any release; `bignum.cpu` is internal the same way. The fields of
`bignum`'s structs (keys, hash and cipher states, `BigInt`, `Curve`,
`EcPoint`) are not part of the API either: make them with the functions
that return them and read them with the accessors (`rsa_n`, `dsa_p`,
`limbs`, ...). A struct written `T { .. }` is its empty value.

```goose
import std;
import crypto from "SorinS/goose-crypto@v0.9.9";   // or a path to goose-crypto.git
import crypto.bignum;

fn main() {
    let a, ok = bignum::parse("123456789012345678901234567890");
    let b = bignum::pow(bignum::big(2), 100);
    print(bignum::mul(a, b));                       // print/str/format render in decimal
    let q, r = bignum::divmod_floor(a, bignum::big(-97));
    print(q, " ", r, " ", bignum::to_hex(b));
}
```

```goose
import crypto from "SorinS/goose-crypto@v0.9.9";   // or a path to goose-crypto.git
import crypto.bignum;
import crypto.bignum.x25519;

let sk, pk = bignum::x25519_keygen();
let secret, ok = bignum::x25519_shared(sk, peer_pk);   // ok is false for a low-order peer
```

```goose
import crypto from "SorinS/goose-crypto@v0.9.9";   // or a path to goose-crypto.git
import crypto.bignum;
import crypto.bignum.rsa;
import crypto.bignum.gcm;

let key = bignum::rsa_keygen(2048);
let pub = bignum::rsa_public(key);
let sig, signed = bignum::rsa_sign_pss(key, msg);
let good = bignum::rsa_verify_pss(pub, msg, sig);
let ct = bignum::rsa_encrypt_oaep(pub, secret);
let pt, ok = bignum::rsa_decrypt_oaep(key, ct);

let sealed = bignum::aes_gcm_seal(key32, nonce12, aad, plaintext);   // ciphertext || tag
let opened, ok2 = bignum::aes_gcm_open(key32, nonce12, aad, sealed);  // ok2 false if tampered
```

```goose
import crypto from "SorinS/goose-crypto@v0.9.9";   // or a path to goose-crypto.git
import crypto.bignum;
import crypto.bignum.ec;
import crypto.bignum.ed25519;
import crypto.bignum.hmac;

let c = bignum::p256();                                  // or bignum::p384()
let sk, pk = bignum::ec_keygen(c);                      // pk is 04 || x || y
let shared, ok = bignum::ecdh_shared(c, sk, peer_pk);    // ok false for an invalid point
let sig = bignum::ecdsa_sign(c, sk, msg);                // r || s; ecdsa_sig_to_der for TLS
let good = bignum::ecdsa_verify(c, pk, msg, sig);

let seed, edpk = bignum::ed25519_keygen();
let edsig = bignum::ed25519_sign(seed, msg);
let edgood = bignum::ed25519_verify(edpk, msg, edsig);

let okm = bignum::hkdf(256, salt, shared, info, 32);    // or 384, 512
```

## Layer 1: `BigInt`

A `BigInt` is a sign and 32-bit limbs, least significant first, always
normalized: no leading zero limbs, and zero is never negative. Its fields
are not part of the API: `limbs(a)` gives the limbs, as the constant-time
layer takes them, and `big_of(limbs)` goes back. Multiplication, division and `modpow` pair the limbs
into 64-bit words on the way in, with 128-bit products (`cpu::mul_wide`);
addition, subtraction and shifts read and write limb pairs as words.

| Group | Functions |
|---|---|
| Make and convert | `zero` `one` `big(i64)` `from_u64` `to_i64 -> i64, bool` `to_u64` `to_f64` |
| Inspect | `is_zero` `is_neg` `is_odd` `is_even` `sign` `bit_len` `test_bit` |
| Compare | `cmp` `eq` `ne` `lt` `le` `gt` `ge` `cmp_i64` |
| Arithmetic | `add` `sub` `mul` `sqr` `neg` `abs` `pow(a, u64)` |
| Division | `divmod` `div` `rem` (truncating, like C); `divmod_floor` `div_floor` `mod_floor` (floor, like Python); zero divisor aborts |
| Number theory | `gcd` `lcm` `ext_gcd -> g, x, y` `modinv -> inv, bool` `modpow` `isqrt` |
| Bits | `shl` `shr` `bit_and` `bit_or` `bit_xor` `bit_not`; negatives as infinite two's complement, so `shr` rounds down |
| Text | `parse(s, base = 10) -> BigInt, bool` (sign, `0x` in base 16), `to_str(a, base = 10)`, `to_hex`, `format_base(out, a, base)` |
| Bytes | `from_bytes_be/le`, `to_bytes_be/le(a, width)` |
| In place | `add_to` `sub_from` `add_i64_to` `mul_to` `mod_to` `mul_add_small_to` `div_small_to` |

Multiplication is schoolbook below `KARA_WORDS` (32) words in the shorter
operand and Karatsuba above it, with unbalanced operands split into
chunks. Squaring (`sqr`, and `mul` of two equal values) computes each
cross product once, about half the word products, with Karatsuba's three
half-size squarings from `KARA_SQR_WORDS` (80) words. Division is Knuth's
Algorithm D. `modpow` slides a window of up to 6 bits over the exponent;
with an odd modulus each step is a Montgomery product or square, with an
even one a product and a division. `to_str` and `parse` split numbers
above 40 limbs (1,600 digits) in halves at powers of 10^9 (base^k in other
bases). `parse` then costs Karatsuba products, below quadratic; `to_str`
costs Algorithm D divisions, still quadratic but with multiply-adds where
the chunk-by-chunk loop took a hardware division per limb per nine digits.

**Goose specifics worth knowing:**

- Goose has no operator overloading, so the arithmetic is named functions.
- Parameters are untyped (generic), so a variable *or* a temporary binds
  by reference: `add(mul(a, b), c)` copies nothing, and the results are
  built in place at their destination.
- `x = add(x, y)` is a compile error: the new value would be built over its
  own input. Use `add_to(x, y)`, or `let t = add(x, y); x = copy(t);`.
- A `BigInt` is resizable, so it cannot be an array element and `==` does
  not apply. Use `eq`, and keep collections as limb arrays (see
  `examples/bignum/factorial.goose`).

## Layer 2: constant time

`bignum.x25519` keeps a field element in five unsigned limbs, radix 2^51
as in curve25519-donna-c64 and dalek: a multiplication is 25 128-bit
products (`mul_wide`) summed with `add_carry`, the limb bounds each
operation accepts and returns documented in the file. The Montgomery
ladder makes 255 fixed steps and swaps with masks. At the generated-C
level, the field ops, the ladder swap and `ct_eq_bytes` have no branches on
secret data; the only branches are on lengths and public counters. One
X25519 takes about 32 µs in a native build (Apple M1, clang -O2).

`bignum.ct` holds masks, `ct_select`, `ct_cswap`, `ct_eq`, `ct_lt`,
`ct_is_zero`/`ct_is_one`, `ct_add`/`ct_sub` with carry out and their masked
forms, `ct_shr1`, `ct_cond_sub`, `ct_mod_add`/`ct_mod_sub`, `ct_mod_small` (a
number mod a public d < 2^16 by multiplying, since a division instruction's
time can follow its operands) and `ct_div_exact` (by a public odd e that
divides exactly, by multiplying with 1/e mod 2^32), all over `u32[:]` of a
public length. `bignum.mont` builds on them: `mont_mul` (CIOS), `mont_r2`
(R² mod m by doubling, so no division by a secret modulus), `ct_reduce` (a
wide number mod any m, a bit at a time), `ct_mul`, `mont_modexp`, which
uses a 4-bit window over every bit of the exponent's width and reads its
table by scanning all 16 entries, and `ct_mod_inv` (1/a mod an odd m by
Möller's constant-time binary Euclid, GMP's `mpn_sec_invert`: 64 steps per
limb whatever the values).

`ct_barrier_u32(v)` and `ct_barrier_u64(v)` return v through an empty
assembly statement (a volatile under MSVC), so that the C compiler cannot
prove a mask is 0 or all ones and turn the arithmetic on it back into a
branch on the secret. `ct_mask`, `ct_is_zero_u32` and `ct_lt_u32` pass their
results through it.

`ct_zeroize(b)` sets a `u8[:]`, `u32[:]` or `u64[:]` to zero in a way the C
compiler cannot remove: a plain loop over a local that is about to die is
a dead store, and at -O2 clang drops it. It goes through the `cpu`
module's C (memset and an empty assembly statement that may read the
memory; volatile stores under MSVC and TinyCC). `aes_zeroize(k)` and
`aes_gcm_zeroize(g)` wipe an `Aes` key schedule and an `AesGcm`'s, with
GHASH's powers of H. HMAC wipes its pads and inner hash with it, and TLS
its key schedule, record keys and private keys when a connection ends.

`ct_scrub_stack(n = 131072)` wipes the n bytes of native stack just below
its caller, at most 256 KiB: what the calls the caller has made, and that
have returned, left there in their fixed-size locals and register spills.
Call it from the function that ran the secret operation, right after it
returns:

```goose
let sig = bignum::ed25519_sign(seed, msg);
bignum::ct_scrub_stack();
```

It wipes one block (alloca) rather than a chain of fixed frames, which
would leave the gaps between frames as they were. The default is more than
twice the deepest operation measured below main at -O2:

| | macOS arm64, clang | Linux x86-64, clang 17 | Linux x86-64, GCC 14.1 |
|---|---:|---:|---:|
| ed25519_sign | 2.4 KiB | 5.1 KiB | 9.2 KiB |
| ecdsa_sign (P-256 … P-521) | 31.3–31.7 KiB | 30.9–31.4 KiB | 44.2–46.6 KiB |
| ecdh_shared, P-256 | 11.5 KiB | 32.0 KiB | 49.3 KiB |
| rsa_keygen 2048 | 27.1 KiB | 27.5 KiB | 32.3 KiB |
| rsa_sign_pss 2048 | 15.6 KiB | 14.3 KiB | 22.1 KiB |
| ML-KEM-768 decaps | 9.6 KiB | 9.4 KiB | 16.8 KiB |

`scripts/stack_scrub.py` measures these on a machine and C compiler (GCC
and clang; not MSVC) and checks that nothing of them is left after the
scrub. On the M1 the default takes 1.7 µs, against 27 µs for an Ed25519
signature and 1.5 ms for an RSA-2048 one.

The scrub covers the native stack only. Values of variable size (a
`u8[>..]` result, a slice built at run time) live on Goose's data stacks,
and leaving their scope only moves the stack's top back: wipe those with
`ct_zeroize` before they go.

Every other module may call `BigInt` only on public values, and
`scripts/ct_audit.py` (run by `run_tests.py`) holds the list of the
functions that do, each with its reason; a new call fails it until it is
looked at. Variable-time helpers outside `bignum.goose` end in `_vartime`,
as Go's do.

`limbs_from_be(dst, bytes)` and `be_from_limbs(out, limbs)` move between
big-endian bytes and this layer's limbs at fixed widths, and `mont_m0i(m0)`
is Montgomery's constant −1/m mod 2^32 for an odd modulus's low limb.
`ct_eq_u32(a, b)` and `ct_select_u32(mask, a, b)` are the single-word
forms of the comparisons and selections above.

### RSA

| Group | Functions |
|---|---|
| Keys | `rsa_keygen(bits, e = 65537)` (1024 to 8192, a multiple of 64; e odd, 3 to 2^31 − 1), `rsa_key_from(n, e, d, p, q) -> key, bool`, `rsa_key_from_bytes(n, e, d, p, q)` (big-endian, as PKCS #1 holds them), `rsa_key_from_nd(n, e, d)` and `rsa_key_from_bytes_nd` (a key without its primes, such as a JWK with only n, e and d; `rsa_has_primes(key)` is false for it), `rsa_public_from(n, e) -> pub, bool` (n 1024 to 8192 bits, Go's limit for TLS peers' keys; e odd, 3 to 2^31 − 1, as in Go), `rsa_public(key)`, `rsa_bits`, `rsa_size` |
| PKCS #1 v1.5 | `rsa_sign_pkcs1(key, msg, hash = 256) -> sig, bool`, `rsa_verify_pkcs1(pub, msg, sig, hash = 256)`; over a digest, `rsa_sign_pkcs1_digest(key, digest, hash = 256)` and `rsa_verify_pkcs1_digest(pub, digest, sig, hash = 256)` |
| PSS | `rsa_sign_pss(key, msg, hash = 256, salt_len = -1) -> sig, bool`, `rsa_sign_pss_with_salt(key, msg, salt, hash = 256) -> sig, bool`, `rsa_verify_pss(pub, msg, sig, hash = 256, salt_len = -1)`; a salt_len of -1 means the hash's length; over a digest, `rsa_sign_pss_digest(key, digest, hash = 256, salt_len = -1)`, `rsa_sign_pss_digest_with_salt` and `rsa_verify_pss_digest(pub, digest, sig, hash = 256, salt_len = -1)` |
| OAEP | `rsa_encrypt_oaep(pub, msg, hash = 256, label = "", mgf = 0)`, `rsa_encrypt_oaep_with_seed`, `rsa_decrypt_oaep(key, ct, hash = 256, label = "", mgf = 0) -> msg, bool`, `rsa_oaep_max(key, hash = 256)`; `mgf` names MGF1's hash when it is not the label's (Go's OAEPOptions.MGFHash) |
| PKCS #1 v1.5 encryption | `rsa_encrypt_pkcs1(pub, msg)`, `rsa_decrypt_pkcs1(key, ct) -> msg, bool`, `rsa_decrypt_pkcs1_session_key(key, ct, key_out) -> bool` |
| Raw | `rsa_public_op_vartime(pub, x)`, `rsa_private_op(key, x) -> bytes, bool` |

`hash` is any of bignum.hmac's hash ids (SHA-256 by default), and PSS
runs MGF1 on the same hash; OAEP does too unless `mgf` names another. A key is fixed-size limb
arrays (`u32[..256]`, so at most 8192 bits), and every function that only
needs the public half accepts a private key as well. The private operation
works by CRT, or for a key without its primes by one exponentiation mod
n, about four times slower (such a key signs and decrypts like any other,
but cannot be written as PKCS #1 or an OpenSSH key). It blinds its input with r^e for a random r (r and 1/r drawn
and computed in constant time), and checks the result against the public
exponent before releasing it, so a fault in one CRT half cannot leak a
prime. A result that fails the check is never released: signing then
returns false, as Go's returns an error (it also does for a key too small
for the hash, or a hash with no DigestInfo), and decryption folds the
check into its constant-time checks on the block, so a fault fails the
way a bad ciphertext does. Loading a key derives dp, dq and qinv (by
Fermat) and makes every check without branching on the numbers; only the
verdict is branched on. It then makes Go's checks that |p − q| >
2^(nbits/2 − 100) (Fermat's factoring) and d > 2^(nbits/2) (Wiener's and
Boneh-Durfee's attacks), and one private operation against the public key.
Key generation draws p = 3 mod 4 (so Miller-Rabin is one exponentiation
per round), divides by the small primes by multiplying, tests gcd(p − 1, e)
with `ct_mod_inv`, and takes d = 1/e mod (p − 1)(q − 1) through the public
e: with k = −1/φ mod e, d = (1 + kφ)/e. That is the RSA paper's d, as Go's
crypto/rsa had it before its FIPS module, which takes 1/e mod lcm(p − 1,
q − 1) in variable time instead. Only candidates that fail are branched on. PKCS #1 v1.5 signatures are verified by
rebuilding the encoding and comparing it whole. OAEP decryption checks
every field in constant time and reports one failure flag. PKCS #1 v1.5
decryption checks its padding in constant time too, but saying whether
it failed is a padding oracle (Bleichenbacher's attack). So, as in Go,
`rsa_decrypt_pkcs1_session_key` writes the key only when the padding is
good and the length right, and otherwise leaves the caller's random bytes
in place, with no difference in time or path. Use OAEP for anything new.

Keys come from `rsa_keygen(bits, e = 65537)`, `rsa_key_from_bytes(n, e, d,
p, q)` and `rsa_key_from_bytes_nd(n, e, d)` (private) and
`rsa_public_from_bytes(n, e)` (public), and `rsa_n`, `rsa_e`, `rsa_d`,
`rsa_p`, `rsa_q`, `rsa_dp`, `rsa_dq` and `rsa_qinv` give their numbers back,
big-endian and minimal (the structs' fields are not API). The raw functions
work on k-byte strings (k = `rsa_size`): `rsa_public_op` is x^e mod n in
constant time in x, `rsa_public_op_vartime` the same for a public x
(verification), and `rsa_private_raw` x^d mod n through the CRT, with the
result's check as a third result. `digest_info(hash)` is the DER prefix
PKCS #1 v1.5 puts before a digest (`has_digest_info` says whether a hash
has one), for signing through a raw private operation, a TPM or a token.

### DSA

`dsa_generate_parameters(l, n)` makes p, q, g for (1024, 160), (2048, 224),
(2048, 256) or (3072, 256) as Go's crypto/dsa does, and
`dsa_keygen(p, q, g)` a key on them. `dsa_key_from(p, q, g, y, x =
"")` checks and holds big-endian parts (no x for a public key);
`dsa_public` drops x. `dsa_sign_digest(key, digest)` uses a random nonce,
`dsa_sign_deterministic(key, digest, hash_id)` RFC 6979's, and
`dsa_verify_digest(key, digest, sig)` checks an r ‖ s signature. Digests are cut
to q's leftmost bits, as FIPS 186 and openssl do; Go leaves that to the
caller. `dsa_sig_to_der` and `dsa_sig_from_der` convert to and from the
DER form that X.509 and openssl use. x and the nonces are drawn below q,
checked against it and used in constant time (a nonce's length leaking
over many signatures is enough to recover x, as the Minerva attacks
showed); only the public parameters go through `BigInt`.

`dsa_key_from(p, q, g, y, x = "")` makes a key, `dsa_keygen(p, q, g)` a
new one, and `dsa_p`, `dsa_q`, `dsa_g`, `dsa_y` and `dsa_x` read it.
`dsa_sign_with(k, digest, nonce)` signs with the nonce given, for tests.

### AES and GCM

`aes_init(key)` expands a 16-, 24- or 32-byte key. `aes_encrypt_block` and
`aes_decrypt_block` work on single blocks; `aes_ctr(k, iv, data)` is CTR
mode in place. Where the CPU has AES instructions (AES-NI on x86-64, the
crypto extensions on arm64, as `cpu::hardware_aes()` reports them),
`aes_init` sets the key up for them and every AES function and mode here
runs on them, eight blocks at a time where the mode allows: 10 GB/s in
CTR mode on an Apple M1, 6 GB/s on a Core i7-8700. Elsewhere the cipher is
bitsliced, after BearSSL's `aes_ct64` and fixsliced: eight words hold
four blocks, and the S-box is Boyar and Peralta's circuit, so no table is
indexed by data. Both are constant time. `aes_init_soft(key)` takes
the bitsliced code whatever the CPU has, and setting `aes_soft_only` makes
`aes_init` and `aes_gcm_init` do so (for tests and comparisons).

```goose
let k = bignum::aes_init(key16);                 // the CPU's instructions where it has them
let soft = bignum::aes_init_soft(key16);          // the bitsliced code
bignum::aes_ctr(k, iv16, data);                  // CTR in place, eight blocks a pass
```

`aes_gcm_seal(key, nonce, aad, pt)` returns ciphertext and tag, and
`aes_gcm_open` returns the plaintext and whether the tag matched. On a
mismatch it returns nothing, and the in-place `aes_gcm_decrypt` zeroes its
buffer; it also takes a tag cut to 12 to 16 bytes (NIST SP 800-38D's
lengths, the full tag's first bytes), as KMIP's TagLength asks.
`aes_gcm_init` / `aes_gcm_encrypt` / `aes_gcm_decrypt` keep the expanded key
for many messages. Where the CPU has the AES instructions and a
carry-less multiply (PMULL, PCLMULQDQ), `cpu::gcm_blocks` encrypts and
hashes the bulk of a message in one pass, so that the AES unit and the
multiplier work at once: AES-128-GCM runs at 6.4 GB/s on an Apple M1 and
5.5 GB/s on a Core i7-8700 (clang 17). The rest of GHASH (the
additional data, a last partial block) takes the carry-less multiply too,
eight blocks to a reduction. Without one it multiplies with integer
multiplies on operands spread into 4-bit lanes (as in BearSSL's
`ghash_ctmul64`), not with tables.
Never reuse a nonce under one key. 12 bytes is the standard size; other
lengths work too. A message is at most `GCM_MAX` bytes ((2^32 − 2) · 16,
SP 800-38D): encrypting more aborts, as Go panics, and opening more fails;
`gcm_fits(n)` is the check all four use. Opening with a key of the wrong
length or an empty nonce returns false rather than aborting.

`aes_ccm_seal(key, nonce, aad, pt, tag_len)` and `aes_ccm_open` are CCM
the same way, and `aes_ccm_encrypt` / `aes_ccm_decrypt` work in place with an
expanded key. Nonces are 7 to 13 bytes and tags 4 to 16 (even); a message
must fit the counter the nonce leaves (`aes_ccm_fits`): encrypting outside
those aborts, opening fails. A tag is checked at its full length, never as
a prefix.

`bignum.modes` has the other modes of Go's crypto/cipher, written once
over any block cipher with a `cipher_encrypt` overload (AES, Camellia, DES
and triple DES here). Each works in place from a one-block IV:
- `cbc_encrypt` and `cbc_decrypt` take whole blocks;
- `cfb_encrypt` and `cfb_decrypt` (full-block segments, CFB-128 for AES),
  `ofb_xor` and `ctr_xor` take any length.

`pkcs7_pad(data, bs = 16)` and `pkcs7_unpad(data, bs) -> data, bool` add
and remove CBC padding; unpadding checks in constant time. Without a MAC
checked first, a CBC decryption that reports bad padding is still a
padding oracle, so prefer an AEAD.

`camellia_init(key)` expands a 16-, 24- or 32-byte Camellia key (RFC
3713), with `camellia_encrypt_block` and `camellia_decrypt_block`, and
works with every mode. No table is indexed by data: Camellia's s1 is
A2(S(A1(x))) for the AES S-box S and two affine maps (A1 holds the
spec's 0xc5), so F's eight S-boxes are bignum.aes's bitsliced circuit on
eight bit planes, one byte a lane, with A1 and A2 as XORs of planes and
s2, s3, s4's bit rotations as masked moves between planes. The maps were
found by a linear-equivalence search, which `scripts/camellia_vectors.py`
repeats, and are checked on all 256 bytes against RFC 3713's SBOX1.

`cmac(k, msg)` is CMAC over any of these ciphers with 8- or 16-byte
blocks (a block of tag), and `cmac_verify(k, msg, tag)` compares a tag of
8 to a block's bytes (truncated CMACs are the leading bytes) in constant
time; a shorter tag is refused, as the tag's length comes with it.
`cmac_verify_len(k, msg, tag, tag_len)` takes the length from the caller
(1 to a block) and refuses a tag of any other length.

`des_init(key8)` and `des3_init(key24)` expand DES and triple-DES (EDE)
keys, with `des_encrypt_block` / `des3_encrypt_block` and their decrypt
forms. The S-boxes are bit masks selected by shifts, so no table is read
at a secret index. `rc4_init(key)` and `rc4_xor(r, data)` are RC4, which
is broken and, as in Go, indexes its state by secret values.

`aes_ctr_xor(k, cb, data, low32)` XORs data with the keystream from counter
block cb and leaves cb at its next unused value; low32 counts in the last
32 bits only, as GCM does, and otherwise in all 128 (SSH's aes-ctr).

### AES Key Wrap

`aes_key_wrap(kek, key)` wraps a key of 16 bytes or more, a multiple of 8,
under a 16-, 24- or 32-byte AES key: 8 bytes longer. `aes_key_unwrap`
returns the key and true, or nothing and false. `aes_key_wrap_pad` and
`aes_key_unwrap_pad` are RFC 5649's form for keys of any length from one
byte. Unwrapping checks the integrity value (and KWP's length and zero
padding) under masks, so a wrong KEK and a changed byte fail alike and in
the same time. test/keywrap_vectors.goose holds RFC 3394 §4's and RFC
5649 §6's vectors.

### Secret sharing

`shamir_split_xor(secret, n, out)`, `shamir_split_gf8(secret, n, t, out)`,
`shamir_split_gf16(secret, n, t, out)` and `shamir_split_prime(secret, prime, n, t,
out)` write n parts one after another (part x, from 1, at (x - 1) times
a part's length); `shamir_join_xor(parts, len, out)`, `shamir_join_gf8(xs, parts, len,
out)`, `shamir_join_gf16` and `shamir_join_prime(xs, parts, prime, len, out)` give the
secret back from the parts numbered xs, at least t of them. The `_with`
forms take the random coefficients, for tests. The fields are KMIP 2.1
§13.1's: GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1 (0x11D, not AES's
0x11B), GF(2^16) as GF(2^8)[y] / (y^2 + y + 0x3A), and a prime (checked
by `prime_field_ok`) above every secret of the length; a part in the
prime field is an integer at the prime's width. Parts are 1 to 255 in
GF(2^8), to 65535 in GF(2^16). test/shamir_vectors.goose joins the OASIS
KMIP test cases' parts (TC-SJ-3, TC-SJ-4).

`shamir_split_xor_with`, `shamir_split_gf8_with`, `shamir_split_gf16_with`
and `shamir_split_prime_with` take the randomness, for tests.

### ChaCha20-Poly1305

`chacha20_poly1305_seal(key, nonce, aad, pt)` / `_open` and the in-place
`_encrypt` / `_decrypt`, with the same contract as GCM: 32-byte key,
12-byte nonce, 16-byte tag, nothing released on a bad tag; opening with a
key or nonce of the wrong length returns false. The pieces are
public too: `chacha20_block`, `chacha20_xor(key, counter, nonce, data)`,
and `poly1305` one-shot or streaming. A message is at most
`CHACHA20_POLY1305_MAX` bytes ((2^32 − 1) · 64, RFC 8439): encrypting more
aborts and opening more fails. `chacha20_xor` aborts, before touching the
data, if its 32-bit block counter would wrap; `chacha20_fits(counter, n)`
says whether it would, and `chacha20_try_xor` returns false instead. In Goose, Poly1305 keeps three limbs of 44, 44
and 42 bits (after poly1305-donna-64), and its final reduction is a
masked select. Where the CPU allows, the C kernels of the `cpu` module
(below) do the work: ChaCha20 eight blocks at once in AVX2, four in NEON,
and the whole AEAD in one call. On arm64, and on x86-64 built with clang,
that call interleaves ChaCha20 in the vector registers with Poly1305 on
64-bit limbs in the integer ones; built with GCC it makes two passes,
with Poly1305 four blocks at once in AVX2, which GCC compiles faster.

`xchacha20_poly1305_seal` / `_open` (and `_encrypt` / `_decrypt`) take a
24-byte nonce, long enough to pick at random, as Go's
`chacha20poly1305.NewX`. They run ChaCha20-Poly1305 under a subkey from
`hchacha20(key, nonce[..16])`; `xchacha20_xor` is the bare stream.

In place, `chacha20_poly1305_encrypt(key, nonce, aad, data) -> tag` and
`chacha20_poly1305_decrypt(key, nonce, aad, data, tag) -> bool` (data
zeroed on a mismatch), with `chacha20_poly1305_open` opening a sealed
message; `xchacha20_poly1305_encrypt`, `_decrypt` and `_open` are the same
for XChaCha20-Poly1305's 24-byte nonces. Poly1305 alone streams as
`poly1305_init(key)`, `poly1305_update`, `poly1305_final` on a `Poly1305`.

### Elliptic curves

`bignum.ec` handles P-224, P-256, P-384, P-521, secp256k1 (SEC 2, a = 0)
and the Brainpool r1 curves brainpoolP256r1, P384r1 and P512r1 (RFC 5639,
as RFC 7027 and RFC 8734 use them in TLS) with one generic
implementation. `p224()`, `p256()`, `p384()`, `p521()`, `secp256k1()`,
`bp256()`, `bp384()` and `bp512()` return a `Curve`
holding the field prime, the group
order, their Montgomery constants, the coefficients, the generator and
three multiples of it for the comb below; build one and pass it to every
call (its fields are not API: `curve_order(c)` gives the order as limbs,
for the `ct_*` functions). Field elements are limbs of the curve's width
in Montgomery form.
Points are projective and added and doubled with the complete formulas of
Renes, Costello and Batina: their algorithms 4 and 6 for a = −3 (the NIST
curves), 1 and 3 for any a (Brainpool's and secp256k1's). Those have no
exceptional cases, so the point at infinity needs no branch. Scalar
multiplication and inversion run on fixed-size limb arrays, one copy of
the code for each curve width, so the C compiler unrolls them; P-521
reduces by folding at 2^521 instead of Montgomery's steps.

- k·P (ECDH): 4-bit windows across the whole scalar width, the table read
  by scanning every entry.
- k·G (keys, signatures): a comb with four teeth over 2^d G, 2^2d G and
  2^3d G (d a quarter of the width; `scripts/ec_comb_points.py` computes
  them), a quarter of the doublings, the table again read by scanning. On
  P-256, signed 6-bit windows over 43 × 32 precomputed multiples
  (`p256_table.goose`, 88 KiB, from `scripts/p256_table.py`): 43 additions
  and no doublings, each window's 32 entries scanned, signing 1.4 times as
  fast as with the comb.
- u1·G + u2·Q (verification, public values): the comb interleaved with
  sliding windows over u2, in variable time.

| Group | Functions |
|---|---|
| Keys | `ec_keygen(c) -> sk, pk`, `ec_public_key(c, sk)`; private keys are `len` big-endian bytes (28, 32, 48, 64 or 66), public keys the uncompressed 04 ‖ x ‖ y |
| ECDH | `ecdh_shared(c, sk, peer) -> x, bool`: false unless the peer's point is on the curve and correctly encoded |
| ECDSA | `ecdsa_sign(c, sk, msg)`, `ecdsa_verify(c, pk, msg, sig)` with SHA-224 on P-224, SHA-256 on P-256 and brainpoolP256r1, SHA-384 on P-384 and brainpoolP384r1 and SHA-512 on P-521 and brainpoolP512r1; `ecdsa_sign_digest` and `ecdsa_verify_digest` for any hash |
| DER | `ecdsa_sig_to_der(raw)`, `ecdsa_sig_from_der(c, der) -> raw, bool` (strict: minimal integers, no trailing bytes) |
| Points | `ec_encode`/`ec_decode` (uncompressed, checked on the curve), `ec_encode_compressed`/`ec_decode_compressed` (SEC 1's 02/03 ‖ x; every curve but P-224, as their p is 3 mod 4), `ec_add`, `ec_neg`, `ec_mul` (krb5's SPAKE uses them) |

ECDSA nonces come from RFC 6979's HMAC-DRBG, so signing needs no
randomness and the same input always gives the same signature.

`bignum.ed25519` reuses X25519's field code. It uses extended coordinates
with the RFC's complete addition, and reduces scalars mod L by Montgomery
multiplication on four 64-bit limbs. Multiplications by the base point read
a precomputed table (`scripts/ed25519_table.py`) in constant time.
Verification, on public data only, runs in variable time: the challenge k
is split by lattice reduction into two 127-bit halves (Pornin, ePrint
2020/454), and the equation is checked by Straus's method over four NAFs,
about 128 doublings. Functions: `ed25519_keygen() -> seed, pk`,
`ed25519_public(seed)`, `ed25519_sign(seed, msg)`,
`ed25519_verify(pk, msg, sig)`. `ed25519_key(seed)` derives a signing key
once (secret scalar, nonce prefix and public key), and
`ed25519_sign_key(key, msg)` signs with it in about 60% of
`ed25519_sign`'s time. There is no form that takes the public key from the
caller: a wrong one would let two signatures reveal the secret.
`ed25519_verifying_key(pk) -> key, bool` decodes a public key once (false
if it does not decode), and `ed25519_verify_key(key, msg, sig)` verifies under it
without decoding A again, as Rust's `VerifyingKey` does.
Verification uses the cofactored equation
[8]SB = [8]R + [8]kA. It rejects S ≥ L and non-canonical encodings of A
and R. As RFC 8032 allows, it accepts a public key of small order, under
which an R of small order and S = 0 verify any message.
`ed25519_verify_strict(pk, msg, sig)` (and `ed25519_verify_key_strict`)
is the check of libsodium and of dalek's `verify_strict`: A and R must
not be of small order (`ed25519_small_order(key)` says whether
a key is), and SB − kA must be R itself. Use it where every verifier has
to agree on every signature, or a key an attacker picks must not verify
anything. `ed25519_sign_ctx(seed, msg, ctx)` / `ed25519_verify_ctx` are
Ed25519ctx, with a context of 1 to 255 bytes. `ed25519_sign_ph(seed,
digest, ctx = "")` / `ed25519_verify_ph` are Ed25519ph. As in Go, they
take the message's SHA-512 digest, not the message.

`bignum.x448` and `bignum.ed448` are the same for Curve448. A field
element of GF(2^448 − 2^224 − 1) is sixteen signed limbs of 28 bits, so
every product and sum fits an i64 with no wider multiply, and reduction
folds the top half back with 2^448 ≡ 2^224 + 1. The multiply and square
are unrolled. `x448(scalar, u)` runs a ladder of 448 fixed steps;
`x448_base(scalar)`, `x448_keygen() -> sk, pk` and `x448_shared(sk,
peer) -> secret, bool` (false for an all-zero secret, from a low-order
peer) take and give 56 bytes. Ed448 uses projective coordinates with the
RFC's complete addition and doubling on the untwisted curve, and SHAKE256
throughout. Its keys are 57 bytes and its signatures 114:
`ed448_keygen() -> seed, pk`, `ed448_public(seed)`, `ed448_sign(seed,
msg, ctx = "")`, `ed448_verify(pk, msg, sig, ctx = "")`, and
`ed448_public_ok(pk)`, whether 57 bytes decode to a point (as COSE checks
a key). Every Ed448
signature carries dom4, so a context of 0 to 255 bytes goes with plain
Ed448 too. `ed448_sign_ph(seed, digest, ctx = "")` / `ed448_verify_ph`
are Ed448ph, taking the 64-byte SHAKE256 digest from
`ed448_prehash(msg)`, as `ed25519_sign_ph` takes a SHA-512 digest.
Verification uses [4]SB = [4]R + [4]kA and rejects S ≥ L and
non-canonical encodings. In a native build (Apple M1, -O2) one X448 takes
about 460 µs, five times X25519, and an Ed448 signature or verification
about 1 ms, three times Ed25519.

Below the protocols, the points: `ec_generator(c)`, `ec_infinity(c)`,
`ec_add`, `ec_neg`, `ec_mul(c, k, p)` and `ec_mul_base(c, k)` (constant
time, for a scalar as the curve's limbs), `ec_affine(c, p) -> x, y, ok`
(false at infinity), and `ec_encode` / `ec_decode` with their `_compressed`
forms. `ec_scalar(c, bytes) -> k, ok` reads a private scalar (1 ≤ k < n)
and `ec_zero(c)` is a zero scalar of the curve's width. `Curve` and
`EcPoint` are values to pass around, not to look inside.

The edwards25519 group is public for protocols built on it (SPAKE2, which
gslib's krb5 PA-SPAKE uses): `ed_base()`, `ed_identity()`, `ed_add`,
`ed_neg`, `ed_mul(k, p)` and `ed_mul_base(k)` for a 32-byte little-endian
scalar (constant time), `ed_encode`, `ed_decode(s) -> p, ok` (RFC 8032
§5.1.3) and `ed_reduce(x)`, x mod L for up to 64 bytes. `EdPoint`,
`Ed25519Key` and `Ed25519PublicKey` are opaque. For X25519,
`x25519_base(scalar)` is a private scalar's public key.

### ML-KEM

`mlkem_keygen(k)` gives a 64-byte seed (the private key, as in Go's
crypto/mlkem) and the encapsulation key; k is 2, 3 or 4 for ML-KEM-512,
-768 or -1024. `mlkem_encaps(k, ek) -> secret, ct, ok` refuses a malformed
ek (wrong length, or a coefficient of q or more). `mlkem_decaps(k, seed,
ct) -> secret, ok` and `mlkem_decaps_dk(k, dk, ct)` decapsulate, from the
seed or from the expanded key, the second result of
`mlkem_key_from_seed(k, seed) -> dk, ek`. A
ciphertext that does not re-encrypt to itself yields the implicit
rejection key J(z ‖ c), selected with a mask. `mlkem_encaps_with` takes
the message, for tests. Every reduction mod q, including Compress's
division, is a multiply and a shift (the KyberSlash class of timing leaks
cannot occur).

`mlkem_ek_len(k)`, `mlkem_dk_len(k)` and `mlkem_ct_len(k)` give the sizes,
and `mlkem_ek_ok(k, ek)` checks an encapsulation key (FIPS 203 §7.2's length
and modulus checks).

### ML-DSA

The set is 44, 65 or 87. `mldsa_keygen(set)` gives a 32-byte seed (the
private key, as in Go's crypto/mldsa) and the public key;
`mldsa_public_key(set, seed)` recomputes it, and `mldsa_expand_key` gives
the FIPS 204 expanded private key for formats that carry it.
`mldsa_sign(set, seed, msg, ctx = "") -> sig, bool` is hedged (fresh
randomness mixed in) and `mldsa_sign_deterministic` is not; contexts run to
255 bytes, and a longer one is false with no signature.
`mldsa_verify(set, pk, msg, sig, ctx = "")` refuses wrong lengths and any
hint encoding but the canonical one. `mldsa_mu(pk, msg, ctx)`,
`mldsa_sign_mu` (and `mldsa_sign_mu_deterministic`) and `mldsa_verify_mu` work on a precomputed message
representative, as Go's `crypto.MLDSAMu` does. Products are Montgomery
reductions with masked corrections and Decompose is a multiply and shift,
so the secret side never divides or branches on secret values; the
rejection loop's restarts are public, as the standard allows.

`mldsa_pk_len(set)`, `mldsa_sk_len(set)` and `mldsa_sig_len(set)` give the
sizes; `mldsa_sign_with(set, seed, msg, ctx, rnd)` takes the randomness, for
tests.

### SLH-DSA

The set is one of `SLHDSA_SHA2_128S`, `SLHDSA_SHA2_128F`, ... up to
`SLHDSA_SHAKE_256F` (1 to 12, in the order of their OIDs, .20 to .31);
`slhdsa_name(set)` gives "SLH-DSA-SHA2-128s" and so on, and
`slhdsa_set_of_name` reads it back. `slhdsa_keygen(set)` gives the private
key (SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root, 4n bytes) and the public key
(PK.seed ‖ PK.root); `slhdsa_key_from_seed(set, seed)` makes them from the
3n-byte seed openssl and ACVP take, and `slhdsa_keygen_internal` from its
three parts. `slhdsa_public_key(set, sk)` is the key's tail, and
`slhdsa_check_key` recomputes PK.root (as costly as a key generation).
`slhdsa_sign(set, sk, msg, ctx = "") -> sig, bool` is hedged (n fresh random
bytes), `slhdsa_sign_deterministic` is not, and `slhdsa_sign_with` takes
the randomness; contexts run to 255 bytes, and a longer one is false with
no signature. `slhdsa_verify(set, pk, msg, sig,
ctx = "")` refuses wrong lengths. HashSLH-DSA is `slhdsa_hash_sign(set, sk,
msg, ph, ctx = "")` (and `_deterministic`, `_with`) and
`slhdsa_hash_verify`, with `ph` one of hmac's `HASH_*` numbers for SHA-224
to SHA-512, SHA-512/224, SHA-512/256 and SHA3-224 to SHA3-512, or
`SLHDSA_PH_SHAKE128` / `SLHDSA_PH_SHAKE256`. `slhdsa_sign_internal` and
`slhdsa_verify_internal` take the prepared message M', as ACVP's internal
interface does.

| Set | n | public key | signature | keygen | sign | verify |
|---|---|---|---|---|---|---|
| SHA2-128s | 16 | 32 | 7856 | 0.29 s | 2.3 s | 2 ms |
| SHA2-128f | 16 | 32 | 17088 | 4 ms | 0.10 s | 6 ms |
| SHA2-192s | 24 | 48 | 16224 | 0.47 s | 4.7 s | 4 ms |
| SHA2-192f | 24 | 48 | 35664 | 7 ms | 0.20 s | 11 ms |
| SHA2-256s | 32 | 64 | 29792 | 0.33 s | 4.3 s | 6 ms |
| SHA2-256f | 32 | 64 | 49856 | 20 ms | 0.44 s | 12 ms |
| SHAKE-128s | 16 | 32 | 7856 | 0.33 s | 2.5 s | 3 ms |
| SHAKE-128f | 16 | 32 | 17088 | 5 ms | 0.12 s | 7 ms |
| SHAKE-192s | 24 | 48 | 16224 | 0.54 s | 4.8 s | 4 ms |
| SHAKE-192f | 24 | 48 | 35664 | 8 ms | 0.21 s | 12 ms |
| SHAKE-256s | 32 | 64 | 29792 | 0.38 s | 4.5 s | 7 ms |
| SHAKE-256f | 32 | 64 | 49856 | 24 ms | 0.57 s | 14 ms |

(Under the JIT at -O2 on an Apple M-series machine; openssl is several
times faster.) The "s" sets are slow by design, so the module spends its
effort on the hashes: each tweakable hash is one compression, with SHA2's
PK.seed block hashed once per key and its midstate kept, SHAKE's inputs
absorbed a lane at a time, and Keccak-f and the SHA-256 and SHA-512
compressions in local variables (unrolled), three to ten times faster than
the general ones in `sha3`, `sha256` and `sha512`. Each XMSS and FORS tree
is built once per signature, giving its root, the authentication path and
the WOTS+ signature together. Secrets (SK.seed, SK.prf) only enter hashes;
the tree and leaf indices, FORS indices and WOTS+ digits that the code
branches on or indexes by are all in the signature.

The sets are `SLHDSA_SHA2_128S`, `_128F`, `_192S`, `_192F`, `_256S`,
`_256F` and `SLHDSA_SHAKE_128S` to `SLHDSA_SHAKE_256F` (1 to 12);
`slhdsa_set_ok(set)` checks one, and `slhdsa_n`, `slhdsa_pk_len`,
`slhdsa_sk_len`, `slhdsa_seed_len` and `slhdsa_sig_len` give its sizes.

### Finite-field Diffie-Hellman

`ffdh_prime(group)` is RFC 3526's MODP prime 14, 15 or 16 (2048, 3072,
4096 bits). `ffdh_keygen(p, xlen) -> x, y` makes a secret exponent of xlen
random bytes (at least 28) and y = 2^x mod p; `ffdh_shared(p, x, peer) ->
secret, ok` is peer^x mod p, false for a peer value outside [2, p − 2]
(`ffdh_value_ok(v, p)` checks one). `ffdh_modexp(base, x, p)` is base^x mod
p in time that depends on the lengths alone. SSH's diffie-hellman-group14
and -group16 key exchanges run on them.

### HPKE

Algorithms are named by their RFC 9180 and draft-ietf-hpke-pq ids
(`HPKE_DHKEM_X25519`, `HPKE_MLKEM768_X25519`, `HPKE_HKDF_SHA256`,
`HPKE_SHAKE256`, `HPKE_AES128GCM`, `HPKE_EXPORT_ONLY`, ...), the same set
as Go's crypto/hpke plus ML-KEM-512. `hpke_keygen(kem)` and
`hpke_derive_key_pair(kem, ikm)` give a private key in the KEM's own
serialization and the public key. `hpke_sender(kem, kdf, aead, pk, info,
psk = "", psk_id = "", sk_s = "") -> enc, ctx, ok` and `hpke_recipient(kem,
kdf, aead, sk, enc, info, psk, psk_id, pk_s)` set up a context; a PSK
selects the PSK modes and a sender key the authenticated ones (DHKEM
only; the SHAKE KDFs, as in Go, run in base mode only). Then
`hpke_seal(ctx, aad, pt)`, `hpke_open` (which leaves the sequence number
alone on failure) and `hpke_export(ctx, exporter_context, n) -> bytes, ok`
(false for n above HKDF's 255 * Nh, or 65535 for a SHAKE KDF). With a
SHAKE KDF, an info, PSK or PSK id of 64 KiB or more is refused, as its
length prefix is 16 bits.
`hpke_seal_once` and `hpke_open_once` are Go's single-shot `Seal` and
`Open`: the encapsulated key followed by the ciphertext.

The suites are RFC 9180's numbers: the modes `HPKE_MODE_BASE`,
`HPKE_MODE_PSK`, `HPKE_MODE_AUTH` and `HPKE_MODE_AUTH_PSK`; the KEMs
`HPKE_DHKEM_P256`, `HPKE_DHKEM_P384`, `HPKE_DHKEM_P521`, `HPKE_DHKEM_X25519`,
`HPKE_MLKEM512`, `HPKE_MLKEM768`, `HPKE_MLKEM1024` and the hybrids
`HPKE_MLKEM768_P256`, `HPKE_MLKEM1024_P384` and `HPKE_MLKEM768_X25519`; the
KDFs `HPKE_HKDF_SHA256`, `HPKE_HKDF_SHA384`, `HPKE_HKDF_SHA512`,
`HPKE_SHAKE128` and `HPKE_SHAKE256`; the AEADs `HPKE_AES128GCM`,
`HPKE_AES256GCM`, `HPKE_CHACHA20POLY1305` and `HPKE_EXPORT_ONLY`.
`hpke_kem_ok(kem)` says whether a KEM is one of them, `hpke_npk(kem)` gives
its public key's length, `hpke_public_key(kem, sk)` a private key's public
key, `hpke_empty_context()` an empty `HpkeContext`, and `hpke_sender_with`
takes the encapsulation's randomness, for tests.

### Hashes, HMAC, HKDF

Every hash comes one-shot or streaming, with an init, an update and a final
(SHA-224 updates with `sha256_update`, the SHA-512 family with
`sha512_update`, SHA-3 and SHAKE with `sha3_update`):
- `sha1`;
- `sha224` and `sha256`;
- `sha384`, `sha512`, `sha512_224` and `sha512_256`;
- `sha3(bits, data)`, and `shake(bits, data, n)` with `shake_read` to
  squeeze any amount;
- `cshake(bits, name, custom, data, n)` and `cshake_init`, as Go's
  `sha3.NewCSHAKE128/256`;
- `md5`;
- `blake2b(data, outlen = 64, key = "")` and `blake2s(data, outlen = 32,
  key = "")`, keyed when a key is given;
- `blake2xb(data, n, key = "")` and `blake2xs`, BLAKE2X as Go's
  `blake2b.NewXOF` and `blake2s.NewXOF`. The output length n is part of
  the hash. To stream, use `blake2xb_init(n, key)`, `blake2xb_update`,
  then `blake2xb_read(x, out) -> count` as often as needed. n = 0 means an
  unknown length, read up to 256 GiB (BLAKE2Xb) or 128 GiB (BLAKE2Xs).

The generic functions name a hash by an id: 128 (MD5), 160 (SHA-1), 224, 256, 384,
512, `HASH_SHA512_224`, `HASH_SHA512_256`, `HASH_SHA3_224` through
`HASH_SHA3_512`, and `HASH_BLAKE2B_256`, `_384`, `_512` and
`HASH_BLAKE2S_256` (Go's `crypto.BLAKE2b_256` and so on). They include
`hash_bits(id, data)`, HMAC, HKDF, PBKDF2, MGF1, RSA PSS and OAEP, and
ECDSA over a digest (`ecdsa_sign_digest`). RSA PKCS #1 v1.5 signatures
take MD5, SHA-1, SHA-2 and SHA-3 but not BLAKE2, which has no DigestInfo
(as in Go); verifying with an unsupported hash returns false. `hmac(id, key, msg)` and the `hmac_sha256/384/512` shortcuts cover HMAC. `hmac_prefix_ct(id, key,
prefix, data, len, min_len)` is HMAC-SHA-1 or -SHA-256 of prefix ‖
data[..len] in time that depends on neither len nor the bytes, only on the
public lengths, for TLS's CBC records (Lucky13), as OpenSSL's
`ssl3_cbc_digest_record`. It takes prefix and data up to
`HMAC_PREFIX_CT_MAX` (2^30 bytes) together, checked by
`hmac_prefix_ct_fits`, since it compares positions as 32-bit numbers.
`hkdf_extract`, `hkdf_expand` and `hkdf` cover HKDF. TLS 1.3's HKDF-Expand-Label is a
few lines on top of `hkdf_expand` and is not included.

SHA-1, SHA-256 and SHA-512 compress on the CPU's SHA instructions where
it has them: arm64's (its crypto extensions), and for SHA-1 and SHA-256
x86-64's SHA extensions (Intel from Goldmont and Ice Lake, AMD from Zen).
Where x86-64 has none for the hash (for SHA-512, always), a message of
eight blocks or more (four for SHA-512) goes through the `cpu` module's
AVX2 kernels, a batch at a time, the batch's message schedules in vector
lanes and then each block's rounds with BMI2's `rorx` and `andn`. On a
Core i7-8700 (clang 17) that made SHA-1 15% faster, SHA-256 13% and
SHA-512 27%.

Hash ids are the `HASH_*` constants: `HASH_MD5`, `HASH_SHA1`,
`HASH_SHA224`, `HASH_SHA256`, `HASH_SHA384` and `HASH_SHA512` (their bit
counts), `HASH_SHA512_224`, `HASH_SHA512_256`, `HASH_SHA3_224` to
`HASH_SHA3_512`, `HASH_BLAKE2B_256`, `HASH_BLAKE2B_384`, `HASH_BLAKE2B_512`
and `HASH_BLAKE2S_256`. `hash_len(id)` and `hash_block(id)` give a hash's
digest and block lengths and abort for an id that names none; `hash_ok(id)`
checks one that comes from outside first.

Every hash streams with a state of its own type: `Sha256` (`sha256_init`,
`sha224_init`, `sha256_update`, `sha256_final`, `sha224_final`), `Sha512`
(`sha512_init`, `sha384_init`, `sha512_256_init`, `sha512_224_init`,
`sha512_update` and a final for each), `Sha1`, `Md5`, `Ripemd160`
(`ripemd160_init`, `_update`, `_final`), `Keccak` (`sha3_init(bits)`,
`shake_init(bits)`, `sha3_update`, `sha3_final`), `Blake2b`, `Blake2s`
(`blake2b_init`, `blake2s_init`, their `_update` and `_final`), `Blake2xb`
and `Blake2xs` (`blake2xs_init`, `_update`, `_read`). A final takes the
context its own init made: `sha224_init` then `sha256_final` aborts.
`kdf_update(s, data)` and `kdf_final(s, bits, out)` absorb and finish any
of them, for code generic over the hash. `hmac_sha256`, `hmac_sha384` and
`hmac_sha512` return fixed arrays, and `mgf1(id, out, seed)` XORs MGF1's
output into out (RFC 8017 §B.2.1).

### Go's x/crypto extras

- `md4(data)`, `ripemd160(data)`, each also streaming (`_init`,
  `_update`, `_final`).
- `salsa20_xor(key, nonce, data)`: Salsa20 for an 8-byte nonce, XSalsa20
  for a 24-byte one, in place; `hsalsa20(key, input16)`.
- NaCl: `secretbox_seal(msg, nonce, key)` (tag first, as NaCl) and
  `secretbox_open` (false, not an abort, for a key or nonce of the wrong
  length, as `box_open` for keys); `box_keygen() -> sk, pk`, `box_precompute`, `box_seal(msg, nonce,
  peer_pk, sk)`, `box_open`, `box_seal_anonymous(msg, pk)` and
  `box_open_anonymous(sealed, pk, sk)`; `nacl_sign(msg, sk64)` and
  `nacl_sign_open`; `nacl_auth(msg, key)` and `nacl_auth_verify`.
- `bcrypt_hash(password, cost = 10) -> hash, ok` ("$2a$", false past 72
  bytes or for a cost above 31), `bcrypt_verify(hash, password)` (in
  constant time; $2b$ and $2y$ too; false for a password past 72 bytes,
  whose tail bcrypt would never read) and `bcrypt_cost(hash)`;
  `bcrypt_pbkdf(password, salt, rounds, key_len) -> key, ok` (false for
  an empty password or salt, rounds below 1 or a key over 1024 bytes).
- `blowfish_init(key)`, `cast5_init(key16)`, `twofish_init(key)`,
  `tea_init(key, rounds = 64)`, `xtea_init(key)`, `rc2_init(key,
  t1)` (RFC 2268's effective key bits), each with `_encrypt_block` / `_decrypt_block` and
  usable with every mode.
- `xts_encrypt(k1, k2, sector, data)` and `xts_decrypt`, whole 16-byte
  blocks, as Go's x/crypto/xts.

Each cipher's key schedule is a type of its own (`Blowfish`, `Cast5`,
`Des`, `Des3`, `Tea`, `Xtea`, `Twofish`, `Rc2`, `Camellia`, and `Rc4`'s
state), made by its `_init`; `cipher_block_len(k)`, `cipher_encrypt(k,
block)` and `cipher_decrypt(k, block)` take any of them, which is how
`bignum.modes` and `bignum.cmac` run them, and `cfb_crypt(k, iv, data,
decrypt)` runs CFB either way. NaCl's `SECRETBOX_OVERHEAD` (16) is what
sealing adds, and `box_seal_anonymous_with` takes the ephemeral key, for
tests.

### Password hashing and key derivation

| Function | Parameters |
|---|---|
| `argon2id_key(password, salt, t, m, p, len)` | Go's `argon2.IDKey`: t passes over m KiB with p lanes. The one to use for passwords. |
| `argon2i_key(...)` | Go's `argon2.Key` (Argon2i) |
| `argon2(kind, password, salt, secret, ad, t, m, p, len)` | `ARGON2D`, `ARGON2I` or `ARGON2ID`, with the optional secret key and associated data |
| `scrypt(password, salt, n, r, p, len) -> key, bool` | as `scrypt.Key`; false for bad parameters (n above 2^32 among them) |
| `pbkdf2(hash, password, salt, iter, len)` | over HMAC with any hash id, as `crypto/pbkdf2` |

The lanes of Argon2 are filled one after another, which gives the same
output as running them in parallel. Argon2i, and Argon2id in the first
half of its first pass, read memory at positions that do not depend on
the password. Argon2d, Argon2id after that, and scrypt read at
password-dependent positions, as their designs intend.

bcrypt's cost runs from `BCRYPT_MIN_COST` (4) to `BCRYPT_MAX_COST` (31),
`BCRYPT_DEFAULT_COST` (10) by default; `bcrypt_hash_with(password, cost,
salt)` takes the salt, for tests.

### Into the caller's buffers

Where a function returns a growable `u8[>..]`, an `_into` form writes the
same bytes into a slice the caller owns (a ring buffer, a fixed array) and
returns false, writing nothing, for a slice of the wrong length or an
input the original refuses (where the original aborts on a bad key, the
`_into` form returns false instead): `ec_public_key_into(c, sk, out)`,
`ecdh_shared_into(c, sk, peer, out)`, `ecdsa_sign_into(c, sk, msg, out)`,
`ecdsa_sign_digest_into`, `ecdsa_sig_from_der_into(c, der, out)`,
`ecdsa_sig_to_der_into(raw, out) -> length` (−1 if out is too short;
raw.len + 9 bytes always suffice), `sha3_into(bits, data, out)`,
`mlkem_key_from_seed_into(k, seed, dk, ek)`, `mlkem_encaps_with_into(k,
ek, m, key, ct)` and `mlkem_decaps_dk_into(k, dk, ct, key)`, alongside
`hkdf_extract_into` and `hkdf_expand_into`. The working values inside
ECDSA's nonce derivation and ML-KEM still live in growable arrays; the
ML-KEM forms copy out and wipe their own copies of the secrets.

### The CPU's instructions: the `cpu` module

`cpu.goose`, `src/cpu.h` and `src/cpu.c` give this package the CPU
instructions goose leaves to packages (goose #576 and #577 offered them
to its std, which keeps them out so that programs without crypto do not
compile them): the AES rounds (`cpu::aes_enc` and kin), the carry-less
multiply (`cpu::clmul`), the SHA compression functions
(`cpu::sha256_blocks` and kin) and 64-bit limb arithmetic
(`cpu::mul_wide`, `add_carry`, `sub_borrow`), with `cpu::hardware_aes()`
and the others saying which the CPU has. They are C in a `c_headers`
header that compiles into each program, so that each call inlines into
the loop that makes it and each kernel below compiles with its callers in
sight. `src/cpu.c`, a `c_sources` file, is the same compiled natively for
`goose run`, whose TinyCC sees none of the header, so that the JIT runs
on the instructions too. Where the compiler or the CPU lacks an
instruction, the same function is portable, constant-time C. x86-64 asks CPUID once.
arm64 compilers that target the crypto extensions (Apple's default) use
them outright; on Linux, whose default target lacks them, the C asks
`getauxval` and reaches them through inline assembly.

Its second half is whole algorithms in C, where single calls from Goose
cannot keep the CPU's units busy:

- `cpu::gcm_blocks`: AES-GCM's bulk in one pass, the AES rounds of six
  counter blocks (eight on arm64) interleaved with the carry-less products
  that hash as many ciphertext blocks, so that the AES unit and the
  multiplier work at once; on x86-64, GHASH in POLYVAL's domain (RFC
  8452), one reduction a pass. `aes_gcm_encrypt` and `aes_gcm_decrypt` use it,
  and a bad tag still leaves the data zeroed.
- `cpu::chacha20_blocks` and `cpu::chacha20_poly1305`: see
  ChaCha20-Poly1305 above.
- `cpu::sha1_blocks_avx2`, `sha256_blocks_avx2` and `sha512_blocks_avx2`:
  see Hashes above.
- `cpu::aes_ctr_mode`, `aes_cbc_encrypt_mode`, `aes_cbc_decrypt_mode`,
  `aes_cfb_mode`, `aes_ofb_mode` and `aes_xts_mode`: the AES modes whole,
  partial last blocks included, eight blocks a pass where the mode allows
  (CTR, CBC and CFB decryption, XTS). The chains keep only the rounds on
  their critical path: x86 folds the next block's input into AESENCLAST's
  key, arm64 the last key into the next block's first AESE. The modes take
  them where their own loops cannot inline the rounds (`cpu::aes_modes()`):
  under `goose run`, where a round would be a call into the package's
  library, and on arm64 Linux's run-time path, where the compiler cannot
  fold a key into the next round through the assembly. Elsewhere the modes
  keep their own loops, which are as fast. Under `goose run` on an Apple
  M1, AES-128-CTR runs at 9.9 GB/s, against 60 MB/s round by round.

`test/hw_paths.goose` checks each against the Goose code on the same
inputs, forged tags included, and `test/aes_mode_kernels.goose` calls the
mode kernels directly, whether or not the modes take them, with counters
that wrap.

### Speed

Side by side with OpenSSL 4.1.0 on an Apple M1: the Goose figures from a
native build (clang -O2), openssl's from `openssl speed -evp` over 16 KiB
buffers, PBKDF2 and scrypt through Python's hashlib (which calls the same
OpenSSL), and Argon2id through `openssl kdf` less its start-up time. The
last column is Goose / OpenSSL: above 1 is faster. `python3
scripts/speed_vs_openssl.py [prefix]` rebuilds `examples/bignum/speed.goose`
and prints this table afresh.

| Operation | Goose | OpenSSL 4.1.0 | Goose / OpenSSL |
|---|---:|---:|---:|
| md5 | 662.2 MB/s | 677.1 MB/s | 0.98 |
| sha1 | 2,194.5 MB/s | 2,294.3 MB/s | 0.96 |
| sha256 | 2,107.4 MB/s | 2,343.1 MB/s | 0.90 |
| sha512 | 1,388.2 MB/s | 1,374.3 MB/s | 1.01 |
| sha3-256 | 597.0 MB/s | 856.6 MB/s | 0.70 |
| blake2b512 | 994.1 MB/s | 710.5 MB/s | 1.40 |
| blake2s256 | 596.9 MB/s | 408.0 MB/s | 1.46 |
| hmac-sha256 | 2,075.5 MB/s | 2,353.6 MB/s | 0.88 |
| aes-128-gcm | 6,395.4 MB/s | 7,634.1 MB/s | 0.84 |
| aes-256-gcm | 5,537.3 MB/s | 6,464.5 MB/s | 0.86 |
| chacha20-poly1305 | 1,316.7 MB/s | 1,556.1 MB/s | 0.85 |
| chacha20 | 1,348.0 MB/s | 2,263.8 MB/s | 0.60 |
| aes-128-ctr | 10,245.6 MB/s | 12,427.0 MB/s | 0.82 |
| aes-256-ctr | 8,717.5 MB/s | 9,128.7 MB/s | 0.95 |
| aes-128-cbc | 1,500.0 MB/s | 1,538.7 MB/s | 0.97 |
| aes-256-cbc | 1,009.3 MB/s | 1,092.2 MB/s | 0.92 |
| aes-128-cfb | 1,596.2 MB/s | 1,063.3 MB/s | 1.50 |
| aes-128-ofb | 1,529.7 MB/s | 1,117.7 MB/s | 1.37 |
| des-cbc | 9.4 MB/s | 84.9 MB/s | 0.11 |
| des-ede3-cbc | 3.1 MB/s | 32.2 MB/s | 0.10 |
| rc4 | 1,013.0 MB/s | 1,240.2 MB/s | 0.82 |
| x25519 | 32,388 op/s | 29,243 op/s | 1.11 |
| ed25519-sign | 86,681 op/s | 32,309 op/s | 2.68 |
| ed25519-sign-seed | 44,694 op/s | - | - |
| ed25519-verify | 29,841 op/s | 11,504 op/s | 2.59 |
| ed25519-verify-key | 39,794 op/s | - | - |
| ecdh-p224 | 12,642 op/s | 20,678 op/s | 0.61 |
| ecdsa-p224-sign | 21,636 op/s | 29,091 op/s | 0.74 |
| ecdsa-p224-verify | 10,729 op/s | 13,154 op/s | 0.82 |
| ecdh-p256 | 15,948 op/s | 24,087 op/s | 0.66 |
| ecdsa-p256-sign | 36,592 op/s | 56,847 op/s | 0.64 |
| ecdsa-p256-verify | 13,751 op/s | 18,384 op/s | 0.75 |
| ecdh-p384 | 4,418 op/s | 4,639 op/s | 0.95 |
| ecdsa-p384-sign | 7,832 op/s | 6,892 op/s | 1.14 |
| ecdsa-p384-verify | 3,958 op/s | 3,196 op/s | 1.24 |
| ecdh-p521 | 2,296 op/s | 4,522 op/s | 0.51 |
| ecdsa-p521-sign | 3,652 op/s | 4,608 op/s | 0.79 |
| ecdsa-p521-verify | 1,920 op/s | 2,554 op/s | 0.75 |
| rsa2048-sign | 881 op/s | 1,794 op/s | 0.49 |
| rsa2048-verify | 33,911 op/s | 69,176 op/s | 0.49 |
| rsa3072-sign | 318 op/s | 612 op/s | 0.52 |
| rsa3072-verify | 15,283 op/s | 32,667 op/s | 0.47 |
| rsa4096-sign | 142 op/s | 278 op/s | 0.51 |
| rsa4096-verify | 8,658 op/s | 18,911 op/s | 0.46 |
| mlkem512-keygen | 105,109 op/s | 44,726 op/s | 2.35 |
| mlkem512-encaps | 87,904 op/s | 61,117 op/s | 1.44 |
| mlkem512-decaps | 74,407 op/s | 38,579 op/s | 1.93 |
| mlkem768-keygen | 65,821 op/s | 28,044 op/s | 2.35 |
| mlkem768-encaps | 53,913 op/s | 37,842 op/s | 1.42 |
| mlkem768-decaps | 47,221 op/s | 26,897 op/s | 1.76 |
| mlkem1024-keygen | 41,819 op/s | 18,265 op/s | 2.29 |
| mlkem1024-encaps | 36,766 op/s | 30,625 op/s | 1.20 |
| mlkem1024-decaps | 31,924 op/s | 20,138 op/s | 1.59 |
| pbkdf2-sha256-100k | 136 op/s | 83 op/s | 1.63 |
| scrypt-n15-r8 | 16.4 op/s | 14.1 op/s | 1.17 |
| argon2id-t1-64m-p4 | 30.1 op/s | 23.2 op/s | 1.30 |

Both sides run on the CPU's AES, PMULL and SHA-1/SHA-2 instructions and
multiply 64-bit limbs into 128-bit products, the Goose code through the
`cpu` module, so SHA-1, SHA-2 and AES-CBC run at the instructions' speed
on both (0.88 to 1.01). What OpenSSL keeps is code written for the one
case: hand-scheduled assembly for AES-GCM, AES-CTR and ChaCha20-Poly1305
(0.82 to 0.95), ChaCha20 alone (0.60; OpenSSL runs blocks in the integer
registers alongside its NEON ones), RSA (0.5) and SHA-3 (0.70), and for
P-224, P-256 and P-521 (0.51 to 0.82) code for each curve alone. DES and
triple DES (0.1) look nothing up in memory here, where OpenSSL's S-boxes
are tables indexed by the data. Ed25519, X25519, ML-KEM, P-384's
signatures, BLAKE2, AES-CFB and OFB, PBKDF2, scrypt and Argon2 are ahead
here. RSA-2048 key generation takes
about 0.07 s on average (ten runs, in constant time).

Against Rust, on the same machine: `python3 scripts/speed_vs_rust.py
[prefix]` builds `tools/rustbench`, the same operations on the same inputs
with the RustCrypto crates (dalek for X25519 and Ed25519; Rust 1.100.0,
release, LTO), twice, and `tools/rustfast`, the same with ring 0.17.14
and aws-lc-rs 1.19.0, Rust's libraries on BoringSSL's and AWS-LC's
assembly. The first RustCrypto build has the CPU's crypto instructions
and SIMD turned off (`aes_force_soft` and the like): compiled code
alone, as in Goose's own fallbacks. The second has them on. On Apple
silicon these crate versions use AES, PMULL, NEON and the SHA-2
instructions only when asked (`--cfg aes_armv8` and the like; the script
asks), so a plain `cargo build` gets about the software column there; on
x86 they find AES-NI, CLMUL and SHA-NI at run time. "Fastest Rust" is
the best of the second build, ring and aws-lc-rs, and "by" says which.

| Operation | Goose | RustCrypto, software (Rust 1.100.0) | Fastest Rust | by | Goose / software | Goose / fastest |
|---|---:|---:|---:|---|---:|---:|
| md5 | 667.5 MB/s | 630.7 MB/s | 611.7 MB/s | RustCrypto | 1.06 | 1.09 |
| sha1 | 2,204.3 MB/s | 953.1 MB/s | 2,311.3 MB/s | aws-lc-rs | 2.31 | 0.95 |
| sha256 | 2,115.1 MB/s | 341.3 MB/s | 2,360.1 MB/s | aws-lc-rs | 6.20 | 0.90 |
| sha512 | 1,390.0 MB/s | 543.6 MB/s | 1,385.8 MB/s | RustCrypto | 2.56 | 1.00 |
| sha3-256 | 602.2 MB/s | 592.0 MB/s | 792.7 MB/s | aws-lc-rs | 1.02 | 0.76 |
| blake2b512 | 998.4 MB/s | 1,028.3 MB/s | 1,027.5 MB/s | RustCrypto | 0.97 | 0.97 |
| blake2s256 | 596.8 MB/s | 587.5 MB/s | 587.7 MB/s | RustCrypto | 1.02 | 1.02 |
| hmac-sha256 | 2,077.0 MB/s | 336.9 MB/s | 2,320.6 MB/s | ring | 6.16 | 0.90 |
| aes-128-gcm | 6,454.3 MB/s | 167.8 MB/s | 8,126.7 MB/s | aws-lc-rs | 38.46 | 0.79 |
| aes-256-gcm | 5,543.4 MB/s | 134.2 MB/s | 6,776.0 MB/s | aws-lc-rs | 41.30 | 0.82 |
| chacha20-poly1305 | 1,306.4 MB/s | 455.6 MB/s | 1,538.9 MB/s | ring | 2.87 | 0.85 |
| chacha20 | 1,347.2 MB/s | 651.6 MB/s | 1,213.9 MB/s | RustCrypto | 2.07 | 1.11 |
| aes-128-ctr | 10,214.1 MB/s | 232.6 MB/s | 11,368.1 MB/s | aws-lc-rs | 43.92 | 0.90 |
| aes-256-ctr | 8,675.7 MB/s | 172.8 MB/s | 8,106.3 MB/s | aws-lc-rs | 50.19 | 1.07 |
| aes-128-cbc | 1,501.5 MB/s | 57.9 MB/s | 1,531.5 MB/s | aws-lc-rs | 25.93 | 0.98 |
| aes-256-cbc | 1,067.3 MB/s | 42.8 MB/s | 1,087.1 MB/s | aws-lc-rs | 24.91 | 0.98 |
| aes-128-cfb | 1,622.0 MB/s | 57.9 MB/s | 1,453.4 MB/s | RustCrypto | 28.04 | 1.12 |
| aes-128-ofb | 1,540.8 MB/s | 57.8 MB/s | 1,372.1 MB/s | RustCrypto | 26.64 | 1.12 |
| des-cbc | 9.5 MB/s | 28.0 MB/s | 28.0 MB/s | RustCrypto | 0.34 | 0.34 |
| des-ede3-cbc | 3.2 MB/s | 9.6 MB/s | 9.6 MB/s | RustCrypto | 0.33 | 0.33 |
| rc4 | 1,021.7 MB/s | 1,020.9 MB/s | 1,020.5 MB/s | RustCrypto | 1.00 | 1.00 |
| x25519 | 32,609 op/s | 25,560 op/s | 51,646 op/s | aws-lc-rs | 1.28 | 0.63 |
| ed25519-sign | 87,750 op/s | 76,026 op/s | 153,171 op/s | aws-lc-rs | 1.15 | 0.57 |
| ed25519-sign-seed | 44,667 op/s | - | - |  | - | - |
| ed25519-verify | 33,516 op/s | 31,470 op/s | 34,808 op/s | aws-lc-rs | 1.06 | 0.96 |
| ed25519-verify-key | 40,031 op/s | - | - |  | - | - |
| ecdh-p224 | 12,655 op/s | 7,206 op/s | 7,206 op/s | RustCrypto | 1.76 | 1.76 |
| ecdsa-p224-sign | 21,473 op/s | 6,355 op/s | 6,569 op/s | RustCrypto | 3.38 | 3.27 |
| ecdsa-p224-verify | 11,347 op/s | 3,528 op/s | 3,531 op/s | RustCrypto | 3.22 | 3.21 |
| ecdh-p256 | 16,009 op/s | 9,257 op/s | 28,341 op/s | aws-lc-rs | 1.73 | 0.56 |
| ecdsa-p256-sign | 36,536 op/s | 7,570 op/s | 58,466 op/s | aws-lc-rs | 4.83 | 0.62 |
| ecdsa-p256-verify | 13,742 op/s | 4,694 op/s | 22,011 op/s | aws-lc-rs | 2.93 | 0.62 |
| ecdh-p384 | 4,402 op/s | 2,470 op/s | 8,076 op/s | aws-lc-rs | 1.78 | 0.55 |
| ecdsa-p384-sign | 7,864 op/s | 2,243 op/s | 13,818 op/s | aws-lc-rs | 3.51 | 0.57 |
| ecdsa-p384-verify | 3,967 op/s | 1,233 op/s | 5,845 op/s | aws-lc-rs | 3.22 | 0.68 |
| ecdh-p521 | 2,302 op/s | 2,111 op/s | 5,447 op/s | aws-lc-rs | 1.09 | 0.42 |
| ecdsa-p521-sign | 3,682 op/s | 1,494 op/s | 7,230 op/s | aws-lc-rs | 2.46 | 0.51 |
| ecdsa-p521-verify | 1,921 op/s | 994 op/s | 3,478 op/s | aws-lc-rs | 1.93 | 0.55 |
| rsa2048-sign | 897 op/s | 701 op/s | 2,011 op/s | aws-lc-rs | 1.28 | 0.45 |
| rsa2048-verify | 33,907 op/s | 7,022 op/s | 63,789 op/s | aws-lc-rs | 4.83 | 0.53 |
| rsa3072-sign | 321 op/s | 252 op/s | 635 op/s | ring | 1.28 | 0.51 |
| rsa3072-verify | 15,291 op/s | 3,356 op/s | 31,609 op/s | aws-lc-rs | 4.56 | 0.48 |
| rsa4096-sign | 144 op/s | 115 op/s | 297 op/s | aws-lc-rs | 1.25 | 0.48 |
| rsa4096-verify | 8,690 op/s | 1,925 op/s | 18,633 op/s | aws-lc-rs | 4.52 | 0.47 |
| mlkem512-keygen | 109,263 op/s | 61,667 op/s | 156,602 op/s | aws-lc-rs | 1.77 | 0.70 |
| mlkem512-encaps | 87,895 op/s | 57,535 op/s | 135,862 op/s | aws-lc-rs | 1.53 | 0.65 |
| mlkem512-decaps | 75,044 op/s | 44,489 op/s | 151,533 op/s | aws-lc-rs | 1.69 | 0.50 |
| mlkem768-keygen | 66,085 op/s | 36,132 op/s | 106,327 op/s | aws-lc-rs | 1.83 | 0.62 |
| mlkem768-encaps | 55,127 op/s | 34,772 op/s | 95,660 op/s | aws-lc-rs | 1.59 | 0.58 |
| mlkem768-decaps | 45,285 op/s | 27,738 op/s | 97,936 op/s | aws-lc-rs | 1.63 | 0.46 |
| mlkem1024-keygen | 41,437 op/s | 23,631 op/s | 78,718 op/s | aws-lc-rs | 1.75 | 0.53 |
| mlkem1024-encaps | 36,754 op/s | 23,185 op/s | 70,351 op/s | aws-lc-rs | 1.59 | 0.52 |
| mlkem1024-decaps | 31,955 op/s | 19,026 op/s | 66,606 op/s | aws-lc-rs | 1.68 | 0.48 |
| pbkdf2-sha256-100k | 133 op/s | 26 op/s | 133 op/s | RustCrypto | 5.15 | 1.00 |
| scrypt-n15-r8 | 16.3 op/s | 16.4 op/s | 16.2 op/s | RustCrypto | 1.00 | 1.01 |
| argon2id-t1-64m-p4 | 30.2 op/s | 32.9 op/s | 32.9 op/s | RustCrypto | 0.92 | 0.92 |

The software column shows roughly what the instructions are worth: 25 to
50 times for AES and its modes, 6 for SHA-256, 2 to 3 for ChaCha20 and its
AEAD. Where neither side has any, Goose is level with RustCrypto's
compiled code or ahead, but for DES (0.33) and Argon2 (0.92): 1.1 to 4.8
for the curves, 1.3 for RSA signing and 4.5 to 4.8 for its verification,
1.5 to 1.8 for ML-KEM. The fastest Rust is mostly aws-lc-rs,
and against it the picture is OpenSSL's: level on SHA-1, SHA-2 and
AES-CBC, 0.9 to 1.1 on AES-CTR, 0.8 on AES-GCM and ChaCha20-Poly1305,
about 0.5 on RSA, and 0.4 to 0.7 on the NIST curves, X25519, Ed25519
signing and ML-KEM, which AWS-LC runs on assembly. Ed25519 verification is
level, and P-224, which only RustCrypto has, is 1.8 to 3.3. The `rsa`
crate's private-key operation is blinded but not constant-time
(RUSTSEC-2023-0071); the one here is both.

Against Rust: BigInt. `python3 scripts/bigint_vs_rust.py [prefix]` runs
`examples/bignum/bigint_speed.goose` and `tools/rustbigbench` on the same numbers:
num-bigint 0.4.8 for the general integers, crypto-bigint 0.5.5 for the
constant-time Montgomery exponentiation (`mont-modexp`, against its
`DynResidue::pow`). A name's number is the operands' size in bits;
`divmod` divides twice that by it, and `modpow` raises a number below the
modulus to an exponent as long as it.

| Operation | Goose | Rust (num-bigint / crypto-bigint) | Goose / Rust |
|---|---:|---:|---:|
| add-256 | 30,676,810 op/s | 13,389,110 op/s | 2.29 |
| sub-256 | 31,255,150 op/s | 26,143,408 op/s | 1.20 |
| mul-256 | 19,683,486 op/s | 16,447,725 op/s | 1.20 |
| sqr-256 | 20,395,596 op/s | 16,520,404 op/s | 1.23 |
| shl-256 | 28,136,830 op/s | 14,224,013 op/s | 1.98 |
| shr-256 | 27,855,098 op/s | 17,223,544 op/s | 1.62 |
| divmod-256 | 10,168,974 op/s | 5,641,031 op/s | 1.80 |
| add-1024 | 27,906,736 op/s | 11,582,331 op/s | 2.41 |
| sub-1024 | 28,785,948 op/s | 21,659,994 op/s | 1.33 |
| mul-1024 | 5,164,966 op/s | 3,569,375 op/s | 1.45 |
| sqr-1024 | 7,108,820 op/s | 3,475,785 op/s | 2.05 |
| shl-1024 | 25,953,776 op/s | 13,919,146 op/s | 1.86 |
| shr-1024 | 25,610,320 op/s | 16,991,295 op/s | 1.51 |
| divmod-1024 | 2,267,790 op/s | 1,208,548 op/s | 1.88 |
| add-4096 | 19,047,638 op/s | 5,676,617 op/s | 3.36 |
| sub-4096 | 19,156,300 op/s | 10,724,610 op/s | 1.79 |
| mul-4096 | 484,750 op/s | 311,594 op/s | 1.56 |
| sqr-4096 | 707,204 op/s | 312,628 op/s | 2.26 |
| shl-4096 | 19,378,592 op/s | 8,140,189 op/s | 2.38 |
| shr-4096 | 20,270,670 op/s | 14,672,986 op/s | 1.38 |
| divmod-4096 | 240,263 op/s | 128,284 op/s | 1.87 |
| add-16384 | 5,064,602 op/s | 2,153,088 op/s | 2.35 |
| sub-16384 | 5,046,094 op/s | 4,159,589 op/s | 1.21 |
| mul-16384 | 49,765 op/s | 30,517 op/s | 1.63 |
| sqr-16384 | 71,460 op/s | 30,072 op/s | 2.38 |
| shl-16384 | 9,944,784 op/s | 5,299,412 op/s | 1.88 |
| shr-16384 | 10,785,904 op/s | 7,086,025 op/s | 1.52 |
| divmod-16384 | 17,739 op/s | 13,672 op/s | 1.30 |
| add-65536 | 1,408,250 op/s | 591,615 op/s | 2.38 |
| sub-65536 | 1,409,678 op/s | 1,196,725 op/s | 1.18 |
| mul-65536 | 5,323 op/s | 3,799 op/s | 1.40 |
| sqr-65536 | 7,658 op/s | 3,785 op/s | 2.02 |
| shl-65536 | 3,423,116 op/s | 1,936,519 op/s | 1.77 |
| shr-65536 | 3,662,706 op/s | 2,620,549 op/s | 1.40 |
| modpow-1024 | 3,063 op/s | 1,956 op/s | 1.57 |
| gcd-1024 | 95,824 op/s | 65,295 op/s | 1.47 |
| modinv-1024 | 150,598 op/s | 21,853 op/s | 6.89 |
| modpow-2048 | 420 op/s | 277 op/s | 1.52 |
| mont-modexp-2048 | 318 op/s | 247 op/s | 1.29 |
| modpow-4096 | 56.5 op/s | 36.8 op/s | 1.54 |
| mont-modexp-4096 | 42.3 op/s | 29.6 op/s | 1.43 |
| gcd-4096 | 4,448 op/s | 8,440 op/s | 0.53 |
| modinv-4096 | 11,667 op/s | 1,128 op/s | 10.34 |
| to_str-4096 | 84,065 op/s | 82,897 op/s | 1.01 |
| parse-4096 | 95,334 op/s | 339,123 op/s | 0.28 |
| to_str-65536 | 1,517 op/s | 1,386 op/s | 1.09 |
| parse-65536 | 2,587 op/s | 2,588 op/s | 1.00 |

Products, squares and divisions run on 64-bit words with 128-bit
products, as num-bigint's do, and are ahead of it: 1.2 to 1.6 for
multiplication, 1.2 to 2.4 for squaring (each cross product once), 1.3
to 1.9 for division, about 1.5 for `modpow`; `mont_modexp`, constant
time, is 1.3 to 1.4 of crypto-bigint's. Addition, subtraction and shifts,
on limb pairs read as words, are 1.2 to 3.4, and `modinv`, Lehmer's form
of Euclid, 7 to 10. Two are behind: `gcd` at 4096 bits (0.53), Euclid's
algorithm with a division a step against num-bigint's binary one, and
`parse` of a 4096-bit number (0.28), as text below 1,600 digits converts
chunk by chunk, in quadratic time.

### Caveats

- A C compiler can turn mask arithmetic back into branches, so check the
  assembly of anything that matters; `scripts/ct_timing.py` measures the
  code as built.
- The curve code is generic over the prime except for P-521's
  reduction. On the same machine OpenSSL's ECDH (specialized, with
  assembly) is 9.5 times faster on P-256 and 5.7 times on P-384.
- Compressed points are read on every curve but P-224 (P-224's
  square root would need Tonelli-Shanks). TLS 1.3 sends only uncompressed
  points; krb5's SPAKE sends compressed ones.
- Wiping is what `ct_zeroize` and `ct_scrub_stack` cover (above), and
  only where they are called: the library wipes its key schedules, HMAC
  pads and TLS secrets, but does not scrub the stack after its operations.
  Not covered: registers; the caller's own frame; values of variable size
  on Goose's data stacks (a `u8[>..]` result, the temporaries of ECDSA's
  nonce derivation, RSA and ML-KEM), which leaving scope does not erase;
  and `BigInt` values (public by the rule above), which are never wiped.
- This code has not been audited.

## Tests

```bash
python3 scripts/run_tests.py            # every test at -O0, -O2 and --debug, plus examples/bignum
python3 scripts/run_tests.py --native   # also built with the C compiler
python3 scripts/ct_audit.py             # BigInt only on public values (run_tests.py runs it)
python3 scripts/ct_timing.py [scale]    # timing tests of the constant-time code (about 10 s)
python3 scripts/wycheproof.py [file ...]   # Wycheproof's vectors (../wycheproof.git), about 20 minutes
python3 scripts/dudect.py [--seconds S]    # dudect's own harness on the constant-time code (x86, ../dudect.git)
python3 scripts/gen_vectors.py          # regenerate test/vectors from Python's integers
scripts/gen_rsa8192.sh                  # regenerate test/vectors/rsa8192.txt with openssl
python3 scripts/brainpool_vectors.py    # regenerate test/vectors/brainpool.txt (a venv with ecdsa and cryptography checks more)
python3 scripts/ed448_vectors.py        # regenerate test/vectors/x448.txt and ed448.txt, checked with openssl
tools/govectors.sh -check test/vectors/xcrypto.txt   # xcrypto.txt against Go's x/crypto (needs Go)
tools/govectors.sh > test/vectors/xcrypto.txt   # regenerate it
```

- `bigint_vectors`: about 7,900 differential checks against Python ints,
  covering every operation. Operands include negatives, limb-boundary values
  and sizes across the Karatsuba threshold, plus divisions built to force
  Algorithm D's correction steps.
- `bigint_api`: conversion limits, in-place forms (aliased too), parse
  errors, bytes and identities.
- `ct_ops`: the constant-time helpers against `BigInt`, `ct_mod_small`,
  `ct_div_exact` and the masked forms among them.
- `timing/ct_timing` (`scripts/ct_timing.py`, not in run_tests.py): dudect's
  method (Reparaz, Balasch and Verbauwhede, 2017). Each operation runs on
  one fixed input and on random ones, interleaved at random, and Welch's
  t-test compares their times, whole and cut at percentiles; |t| above 10
  is a leak. It covers `mont_modexp` (exponent 0 against random),
  `ct_mod_inv`, `ct_mod_small`, the RSA private operation, RSA key loading,
  X25519, ECDSA on P-256, Ed25519 signing, Camellia (one block or random
  under a key; one key or random through the key schedule) and CMAC over
  Camellia (one key or random). BigInt's `modpow` runs as a
  control and must be caught (it is, at |t| near 500; the others stay
  below 2).
- `wycheproof/wycheproof` (`scripts/wycheproof.py`, not in run_tests.py):
  Wycheproof's vectors, converted from its JSON, for every family this
  package has an API for: AES-GCM, ChaCha20- and XChaCha20-Poly1305,
  AES- and Camellia-CBC with PKCS #7, AES- and Camellia-CMAC, AES-XTS, HMAC, HKDF and PBKDF2 over SHA-1, SHA-2
  and SHA-3, ECDH and ECDSA (DER and P1363) on P-224 to P-521, secp256k1 and
  brainpoolP256r1, P384r1 and P512r1 (their ECDH public keys as
  SubjectPublicKeyInfo, parsed strictly by the script), Ed25519,
  X25519, Ed448, X448, RSA PKCS #1 v1.5 (signing, verifying, decryption), PSS and OAEP,
  DSA, ML-KEM, ML-DSA and primality. A valid test must give Wycheproof's
  output, an invalid one must be refused. What is not tried is listed with
  its reason: curves and hashes this package does not have, PSS and OAEP
  with an MGF hash other than the message's, RSA keys above 8192 bits, XTS
  ciphertext stealing, ML-DSA signing from an expanded key.
- `scripts/dudect.py` (x86 only): dudect itself (oreparaz/dudect,
  `src/dudect.h` unchanged) times `tools/dudect/targets.goose`, the
  constant-time code exported to C, in its own harness
  (`tools/dudect/harness.c`): mont_modexp, ct_mod_inv, ct_mod_small, the
  RSA private and constant-time public operations, X25519, ECDSA P-256 and
  secp256k1 and Ed25519 signing, Shamir's sharing (a split and a join in
  GF(2^8), a split in a prime field), Camellia (a block, a key schedule)
  and Camellia-CMAC; AES (a block, AES-256's key schedule), GCM's GHASH
  under a secret key, ChaCha20-Poly1305, Poly1305, HMAC-SHA-256, X25519
  with any peer's point, X448, P-256 ECDH, Ed448 signing and ML-KEM-768
  decapsulation (KyberSlash's divisions). Some targets turn the input
  into a choice between two cases, class 0 all zeros (FIXED_ZERO): the
  tag checks of AES-GCM, AES-CCM and ChaCha20-Poly1305 (a tag wrong in
  its last byte against one wrong in its first), ct_eq_bytes, ML-KEM's
  implicit rejection (a good ciphertext against a changed one), RSA PKCS
  #1 v1.5 session-key decryption (good padding against bad: Bleichenbacher,
  Marvin), RSA-OAEP's two failures (Manger), and HMAC over a CBC record
  whose length is the secret (Lucky13). Two controls must leak (an
  early-exit comparison, BigInt's modpow) and a third, constant time by
  construction, sets the machine's floor: a leak is t above 500, or above
  10 with ten times that floor's effect size. `dut_or_bytes`, the same
  loads and ORs as ct_eq_bytes without the comparison, shows what all
  zeros against random bytes does by itself: on a Xeon both show a t of
  a few hundred over 500 million measurements (an effect a hundredth of
  the noise), the control more than ct_eq_bytes, whose code clang makes
  four loads, three ORs and one compare.
- `x25519_field`: GF(2^255 − 19) arithmetic against `BigInt`, including
  non-canonical encodings.
- `x25519_rfc`: the RFC 7748 §5.2 vectors (with the 1,000-iteration chain)
  and the §6.1 key agreement.
- `x25519_vectors`: random scalars and u-coordinates against a Python
  transcription of RFC 7748.
- `x448_field`: GF(2^448 − 2^224 − 1) arithmetic against `BigInt`,
  including non-canonical encodings and limbs at the carried bound of
  either sign, where --debug's overflow checks see the largest products.
- `x448_rfc`: RFC 7748's X448 vectors (§5.2, with the 1,000-iteration
  chain) and the §6.2 key agreement. The 1,000,000-iteration chain, too
  long for the runner, gave the RFC's result in a native build (in about
  400 s).
- `x448_vectors`: random scalars (some from openssl genpkey) and
  u-coordinates, at and above p among them, from
  `scripts/ed448_vectors.py`'s transcription of RFC 7748 and remade by
  openssl; low-order points refused by `x448_shared`.
- `ed448_vectors`: all of RFC 8032's Ed448 and Ed448ph vectors (§7.4 and
  §7.5), then random seeds, messages and contexts, matching the
  transcription and openssl byte for byte. Changed messages, contexts,
  signatures and keys are rejected, as are an Ed448 signature taken as
  Ed448ph and the reverse, S ≥ L, non-canonical, off-curve and "−0" points,
  and wrong lengths.
- `mont_ops`: Montgomery multiply, exponentiation, R², reduction,
  products and `ct_mod_inv` (invertible or not) against `BigInt`.
- `sha256_vectors`: every length up to 129 bytes and longer ones, one-shot
  and in pieces, against hashlib; MGF1.
- `aes_vectors`: the S-box and its inverse on all 256 bytes, blocks at each
  key size, and CTR with counters that carry and wrap.
- `camellia_vectors` (`scripts/camellia_vectors.py`): s1 computed as
  camellia.goose computes it (A1, the AES circuit, A2, on planes) against
  RFC 3713's SBOX1 on all 256 bytes; F on random and edge inputs; RFC
  3713's Appendix A, every one-bit plaintext under the zero key (MIT's
  known-answer set, which agrees) and every one-bit key, and random blocks
  at each key size (all-zero and all-one keys among them), both ways; CBC, CFB, OFB and CTR (counters
  that wrap) through `bignum.modes`; CMAC over AES, Camellia and 3DES at
  every length around the block edges, RFC 4493's examples, and keys
  chosen so that both arms of the subkey doubling run, with altered,
  truncated, too-long and empty tags. Every vector is checked against
  openssl when made.
- `gcm_vectors`: the GCM specification's test cases 1 to 5 and random ones,
  with nonces of 12 bytes and other lengths. Every vector is also opened
  with each part tampered with in turn.
- `rsa_vectors`: PKCS #1 v1.5, PSS and OAEP under 1024-, 1025-, 1536-bit
  (e = 3) and 2048-bit keys. Outputs must match byte for byte, and changed
  inputs must be rejected. Then an 8192-bit key from openssl
  (`scripts/gen_rsa8192.sh`), the largest taken: openssl's PKCS #1 v1.5
  signature made again byte for byte, its PSS signature verified, its OAEP
  ciphertext decrypted, and changed ones refused.
- `hash_vectors`: SHA-384 and SHA-512 at lengths around the 128-byte block,
  one-shot and in pieces; HMAC with keys shorter and longer than a block;
  HKDF, including RFC 5869's first test case.
- `chacha20_vectors`: RFC 8439's AEAD example, then ChaCha20 and Poly1305
  (checked against openssl) with random keys, counters and lengths
  around the block size, and the AEAD opened with each part tampered with.
- `hash_vectors` also reads `hash2.txt`: SHA-1, SHA-224, SHA-512/t, SHA-3
  and SHAKE (read in uneven pieces) at every length around their blocks
  and rates, and HMAC with each of them.
- `mlkem_vectors`: ML-KEM-512, -768 and -1024 keys from seeds must match
  openssl byte for byte. openssl's ciphertexts must decapsulate to its
  secrets, and changed ones to its implicit rejection keys. Malformed keys
  and ciphertexts must be refused.
- `mldsa_vectors`: ML-DSA-44, -65 and -87 against openssl
  (`scripts/parity_vectors.py`): public and expanded private keys from
  seeds, deterministic signatures under empty, short and 255-byte contexts
  reproduced byte for byte (directly and through external mu), hedged
  signatures, and changed ones that must fail, malformed hint encodings
  among them. Go's crypto/mldsa agrees with every line.
- `slhdsa_vectors`: SLH-DSA, all twelve sets (`scripts/slhdsa_vectors.py`):
  openssl's keys from seeds and its deterministic signatures under empty,
  short and 255-byte contexts, with changed and wrong-length ones it
  refuses; and NIST ACVP's keys and signatures: HashSLH-DSA under each of
  the twelve pre-hashes, the internal interface, hedged signing with given
  randomness. The "f" sets are signed here three times (byte for byte),
  SHA2-128s and SHAKE-128s once, and the other "s" sets' signatures, which
  take seconds to make, are verified. Then hedged signing, a key check,
  and refusals: another context, message, pre-hash or set, a context past
  255 bytes, wrong lengths. About 15 s at -O2 and 45 s with --debug.
- `hpke_vectors`: RFC 9180's test vectors in all four modes (DHKEM over
  P-256, P-521 and X25519; HKDF-SHA256 and -SHA512; every AEAD and
  export-only) and Go's post-quantum ones (ML-KEM-512/768/1024, the three
  hybrids, the SHAKE KDFs, DHKEM P-384): derived key pairs, encapsulation,
  the key schedule, seals up to sequence number 256, and exports. Then
  fresh keys through every KEM, and refusals: tampered messages and
  encapsulated keys, wrong info or PSK, modes a KEM or KDF does not allow.
- `dsa_vectors`: DSA against openssl at (1024, 160), (2048, 224), (2048,
  256) and (3072, 256): RFC 6979 signatures over SHA-1 to SHA-512 digests
  (longer and shorter than q) reproduced byte for byte and through DER,
  openssl's random-nonce signatures, changed ones that must fail, and
  parameters generated here. Go's crypto/dsa agrees with every line.
- `xcrypto_vectors`: vectors from Go's x/crypto itself
  (`tools/govectors`, run offline against the module cache by
  `tools/govectors.sh`, whose `-check` compares instead): MD4 and
  RIPEMD-160 around the block boundaries, Salsa20, XSalsa20, HSalsa20,
  every NaCl construction (opened again, and refused when changed),
  bcrypt hashes recomputed from their salts (and, by `-check`, verified by
  Go's bcrypt), bcrypt_pbkdf (with
  OpenBSD's vectors) at lengths around its 32-byte blocks, Blowfish, CAST5, Twofish, TEA
  and XTEA blocks and CBC, and AES-XTS; RC2-CBC at 40, 64 and 128
  effective bits from openssl; RFC 2268's RC2 and RFC 2144's CAST-128
  vectors.
- `kmac_vectors`: KMAC128 and KMAC256 against NIST SP 800-185's samples
  1 to 6, and lengths the samples lack, from openssl.
- `ec_vectors`: P-256, P-384 and P-521 multiples of the generator (1, 2, n − 2,
  n − 1 and random ones), ECDH, and ECDSA matching RFC 6979 byte for byte.
  Signatures also go through DER and back. Off-curve points, bad
  encodings, out-of-range scalars, r = 0, s = n and non-minimal DER are
  all rejected.
- `ed25519_vectors`: RFC 8032's tests 1 to 3 and random ones, matching
  byte for byte. Changed messages, signatures and keys are rejected, as
  are S ≥ L and non-canonical or off-curve keys.
- `rsa_api`: generated keys, key loading checks, raw operation bounds,
  signatures and ciphertexts under the wrong key.
- `ec_vectors` also reads `ec224.txt`: P-224 the same way, with RFC 6979's
  P-224 signature.
- `p256_table`: P-256's k·G from its table against the window method's,
  for scalars at the edges of the signed 6-bit windows (every single bit,
  every run of ones from bit 0, patterns making each digit ±32 or ±1),
  around n (the reduction mod n) and at random.
- `brainpool_vectors`: brainpoolP256r1, P384r1 and P512r1 against
  `brainpool.txt` (`scripts/brainpool_vectors.py`): the ECDH examples of
  RFC 7027 and RFC 6932, multiples of the generator, compressed points,
  ECDH and RFC 6979 signatures, all cross-checked against openssl, the
  `ecdsa` package (signatures byte for byte) and `cryptography`, and
  signatures made by openssl and `cryptography` to verify. Bad points,
  points of P-256 and P-384, and out-of-range scalars are refused, and
  the general-a addition run on P-256 and P-384 matches theirs.
- `modes_vectors`: CBC, CFB, OFB and CTR over AES (each key size), DES and
  triple DES, at lengths around the block, each way. Also single DES and
  triple-DES blocks (with the textbook vector), MD5 and HMAC-MD5, RC4 with
  keys of 1 to 256 bytes, and PKCS #7 padding with every malformed variant
  refused. All of it is checked against openssl.
- `kdf_vectors`: BLAKE2b and BLAKE2s (keyed and not, every output length,
  in pieces) and PBKDF2 over each hash family, against hashlib; scrypt
  with RFC 7914's cases; Argon2d, Argon2i and Argon2id. The Argon2 cases
  include RFC 9106's vectors and ones from openssl with 1 to 4 lanes and
  memory past an address block.
- `extra_vectors`: XChaCha20-Poly1305 (the draft's vectors), cSHAKE (SP
  800-185's samples), Ed25519ctx and Ed25519ph (RFC 8032 §7.2 and §7.3,
  and openssl). On one 2048-bit key: OAEP over SHA-1, SHA-2 and SHA-3,
  and PKCS #1 v1.5 encryption, including openssl's own ciphertexts, with
  malformed padding refused and the session-key form left untouched.
- `blake2_vectors`: BLAKE2Xb and BLAKE2Xs, with the reference KATs at
  every length from 1 to 256 and random ones, both one-shot and read in
  uneven pieces. HMAC, HKDF and PBKDF2 over each BLAKE2 id; RSA-PSS over
  BLAKE2, and PKCS #1 v1.5 over MD5 (checked by openssl). Go's x/crypto
  and crypto/* agreed with every line when the file was made. Also
  ECDSA over BLAKE2 digests.

`scripts/crypto_vectors.py` holds the Python transcriptions behind the
AES, GCM, ChaCha20-Poly1305, RSA, EC and Ed25519 vectors (hashes, HMAC and HKDF come from
hashlib). Each transcription is first checked against its standard's
published vectors. Then, while generating, every AES, CTR, ChaCha20,
Poly1305, RSA, ECDH, ECDSA and Ed25519 vector is also checked with the `openssl` command when
it is installed. `scripts/camellia_vectors.py` (which needs openssl)
holds the Camellia and CMAC transcriptions. `scripts/extra_vectors.py`
does the same for everything
added later (with `des_ref.py`, a DES transcription). It checks cSHAKE's
transcription through openssl's KMAC, which is built on it. Its Argon2
cases and openssl's own PKCS #1 v1.5 ciphertexts come from openssl
itself, so they change when regenerated.

The compiler is found from `--goose`, then `$GOOSE`, then `goose` on PATH,
then `../goose.git/build/goose`.

## Examples

In `examples/bignum/`, run from the repository's top as `goose examples/bignum/<name>.goose`
(or from that folder).

- `pi_digits.goose`: digits of π by Machin's formula.
- `factorial.goose`: n! two ways, direct and by prime powers with
  binary splitting.
- `bigint_basics.goose`: BigInt parsing and bases, arithmetic, truncating and floor division,
  gcd, modinv and modpow, bits and bytes.
- `random_bytes.goose`: the OS's random bytes for keys and nonces, a token, a big number below a bound.
- `hashes.goose`: SHA-2, SHA-3, SHAKE and cSHAKE, BLAKE2, and the legacy hashes.
- `mac.goose`: HMAC, CMAC and Poly1305, tags checked in constant time.
- `derive_keys.goose`: HKDF, PBKDF2 and scrypt.
- `password_hash.goose`: storing and checking passwords with Argon2id and bcrypt; bcrypt_pbkdf.
- `aes_gcm_demo.goose`: sealing, opening and tamper detection, and throughput.
- `chacha20_poly1305.goose`: ChaCha20-Poly1305 records, XChaCha20-Poly1305, bare ChaCha20.
- `block_modes.goose`: CBC with padding, CTR, CFB, OFB and XTS.
- `key_wrap.goose`: AES key wrap, plain and padded, and envelope encryption.
- `legacy_ciphers.goose`: 3DES, DES, Blowfish, CAST5, Twofish, XTEA, RC2, RC4, Salsa20.
- `x25519_demo.goose`: a key exchange.
- `x448_ed448.goose`: an X448 key exchange, and Ed448 signatures with a
  context and Ed448ph, timed.
- `rsa_demo.goose`: key generation, signatures and OAEP, timed.
- `ecc_demo.goose`: ECDHE and ECDSA on P-256 and P-384, Ed25519,
  and HKDF, timed.
- `brainpool.goose`: RFC 7027's ECDH example, then ECDH, ECDSA and
  compressed points on the three Brainpool curves, timed beside P-256.
- `dsa_demo.goose`: DSA parameters, keys, random and RFC 6979 signatures.
- `ffdh_demo.goose`: finite-field Diffie-Hellman over MODP group 14, bad peer values refused.
- `mlkem_demo.goose`: ML-KEM-768 encapsulation and decapsulation.
- `mldsa_demo.goose`: ML-DSA-65 signatures, with contexts and external mu.
- `slhdsa_demo.goose`: SLH-DSA-SHAKE-128f signatures, hedged and
  deterministic, with a context and HashSLH-DSA, timed; the sizes of all
  twelve sets.
- `hpke_demo.goose`: HPKE base and auth modes, export, and X-Wing.
- `nacl_demo.goose`: NaCl secretbox, box, sealed boxes, sign and auth.
- `constant_time.goose`: the `ct` masks, select, swap and compare, Montgomery modexp and inverse.
- `speed.goose`: every primitive's throughput or rate, one line
  each; `scripts/speed_vs_openssl.py` sets it against openssl, and
  `scripts/speed_vs_rust.py` against Rust's crates (`tools/rustbench`).
- `bigint_speed.goose`: the rate of each BigInt operation by size, and of
  `mont_modexp`; `scripts/bigint_vs_rust.py` sets it against Rust's
  num-bigint and crypto-bigint (`tools/rustbigbench`).
- `bench.goose`: schoolbook vs Karatsuba by size, 10000!, 2048-bit
  modpow.

<!-- api-index -->

## API index

Every public name of `bignum`, by module: what this README describes and 1.0
keeps. (Generated from the sources by `scripts/api_index.py`.)

- **`crypto.bignum`**: types `BigInt`; constants `KARA_WORDS` `KARA_SQR_WORDS`; `zero` `one` `from_u64` `big` `limbs` `big_of` `to_i64` `to_u64` `to_f64` `is_zero` `is_neg` `is_odd` `is_even` `sign` `neg` `abs` `cmp` `eq` `ne` `lt` `le` `gt` `ge` `cmp_i64` `add` `sub` `mul` `sqr` `divmod` `div` `rem` `divmod_floor` `div_floor` `mod_floor` `add_to` `sub_from` `add_i64_to` `mul_to` `mul_add_small_to` `div_small_to` `bit_len` `shl` `shr` `bit_and` `bit_or` `bit_xor` `bit_not` `test_bit` `pow` `mod_to` `modpow` `gcd` `lcm` `ext_gcd` `modinv` `isqrt` `parse` `format_base` `to_str` `to_hex` `format` `from_bytes_be` `from_bytes_le` `to_bytes_be` `to_bytes_le`
- **`crypto.bignum.aes`**: types `Aes`; `aes_zeroize` `aes_init` `aes_init_soft` `aes_encrypt_block` `aes_decrypt_block` `aes_ctr_xor` `aes_ctr`
- **`crypto.bignum.argon2`**: constants `ARGON2D` `ARGON2I` `ARGON2ID`; `argon2` `argon2id_key` `argon2i_key`
- **`crypto.bignum.bcrypt`**: constants `BCRYPT_MIN_COST` `BCRYPT_MAX_COST` `BCRYPT_DEFAULT_COST`; `bcrypt_hash_with` `bcrypt_hash` `bcrypt_verify` `bcrypt_cost` `bcrypt_pbkdf`
- **`crypto.bignum.blake2`**: types `Blake2b` `Blake2s` `Blake2xb` `Blake2xs`; `blake2b_init` `blake2b_update` `blake2b_final` `blake2b` `blake2s_init` `blake2s_update` `blake2s_final` `blake2s` `blake2xb_init` `blake2xb_update` `blake2xb_read` `blake2xb` `blake2xs_init` `blake2xs_update` `blake2xs_read` `blake2xs`
- **`crypto.bignum.blowfish`**: types `Blowfish`; `blowfish_init` `blowfish_encrypt_block` `blowfish_decrypt_block` `cipher_block_len` `cipher_encrypt` `cipher_decrypt`
- **`crypto.bignum.camellia`**: types `Camellia`; `camellia_init` `camellia_encrypt_block` `camellia_decrypt_block` `cipher_block_len` `cipher_encrypt` `cipher_decrypt`
- **`crypto.bignum.cast5`**: types `Cast5`; `cast5_init` `cast5_encrypt_block` `cast5_decrypt_block` `cipher_block_len` `cipher_encrypt` `cipher_decrypt`
- **`crypto.bignum.ccm`**: `aes_ccm_fits` `aes_ccm_encrypt` `aes_ccm_decrypt` `aes_ccm_seal` `aes_ccm_open`
- **`crypto.bignum.chacha20`**: types `Poly1305`; constants `CHACHA20_POLY1305_MAX`; `chacha20_block` `chacha20_fits` `chacha20_try_xor` `chacha20_xor` `poly1305_init` `poly1305_update` `poly1305_final` `poly1305` `chacha20_poly1305_encrypt` `chacha20_poly1305_decrypt` `chacha20_poly1305_seal` `chacha20_poly1305_open` `hchacha20` `xchacha20_xor` `xchacha20_poly1305_encrypt` `xchacha20_poly1305_decrypt` `xchacha20_poly1305_seal` `xchacha20_poly1305_open`
- **`crypto.bignum.cmac`**: `cmac` `cmac_verify` `cmac_verify_len`
- **`crypto.bignum.ct`**: `ct_barrier_u32` `ct_barrier_u64` `ct_mask` `ct_is_zero_u32` `ct_eq_u32` `ct_lt_u32` `ct_select_u32` `ct_select` `ct_cswap` `ct_is_zero` `ct_eq` `ct_eq_bytes` `ct_add` `ct_sub` `ct_lt` `ct_cond_sub` `ct_mod_add` `ct_mod_sub` `ct_is_one` `ct_shr1` `ct_mod_small` `ct_div_exact` `ct_zeroize` `ct_scrub_stack`
- **`crypto.bignum.des`**: types `Des` `Des3`; `des_init` `des_encrypt_block` `des_decrypt_block` `des3_init` `des3_encrypt_block` `des3_decrypt_block`
- **`crypto.bignum.dsa`**: types `DsaKey`; `dsa_p` `dsa_q` `dsa_g` `dsa_y` `dsa_x` `dsa_key_from` `dsa_public` `dsa_generate_parameters` `dsa_keygen` `dsa_sign_with` `dsa_sign_digest` `dsa_sign_deterministic` `dsa_verify_digest` `dsa_sig_to_der` `dsa_sig_from_der`
- **`crypto.bignum.ec`**: types `Curve` `EcPoint`; `ec_zero` `p224` `curve_order` `p256` `p384` `p521` `bp256` `bp384` `bp512` `secp256k1` `ec_infinity` `ec_generator` `ec_add` `ec_mul_base` `ec_mul` `ec_affine` `ec_encode` `ec_decode` `ec_neg` `ec_encode_compressed` `ec_decode_compressed` `ec_scalar` `ec_public_key` `ec_public_key_into` `ec_keygen` `ecdh_shared` `ecdh_shared_into` `ecdsa_sign` `ecdsa_sign_into` `ecdsa_sign_digest` `ecdsa_sign_digest_into` `ecdsa_verify_digest` `ecdsa_verify` `ecdsa_sig_to_der_into` `ecdsa_sig_to_der` `ecdsa_sig_from_der` `ecdsa_sig_from_der_into`
- **`crypto.bignum.ed25519`**: types `EdPoint` `Ed25519Key` `Ed25519PublicKey`; `ed_identity` `ed_add` `ed_mul_base` `ed_neg` `ed_mul` `ed_encode` `ed_decode` `ed_base` `ed_reduce` `ed25519_public` `ed25519_key` `ed25519_keygen` `ed25519_sign` `ed25519_sign_key` `ed25519_sign_ctx` `ed25519_sign_ph` `ed25519_verifying_key` `ed25519_small_order` `ed25519_verify` `ed25519_verify_key` `ed25519_verify_strict` `ed25519_verify_key_strict` `ed25519_verify_ctx` `ed25519_verify_ph`
- **`crypto.bignum.ed448`**: `ed448_public_ok` `ed448_public` `ed448_keygen` `ed448_sign` `ed448_prehash` `ed448_sign_ph` `ed448_verify` `ed448_verify_ph`
- **`crypto.bignum.ffdh`**: `ffdh_prime` `ffdh_modexp` `ffdh_value_ok` `ffdh_keygen` `ffdh_shared`
- **`crypto.bignum.gcm`**: types `AesGcm`; constants `GCM_MAX`; `aes_gcm_zeroize` `aes_gcm_init` `gcm_fits` `aes_gcm_encrypt` `aes_gcm_decrypt` `aes_gcm_seal` `aes_gcm_open`
- **`crypto.bignum.hmac`**: constants `HASH_MD5` `HASH_SHA1` `HASH_SHA224` `HASH_SHA256` `HASH_SHA384` `HASH_SHA512` `HASH_SHA512_224` `HASH_SHA512_256` `HASH_SHA3_224` `HASH_SHA3_256` `HASH_SHA3_384` `HASH_SHA3_512` `HASH_BLAKE2B_256` `HASH_BLAKE2B_384` `HASH_BLAKE2B_512` `HASH_BLAKE2S_256` `HMAC_PREFIX_CT_MAX`; `hash_len` `hash_ok` `hash_block` `hash2` `hash_bits` `hmac` `hmac_prefix_ct_fits` `hmac_prefix_ct` `hmac_sha256` `hmac_sha384` `hmac_sha512` `hkdf_extract_into` `hkdf_expand_into` `hkdf_extract` `hkdf_expand` `hkdf` `mgf1`
- **`crypto.bignum.hpke`**: types `HpkeContext`; constants `HPKE_MODE_BASE` `HPKE_MODE_PSK` `HPKE_MODE_AUTH` `HPKE_MODE_AUTH_PSK` `HPKE_DHKEM_P256` `HPKE_DHKEM_P384` `HPKE_DHKEM_P521` `HPKE_DHKEM_X25519` `HPKE_MLKEM512` `HPKE_MLKEM768` `HPKE_MLKEM1024` `HPKE_MLKEM768_P256` `HPKE_MLKEM1024_P384` `HPKE_MLKEM768_X25519` `HPKE_HKDF_SHA256` `HPKE_HKDF_SHA384` `HPKE_HKDF_SHA512` `HPKE_SHAKE128` `HPKE_SHAKE256` `HPKE_AES128GCM` `HPKE_AES256GCM` `HPKE_CHACHA20POLY1305` `HPKE_EXPORT_ONLY`; `hpke_kem_ok` `hpke_npk` `hpke_public_key` `hpke_derive_key_pair` `hpke_keygen` `hpke_empty_context` `hpke_sender_with` `hpke_sender` `hpke_recipient` `hpke_seal` `hpke_open` `hpke_export` `hpke_seal_once` `hpke_open_once`
- **`crypto.bignum.kdf`**: `kdf_update` `kdf_final` `pbkdf2` `scrypt`
- **`crypto.bignum.keywrap`**: `aes_key_wrap` `aes_key_unwrap` `aes_key_wrap_pad` `aes_key_unwrap_pad`
- **`crypto.bignum.kmac`**: `kmac`
- **`crypto.bignum.md4`**: `md4`
- **`crypto.bignum.md5`**: types `Md5`; `md5_init` `md5_update` `md5_final` `md5`
- **`crypto.bignum.mldsa`**: `mldsa_pk_len` `mldsa_sk_len` `mldsa_sig_len` `mldsa_public_key` `mldsa_keygen` `mldsa_expand_key` `mldsa_mu` `mldsa_sign` `mldsa_sign_deterministic` `mldsa_sign_with` `mldsa_sign_mu` `mldsa_sign_mu_deterministic` `mldsa_verify_mu` `mldsa_verify`
- **`crypto.bignum.mlkem`**: `mlkem_ek_len` `mlkem_dk_len` `mlkem_ct_len` `mlkem_key_from_seed` `mlkem_keygen` `mlkem_ek_ok` `mlkem_encaps_with` `mlkem_encaps` `mlkem_key_from_seed_into` `mlkem_encaps_with_into` `mlkem_decaps_dk_into` `mlkem_decaps_dk` `mlkem_decaps`
- **`crypto.bignum.modes`**: `cipher_block_len` `cipher_encrypt` `cipher_decrypt` `cbc_encrypt` `cbc_decrypt` `cfb_crypt` `cfb_encrypt` `cfb_decrypt` `ofb_xor` `ctr_xor` `xts_encrypt` `xts_decrypt` `pkcs7_pad` `pkcs7_unpad`
- **`crypto.bignum.mont`**: `mont_m0i` `mont_mul` `mont_r2` `ct_reduce` `ct_mul` `mont_modexp` `limbs_from_be` `be_from_limbs` `ct_mod_inv`
- **`crypto.bignum.nacl`**: constants `SECRETBOX_OVERHEAD`; `secretbox_seal` `secretbox_open` `box_keygen` `box_precompute` `box_seal` `box_open` `box_seal_anonymous_with` `box_seal_anonymous` `box_open_anonymous` `nacl_sign` `nacl_sign_open` `nacl_auth` `nacl_auth_verify`
- **`crypto.bignum.rc2`**: types `Rc2`; `rc2_init` `rc2_encrypt_block` `rc2_decrypt_block` `cipher_block_len` `cipher_encrypt` `cipher_decrypt`
- **`crypto.bignum.rc4`**: types `Rc4`; `rc4_init` `rc4_xor`
- **`crypto.bignum.ripemd160`**: types `Ripemd160`; `ripemd160_init` `ripemd160_update` `ripemd160_final` `ripemd160`
- **`crypto.bignum.rsa`**: types `RsaPublicKey` `RsaPrivateKey`; `rsa_bits` `rsa_size` `rsa_public` `rsa_public_from` `rsa_public_from_bytes` `rsa_key_from` `rsa_key_from_bytes` `rsa_key_from_nd` `rsa_key_from_bytes_nd` `rsa_n` `rsa_e` `rsa_d` `rsa_p` `rsa_q` `rsa_dp` `rsa_dq` `rsa_qinv` `rsa_has_primes` `rsa_keygen` `rsa_public_op_vartime` `rsa_public_op` `rsa_private_op` `rsa_private_raw` `has_digest_info` `digest_info` `rsa_sign_pkcs1` `rsa_sign_pkcs1_digest` `rsa_verify_pkcs1` `rsa_verify_pkcs1_digest` `rsa_sign_pss_with_salt` `rsa_sign_pss_digest_with_salt` `rsa_sign_pss` `rsa_sign_pss_digest` `rsa_verify_pss` `rsa_verify_pss_digest` `rsa_oaep_max` `rsa_encrypt_oaep_with_seed` `rsa_encrypt_oaep` `rsa_decrypt_oaep` `rsa_encrypt_pkcs1` `rsa_decrypt_pkcs1` `rsa_decrypt_pkcs1_session_key`
- **`crypto.bignum.salsa20`**: `hsalsa20` `salsa20_xor`
- **`crypto.bignum.sha1`**: types `Sha1`; `sha1_init` `sha1_update` `sha1_final` `sha1`
- **`crypto.bignum.sha256`**: types `Sha256`; `sha256_init` `sha256_update` `sha256_final` `sha224_init` `sha224_final` `sha224` `sha256`
- **`crypto.bignum.sha3`**: types `Keccak`; `sha3_init` `shake_init` `sha3_update` `shake_read` `sha3_final` `sha3` `sha3_into` `shake` `cshake_init` `cshake`
- **`crypto.bignum.sha512`**: types `Sha512`; `sha512_init` `sha384_init` `sha512_224_init` `sha512_256_init` `sha512_update` `sha512_final` `sha512` `sha384` `sha384_final` `sha512_256_final` `sha512_224_final` `sha512_224` `sha512_256`
- **`crypto.bignum.shamir`**: `shamir_split_xor_with` `shamir_split_xor` `shamir_join_xor` `shamir_split_gf8_with` `shamir_split_gf8` `shamir_join_gf8` `shamir_split_gf16_with` `shamir_split_gf16` `shamir_join_gf16` `prime_field_ok` `shamir_split_prime_with` `shamir_split_prime` `shamir_join_prime`
- **`crypto.bignum.slhdsa`**: constants `SLHDSA_SHA2_128S` `SLHDSA_SHA2_128F` `SLHDSA_SHA2_192S` `SLHDSA_SHA2_192F` `SLHDSA_SHA2_256S` `SLHDSA_SHA2_256F` `SLHDSA_SHAKE_128S` `SLHDSA_SHAKE_128F` `SLHDSA_SHAKE_192S` `SLHDSA_SHAKE_192F` `SLHDSA_SHAKE_256S` `SLHDSA_SHAKE_256F` `SLHDSA_PH_SHAKE128` `SLHDSA_PH_SHAKE256`; `slhdsa_set_ok` `slhdsa_name` `slhdsa_set_of_name` `slhdsa_n` `slhdsa_pk_len` `slhdsa_sk_len` `slhdsa_seed_len` `slhdsa_sig_len` `slhdsa_keygen_internal` `slhdsa_key_from_seed` `slhdsa_keygen` `slhdsa_public_key` `slhdsa_check_key` `slhdsa_sign_internal` `slhdsa_verify_internal` `slhdsa_sign` `slhdsa_sign_deterministic` `slhdsa_sign_with` `slhdsa_verify` `slhdsa_hash_sign_with` `slhdsa_hash_sign` `slhdsa_hash_sign_deterministic` `slhdsa_hash_verify`
- **`crypto.bignum.tea`**: types `Tea` `Xtea`; `tea_init` `tea_encrypt_block` `tea_decrypt_block` `xtea_init` `xtea_encrypt_block` `xtea_decrypt_block` `cipher_block_len` `cipher_encrypt` `cipher_decrypt`
- **`crypto.bignum.twofish`**: types `Twofish`; `twofish_init` `twofish_encrypt_block` `twofish_decrypt_block` `cipher_block_len` `cipher_encrypt` `cipher_decrypt`
- **`crypto.bignum.x25519`**: `x25519` `x25519_base` `x25519_keygen` `x25519_shared`
- **`crypto.bignum.x448`**: `x448` `x448_base` `x448_keygen` `x448_shared`

<!-- /api-index -->
