# ssh

SSH (RFC 4251-4254) for the Goose language, as Go's
`golang.org/x/ssh` has it, on [bignum](../bignum) for the
cryptography and [x509](../x509) and [asn1](../asn1) for
key files. Nothing here does I/O.

Five programs are built on it in gslib (`tools/ssh`): `goose-ssh`, a
client, `goose-sshd`, a server, `goose-scp` and `goose-sftp-server`, and
`goose-ssh-keygen`. They need gslib's sockets and operating system calls,
so they live there, with the live interop tests that run them.

- **`ssh`**: message numbers, the wire encoding (integers, strings, mpints,
  name-lists, RFC 4251 §5) and algorithm negotiation.
- **`ssh.keys`**: public keys and signatures: Ed25519 (RFC 8709), ECDSA on
  P-256, P-384 and P-521 (RFC 5656), RSA with rsa-sha2-256, rsa-sha2-512
  (RFC 8332) and ssh-rsa; authorized_keys lines with options; private keys
  in OpenSSH's format (openssh-key-v1), passphrase-protected with
  bcrypt_pbkdf under any of OpenSSH's key file ciphers (aes128/192/256-ctr
  and -cbc, aes128/256-gcm@openssh.com, chacha20-poly1305@openssh.com) or
  not, read and written, and PEM (PKCS #1, SEC 1, PKCS #8); SHA-256 and
  MD5 fingerprints; key generation.
- **`ssh.cipher`**: the binary packet protocol (RFC 4253 §6) under
  chacha20-poly1305@openssh.com, aes128/256-gcm@openssh.com (RFC 5647),
  and aes128/192/256-ctr (RFC 4344) with hmac-sha2-256, hmac-sha2-512 or
  hmac-sha1, MAC then encrypt or the -etm@openssh.com forms.
- **`ssh.kex`**: mlkem768x25519-sha256 (draft-ietf-sshm-mlkem-hybrid-kex),
  curve25519-sha256 (RFC 8731), ecdh-sha2-nistp256/384/521 (RFC 5656),
  diffie-hellman-group14-sha256, group16-sha512 and group14-sha1
  (RFC 8268, over `bignum.ffdh`); the exchange hash and key derivation
  (RFC 4253 §7.2). The defaults are Go's.
- **`ssh.conn`**: connections, client and server, without I/O: feed in the
  bytes that arrive, get the bytes to send and a stream of events. Version
  exchange, negotiation, strict key exchange (Terrapin), server-sig-algs
  (RFC 8308), rekeying (on request, after `rekey_bytes` sent or received,
  1 GB by default, or 2^31 packets either way, as Go, checked as each
  packet goes out and as input comes in; past 2^32 − 2 packets
  under one key, where ChaCha20-Poly1305's nonce would repeat, the
  connection fails; between its KEXINIT and its NEWKEYS a side sends only
  the exchange's messages, RFC 4253 §7.1, and what else it has waits and
  goes after); the host key against known_hosts lines (patterns,
  hashed entries, ports, @revoked; the host lowercased, as OpenSSH's; the
  file however long), a fixed key, or put to the application;
  publickey (query, then signature; the server refuses authorized_keys
  lines with options, which it does not enforce; every failed request, a
  key offered and refused too, counts toward `max_auth_tries`, as in
  OpenSSH, but a first "none"), password and keyboard-interactive
  authentication both ways, the client asking for a password only when it
  needs one; channels with flow control (the window opens as data
  arrives, or, held with `channel_hold_window`, as the application reports
  it used with `channel_consumed`, as Go's channels do as they are read), data and stderr, exec, shell,
  pty-req, env, subsystem, window-change, exit-status and exit-signal;
  global requests and their replies, and port forwarding's channels and
  requests (direct-tcpip, tcpip-forward, cancel-tcpip-forward,
  forwarded-tcpip, RFC 4254 §7), the application connecting and listening.
- **`ssh.sftp`**: the SSH File Transfer Protocol, version 3
  (draft-ietf-secsh-filexfer-02) as OpenSSH speaks it, without I/O: every
  request and reply written and read back, attributes, status codes, packet
  framing (at most 256 KiB, as OpenSSH), extensions named in VERSION, and
  ls -l longnames. Where OpenSSH departs from the draft it follows OpenSSH:
  SYMLINK takes the target first.

## Keys held elsewhere

A host key or user key in a TPM or on a PKCS#11 token is
`ssh::private_key(x509::external_key(spki))`: its public key, for
`add_host_key`, `add_key` and authorized_keys. The signatures are asked
of a signer passed last to `feed`, `client_feed` or `server_feed` (x509's
README describes signers); it is given the x509 key, so one signer can
serve several keys. Ed25519, ECDSA (P-256, P-384, P-521, the DER
signature turned into SSH's two mpints) and RSA with rsa-sha2-256 and
-512; ssh-rsa's SHA-1 is not asked of a signer. test/signer.goose logs in
with host and user keys of each kind held elsewhere.

## Examples

In `examples/ssh/`, run from the repository's top as `goose examples/ssh/<name>.goose`
(or from that folder); each checks its own results.

- `keys.goose`: keys as ssh-keygen makes them: authorized_keys lines, fingerprints, OpenSSH key files with and without a passphrase, PEM.
- `exec.goose`: an SSH client and server in one process: public-key login, known_hosts, a command's output and exit status.
- `login.goose`: a first login as ssh does it: an unknown host key accepted and saved, then a password.
- `transport.goose`: the transport layer piece by piece: negotiation, mlkem768x25519-sha256, key derivation, packets.
- `sftp.goose`: SFTP over an in-memory connection: upload, listing, download in chunks.
- `port_forward.goose`: local (-L) and remote (-R) port forwarding in memory.

## Tests

```bash
python3 scripts/run_tests.py            # at -O0, -O2 and --debug
python3 scripts/run_tests.py --native   # also built with the C compiler
python3 scripts/gen_keys.py             # remake test/vectors (ssh-keygen, openssl, Go)
```

They take the compiler from `$GOOSE`, else `goose` on PATH, else
`../goose.git/build/goose` (run_tests.py also takes `--goose`), and bigmongoose.git, asn1goose.git and
x509goose.git beside this repository. gen_keys.py also needs ssh-keygen,
OpenSSL and Go with golang.org/x/crypto v0.55.0 in the module cache.

- `keys`: the wire encoding and negotiation; every key file of
  `test/vectors` (made by `scripts/gen_keys.py` with ssh-keygen and
  OpenSSL) parses to its `.pub` line's key with ssh-keygen's fingerprints;
  Go's signatures (gslib's `tools/ssh/gossh`, x/ssh) verify for every
  algorithm, and Ed25519 and RSA signatures made here equal Go's; changed
  signatures, other algorithms and other keys are refused; authorized_keys
  options and comments; keys written in OpenSSH's format read back;
  passphrase-protected keys, ssh-keygen's under each of the nine key file
  ciphers and one of Go's: refused without the passphrase or with another,
  read with it, written here under the same cipher and read back, a
  changed tag or a shortened file refused; an ECDSA key file whose scalar
  is 0 or n refused (`KEY_FILE_MALFORMED`), as the PEM readers refuse it.
- `transport`: every cipher and MAC seals packets of 0 to 40000 bytes that
  the other side measures from their first bytes and opens in sequence;
  a changed byte or a packet out of order does not open; every key
  exchange agrees on K both ways and refuses a bad public value.
- `conn`: this client and server in memory: every key exchange, cipher,
  MAC and host key type; each kind of login, refused ones, a password
  asked for; every known_hosts case and the ask mode, which sends nothing
  until the host key is accepted; sessions with exec, env and pty, 3 MB
  each way through the windows, rekeys from both sides, disconnect;
  rekeying on bytes received alone and on the packet count, and the
  connection failed at the packet limit, sending and receiving; a held
  window that lets in one window and then only what was used; window
  adjustments wanted during either side's rekey held until its NEWKEYS;
  a rekey started by sending alone (global requests, no input).
- `sftp`: every SFTP request and reply written and read back field by
  field, INIT and READ and ATTRS byte for byte, SYMLINK in OpenSSH's order,
  STATUS with OpenSSH's messages (and without a language tag), NAME's
  count, attributes with each field and extended pairs skipped, truncated
  ones refused at every length, packet framing (partial, two at once,
  empty, one byte over 256 KiB), ls -l longnames (set-id and sticky bits,
  recent and old dates) and dates from day counts.
- `forward`: port forwarding in memory: direct-tcpip with its target and
  originator, data, EOF and close, and a refused one; tcpip-forward on port
  0 and the port in the reply; forwarded-tcpip channels from the server;
  cancel-tcpip-forward; an unknown global request refused; replies in
  order; 40 channels at once.

gen_keys.py builds gslib's `tools/ssh/gossh` (`$GOSSH_DIR`, else
`../gslib.git/tools/ssh/gossh`) offline from the module cache
(`GOFLAGS=-mod=mod GOPROXY=off GOSUMDB=off`).
