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

## Connections

A connection is a `Conn` fed the bytes that arrive and handing back what
to send and what happened; the application owns the socket.

```goose
var cc, ok = ssh::client_config("alice", "example.com");     // port 22
let k, okk = ssh::generate_key(x509::KEY_ED25519);
ssh::add_key(cc, k);
cc.known_hosts.append(known_hosts_file);
var c = ssh::client(cc);
var out: u8[>..] = [];
ssh::start(c, cc, out);                    // send out; then, as bytes come:
var events: u8[>..] = [];
if ssh::feed(c, cc, input, out, events) < 0 { print("refused: ", ssh::disconnect_message(c)); }
var pos = 0;
loop {
    let e, more = ssh::next_event(events, pos);
    if !more { break; }
    if e.kind == ssh::EV_AUTHENTICATED { let ch = ssh::open_session(c, out); }
}
```

- **Configuration.** `client_config(user, host, port = 22)` (false past
  255 bytes) and `server_config()` give a `ClientConfig` and a
  `ServerConfig`; every field has a default (the algorithms `KEX_ALGS`,
  `HOST_KEY_ALGS`, `CIPHERS` and `MACS`, the version `IDENTIFICATION`, a
  rekey after 1 GB), so `ClientConfig { user: ..., .. }` works too. A
  client adds its keys with `add_key` (four at most) and a password with
  `set_password` (false past 256 bytes). A server adds a host key per
  type with `add_host_key`, and lets users in by `authorized_keys` lines,
  `passwords` ("user:password" lines, plain or bcrypt), `auth_user` and
  `no_client_auth`, `max_auth_tries` failures at most (6), with a
  `banner`.
- **Running.** `client(cfg)` and `server(cfg)` make a `Conn`, and
  `start(c, cfg, out)` writes the version line and KEXINIT. `feed(c, cfg,
  input, out, events)` takes what arrived, appends what to send to `out`
  and what happened to `events`, and returns 0, or -1 once the connection
  has failed; a signer passed last signs for keys held elsewhere.
  `next_event(events, pos)` reads the events one by one as `Event`s
  (kind, channel, value, data). `handle_message(c, cfg, m, out, events,
  F)` takes one decrypted message, for a caller that frames packets itself;
  `disconnect(c, out)` ends the connection. `client_start`,
  `server_start`, `client_feed` and `server_feed` are deprecated forms of
  `start` and `feed`.
- **State.** `connected`, `failed` and `closed` say where a connection
  is (its `ST_VERSION`, `ST_KEX`, `ST_SERVICE`, `ST_AUTH`, `ST_CONNECTED`,
  `ST_CLOSED` or `ST_FAILED`); `disconnect_reason` (a `DISCONNECT_*`
  code) and `disconnect_message` why it ended; `peer_version`,
  `session_id`, `host_key` (on a client), `kex_name`, `host_key_alg`,
  `ciphers` and `macs` (client to server, then server to client),
  `strict_kex` (both offered kex-strict) and `user` what it is. `Conn`'s
  and `Channel`'s fields are not API.

### Events

| Event | Channel | Value | Data |
|---|---|---|---|
| `EV_AUTHENTICATED` | -1 | | the user, on the server |
| `EV_BANNER` | -1 | | the server's banner, on the client |
| `EV_HOST_KEY` | -1 | | the server's host key blob, once checked (client) |
| `EV_HOST_KEY_UNKNOWN` | -1 | | the key blob (client, `HOST_KEY_CHECK_ASK`): `host_key_accept` or `disconnect` |
| `EV_PASSWORD_NEEDED` | -1 | | none (client): answer with `client_password` |
| `EV_GLOBAL_REQUEST` | -1 | want_reply | string name, then its fields (server: `global_reply`) |
| `EV_GLOBAL_REPLY` | -1 | 1 for success | the reply's fields |
| `EV_DISCONNECT` | -1 | the reason | the description |
| `EV_CHANNEL_OPEN` | the channel | | string type, then the open's fields (server: `channel_accept` or `channel_reject`) |
| `EV_CHANNEL_OPENED` | the channel | | |
| `EV_CHANNEL_OPEN_FAILED` | the channel | the reason | the description |
| `EV_DATA` | the channel | | the data |
| `EV_EXTENDED_DATA` | the channel | the type (1: stderr) | the data |
| `EV_WINDOW` | the channel | | none: `channel_send` may send again |
| `EV_REQUEST` | the channel | want_reply | string type, then its fields (answer with `channel_reply`) |
| `EV_REQUEST_REPLY` | the channel | 1 for success | |
| `EV_EXIT_STATUS` | the channel | the status | |
| `EV_EXIT_SIGNAL` | the channel | 1 if a core was dumped | string signal, string message |
| `EV_EOF` | the channel | | |
| `EV_CLOSE` | the channel | | the channel is gone |

### Host keys and authentication

`check_host_key(cfg, key)` applies the client's `host_key_check`
(`HOST_KEY_CHECK_KNOWN_HOSTS` with `known_hosts`, `HOST_KEY_CHECK_FIXED`
with `fixed_host_key`, `HOST_KEY_CHECK_ASK`, `HOST_KEY_CHECK_INSECURE`)
and returns `HOST_KEY_OK`, `HOST_KEY_UNKNOWN`, `HOST_KEY_CHANGED`,
`HOST_KEY_REVOKED` or `HOST_KEY_MISMATCH` (`host_key_text` gives the
words). Under it are `known_host_status(cfg, key)` (1 known, 0 not
mentioned, -1 other keys only, -2 revoked), `known_kind(cfg, kind)` and
`known_host_name(cfg)`; `known_hosts_line(cfg, key, hash)` is the line to
save once the user trusts a key, hashed or not. Asked
(`HOST_KEY_CHECK_ASK`), the exchange waits after `EV_HOST_KEY_UNKNOWN`
until `host_key_accept(c, cfg, out, events)`. A client offers its keys,
then its password; without one it gives `EV_PASSWORD_NEEDED` and waits
for `client_password(c, cfg, password, out)` (empty to give up).

### Channels and forwarding

`open_session(c, out)` opens a session channel (its number, or -1 when
the connection is not up, a key exchange is running, or all
`MAX_CHANNELS` are in use); `exec`, `shell`, `subsystem`, `setenv`,
`request_pty` and `window_change` make its requests. `channel_send` and
`channel_send_stderr` take as much as the peer's window allows
(`channel_window` says how much) and return it; `channel_eof` and
`channel_close` end it. A server answers `EV_CHANNEL_OPEN` with
`channel_accept` or `channel_reject` (an `OPEN_*` reason:
`OPEN_ADMINISTRATIVELY_PROHIBITED`, `OPEN_CONNECT_FAILED`,
`OPEN_UNKNOWN_CHANNEL_TYPE`, `OPEN_RESOURCE_SHORTAGE`), requests with
`channel_reply`, and ends a command with `exit_status`.
`channel_hold_window` and `channel_consumed` open a channel's window as
the application uses the data. Each channel gives `CHANNEL_WINDOW` bytes
at a time in packets of `CHANNEL_MAX_PACKET`. Port forwarding:
`open_direct_tcpip` (-L, -D), `tcpip_forward` (-R) and
`open_forwarded_tcpip` (the server's side of -R); global requests come as
`EV_GLOBAL_REQUEST`, answered with `global_reply`. `MAX_PACKETS` packets
under one key end the connection (a rekey comes long before).

## Keys and signatures

- A `PublicKey` (kind, blob, parts) and a `PrivateKey` (x509's key, its
  public key, a comment): `private_key(x509_key, comment)`,
  `no_private_key()`, `generate_key(kind, bits = 3072)` (Ed25519, ECDSA
  P-256/384/521, RSA; false for another kind or size), `key_type(kind)`,
  `parse_public_key(blob)`.
- Text forms: `marshal_authorized_key(key, comment)` and
  `parse_authorized_key(line)`, which gives an `AuthorizedKey` (key,
  comment, options); `fingerprint_sha256` and `fingerprint_md5`.
- Key files: `parse_private_key(text, passphrase = "")` (OpenSSH's
  format or PEM) returns `KEY_FILE_OK`, `KEY_FILE_MALFORMED`,
  `KEY_FILE_UNSUPPORTED`, `KEY_FILE_ENCRYPTED` or
  `KEY_FILE_BAD_PASSPHRASE`; `parse_openssh_key(b, passphrase)` reads the
  openssh-key-v1 structure under `OPENSSH_MAGIC`;
  `marshal_private_key(k, passphrase = "", cipher = KEY_FILE_CIPHER,
  rounds = KEY_FILE_ROUNDS)` writes one (false for a key held elsewhere, an
  RSA key without primes, an unknown cipher or rounds below 1), under
  any of `KEY_FILE_CIPHERS` (`key_file_cipher(name)` gives its sizes).
- Signatures: `sign(k, alg, data)` with a key in memory, `sign(k, alg,
  data, F)` asking signer F only for a key held elsewhere, and `verify(key,
  alg, data, sig)`, by `SIG_ED25519`, `SIG_ECDSA_P256`, `SIG_ECDSA_P384`,
  `SIG_ECDSA_P521`, `SIG_RSA_SHA256`, `SIG_RSA_SHA512` or `SIG_RSA_SHA1`
  (`sig_fits(kind, alg)` says which suit a key).

## The transport, piece by piece

- **Wire.** `put_u8`, `put_u32`, `put_u64` and `put_string` write;
  an `Rd` cursor (`rd(m)`, `rd_at(pos, end)`) reads with `get_u8`,
  `get_u32`, `get_u64`, `get_string` and `get_rest`, and `bytes(r, m)`
  gives the bytes a cursor covers (`bytes(m, r)`, the old order, is
  deprecated). `negotiate(client, server)` picks from two name-lists. The
  message numbers are `MSG_DISCONNECT`, `MSG_IGNORE`, `MSG_UNIMPLEMENTED`,
  `MSG_DEBUG`, `MSG_SERVICE_REQUEST`, `MSG_SERVICE_ACCEPT`, `MSG_EXT_INFO`,
  `MSG_KEXINIT`, `MSG_NEWKEYS`, `MSG_KEX_ECDH_INIT`, `MSG_KEX_ECDH_REPLY`,
  `MSG_KEX_DH_GEX_REQUEST`, `MSG_KEX_DH_GEX_GROUP`, `MSG_KEX_DH_GEX_INIT`,
  `MSG_KEX_DH_GEX_REPLY`, `MSG_USERAUTH_REQUEST`, `MSG_USERAUTH_FAILURE`,
  `MSG_USERAUTH_SUCCESS`, `MSG_USERAUTH_BANNER`, `MSG_USERAUTH_PK_OK`,
  `MSG_USERAUTH_INFO_REQUEST`, `MSG_USERAUTH_INFO_RESPONSE`,
  `MSG_GLOBAL_REQUEST`, `MSG_REQUEST_SUCCESS`, `MSG_REQUEST_FAILURE`,
  `MSG_CHANNEL_OPEN`, `MSG_CHANNEL_OPEN_CONFIRMATION`,
  `MSG_CHANNEL_OPEN_FAILURE`, `MSG_CHANNEL_WINDOW_ADJUST`,
  `MSG_CHANNEL_DATA`, `MSG_CHANNEL_EXTENDED_DATA`, `MSG_CHANNEL_EOF`,
  `MSG_CHANNEL_CLOSE`, `MSG_CHANNEL_REQUEST`, `MSG_CHANNEL_SUCCESS` and
  `MSG_CHANNEL_FAILURE`; the disconnect reasons
  `DISCONNECT_HOST_NOT_ALLOWED_TO_CONNECT`, `DISCONNECT_PROTOCOL_ERROR`,
  `DISCONNECT_KEY_EXCHANGE_FAILED`, `DISCONNECT_MAC_ERROR`,
  `DISCONNECT_SERVICE_NOT_AVAILABLE`,
  `DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED`,
  `DISCONNECT_HOST_KEY_NOT_VERIFIABLE`, `DISCONNECT_CONNECTION_LOST`,
  `DISCONNECT_BY_APPLICATION`, `DISCONNECT_TOO_MANY_CONNECTIONS`,
  `DISCONNECT_AUTH_CANCELLED_BY_USER` and
  `DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE`.
- **Packets.** A `PacketCipher` protects one direction: `no_cipher()`,
  or `packet_cipher(cipher, mac, key, iv, mac_key)` (false for what it
  does not implement; `cipher_sizes` and `mac_sizes` give the sizes) of
  kind `CIPHER_NONE`, `CIPHER_CHACHA20_POLY1305`, `CIPHER_AES_GCM` or
  `CIPHER_AES_CTR`. `seal_packet` makes a packet, `packet_length` says how
  long the next one is, and `open_packet` opens one; `MAX_PACKET_LEN` bytes
  at most.
- **Key exchange.** A `Kex` from `kex_method(name)` (`KEX_MLKEM768X25519`,
  `KEX_CURVE25519`, `KEX_ECDH` or `KEX_DH`), with `kex_keygen`,
  `kex_client_secret` and `kex_server_secret`; `exchange_hash` and
  `derive_key` (RFC 4253 §7.2). `KEX_ALGS` is the default list and
  `KEX_SUPPORTED` what this package implements.

## SFTP

- **Attributes.** `SftpAttrs` holds what its flags say (`SFTP_ATTR_SIZE`,
  `SFTP_ATTR_UIDGID`, `SFTP_ATTR_PERMISSIONS`, `SFTP_ATTR_ACMODTIME`,
  `SFTP_ATTR_EXTENDED`): `no_attrs()`, `perm_attrs(perm)`,
  `is_dir_attrs`, `is_reg_attrs` and `is_link_attrs` (by the mode's
  `S_IFMT` bits: `S_IFDIR`, `S_IFREG`, `S_IFLNK`), `put_attrs` and
  `get_attrs`.
- **Framing.** `sftp_packet_len(buf)` says whether a whole packet is
  there (at most `SFTP_MAX_PACKET` bytes, `SFTP_MAX_DATA` of them a READ's
  or WRITE's data); `sftp_req(out, kind, id)` begins one and
  `sftp_end(out, mark)` closes it; `sftp_parse(m)` reads one as an
  `SftpMsg` (type, id, the rest).
- **Requests.** `sftp_init` (version `SFTP_VERSION`), `sftp_path_req`,
  `sftp_handle_req`, `sftp_open` (flags `FXF_READ`, `FXF_WRITE`,
  `FXF_APPEND`, `FXF_CREAT`, `FXF_TRUNC`, `FXF_EXCL`), `sftp_read`,
  `sftp_write`, `sftp_setstat`, `sftp_mkdir` and `sftp_extended`.
- **Replies.** `sftp_version`, `sftp_status` and `sftp_status_message`
  (codes `FX_OK`, `FX_EOF`, `FX_NO_SUCH_FILE`, `FX_PERMISSION_DENIED`,
  `FX_FAILURE`, `FX_BAD_MESSAGE`, `FX_NO_CONNECTION`, `FX_CONNECTION_LOST`,
  `FX_OP_UNSUPPORTED`; `sftp_status_text` gives OpenSSH's words),
  `sftp_handle`, `sftp_data`, `sftp_attrs`, `sftp_name_begin`,
  `sftp_name_add` and `sftp_name_end`, with `sftp_longname` for ls -l.
  Reading them: `sftp_get_status(msg, m)` (false when it is no STATUS)
  and `sftp_extension(msg, m, name)`.
- **Packet types.** `FXP_INIT`, `FXP_VERSION`, `FXP_OPEN`, `FXP_CLOSE`,
  `FXP_READ`, `FXP_WRITE`, `FXP_LSTAT`, `FXP_FSTAT`, `FXP_SETSTAT`,
  `FXP_FSETSTAT`, `FXP_OPENDIR`, `FXP_READDIR`, `FXP_REMOVE`,
  `FXP_MKDIR`, `FXP_RMDIR`, `FXP_REALPATH`, `FXP_STAT`, `FXP_RENAME`,
  `FXP_READLINK`, `FXP_SYMLINK`, `FXP_STATUS`, `FXP_HANDLE`, `FXP_DATA`,
  `FXP_NAME`, `FXP_ATTRS`, `FXP_EXTENDED` and `FXP_EXTENDED_REPLY`.

## Keys held elsewhere

A host key or user key in a TPM or on a PKCS#11 token is
`ssh::private_key(x509::external_key(spki))`: its public key, for
`add_host_key`, `add_key` and authorized_keys. The signatures are asked
of a signer passed last to `feed` (x509's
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

<!-- api-index -->

## API index

Every public name of `ssh`, by module: what this README describes and 1.0
keeps. (Generated from the sources by `scripts/api_index.py`.)

- **`crypto.ssh`**: types `Rd`; constants `MSG_DISCONNECT` `MSG_IGNORE` `MSG_UNIMPLEMENTED` `MSG_DEBUG` `MSG_SERVICE_REQUEST` `MSG_SERVICE_ACCEPT` `MSG_EXT_INFO` `MSG_KEXINIT` `MSG_NEWKEYS` `MSG_KEX_ECDH_INIT` `MSG_KEX_ECDH_REPLY` `MSG_KEX_DH_GEX_REQUEST` `MSG_KEX_DH_GEX_GROUP` `MSG_KEX_DH_GEX_INIT` `MSG_KEX_DH_GEX_REPLY` `MSG_USERAUTH_REQUEST` `MSG_USERAUTH_FAILURE` `MSG_USERAUTH_SUCCESS` `MSG_USERAUTH_BANNER` `MSG_USERAUTH_PK_OK` `MSG_USERAUTH_INFO_REQUEST` `MSG_USERAUTH_INFO_RESPONSE` `MSG_GLOBAL_REQUEST` `MSG_REQUEST_SUCCESS` `MSG_REQUEST_FAILURE` `MSG_CHANNEL_OPEN` `MSG_CHANNEL_OPEN_CONFIRMATION` `MSG_CHANNEL_OPEN_FAILURE` `MSG_CHANNEL_WINDOW_ADJUST` `MSG_CHANNEL_DATA` `MSG_CHANNEL_EXTENDED_DATA` `MSG_CHANNEL_EOF` `MSG_CHANNEL_CLOSE` `MSG_CHANNEL_REQUEST` `MSG_CHANNEL_SUCCESS` `MSG_CHANNEL_FAILURE` `DISCONNECT_HOST_NOT_ALLOWED_TO_CONNECT` `DISCONNECT_PROTOCOL_ERROR` `DISCONNECT_KEY_EXCHANGE_FAILED` `DISCONNECT_MAC_ERROR` `DISCONNECT_SERVICE_NOT_AVAILABLE` `DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED` `DISCONNECT_HOST_KEY_NOT_VERIFIABLE` `DISCONNECT_CONNECTION_LOST` `DISCONNECT_BY_APPLICATION` `DISCONNECT_TOO_MANY_CONNECTIONS` `DISCONNECT_AUTH_CANCELLED_BY_USER` `DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE`; `put_u8` `put_u32` `put_u64` `put_string` `rd` `rd_at` `get_u8` `get_u32` `get_u64` `get_string` `get_rest` `bytes` `negotiate`
- **`crypto.ssh.cipher`**: types `PacketCipher`; constants `CIPHER_NONE` `CIPHER_CHACHA20_POLY1305` `CIPHER_AES_GCM` `CIPHER_AES_CTR` `CIPHERS` `MACS` `MAX_PACKET_LEN`; `no_cipher` `cipher_sizes` `mac_sizes` `packet_cipher` `seal_packet` `packet_length` `open_packet`
- **`crypto.ssh.conn`**: types `ClientConfig` `ServerConfig` `Channel` `Conn` `Event`; constants `IDENTIFICATION` `HOST_KEY_ALGS` `HOST_KEY_CHECK_KNOWN_HOSTS` `HOST_KEY_CHECK_FIXED` `HOST_KEY_CHECK_INSECURE` `HOST_KEY_CHECK_ASK` `EV_AUTHENTICATED` `EV_BANNER` `EV_CHANNEL_OPEN` `EV_CHANNEL_OPENED` `EV_CHANNEL_OPEN_FAILED` `EV_DATA` `EV_EXTENDED_DATA` `EV_EOF` `EV_CLOSE` `EV_REQUEST` `EV_REQUEST_REPLY` `EV_EXIT_STATUS` `EV_EXIT_SIGNAL` `EV_WINDOW` `EV_GLOBAL_REQUEST` `EV_GLOBAL_REPLY` `EV_DISCONNECT` `EV_HOST_KEY` `EV_HOST_KEY_UNKNOWN` `EV_PASSWORD_NEEDED` `ST_VERSION` `ST_KEX` `ST_SERVICE` `ST_AUTH` `ST_CONNECTED` `ST_CLOSED` `ST_FAILED` `CHANNEL_WINDOW` `CHANNEL_MAX_PACKET` `MAX_CHANNELS` `MAX_PACKETS` `HOST_KEY_OK` `HOST_KEY_UNKNOWN` `HOST_KEY_CHANGED` `HOST_KEY_REVOKED` `HOST_KEY_MISMATCH` `OPEN_ADMINISTRATIVELY_PROHIBITED` `OPEN_CONNECT_FAILED` `OPEN_UNKNOWN_CHANNEL_TYPE` `OPEN_RESOURCE_SHORTAGE`; `client_config` `add_key` `set_password` `server_config` `add_host_key` `client` `server` `connected` `failed` `closed` `disconnect_reason` `disconnect_message` `peer_version` `session_id` `host_key` `kex_name` `host_key_alg` `ciphers` `macs` `strict_kex` `user` `next_event` `disconnect` `start` `client_start` `server_start` `host_key_accept` `known_host_name` `known_host_status` `known_kind` `host_key_text` `check_host_key` `known_hosts_line` `client_password` `open_session` `channel_accept` `channel_reject` `channel_send` `channel_send_stderr` `channel_eof` `channel_close` `exec` `shell` `subsystem` `setenv` `request_pty` `window_change` `exit_status` `channel_reply` `channel_hold_window` `channel_consumed` `channel_window` `global_reply` `open_direct_tcpip` `tcpip_forward` `open_forwarded_tcpip` `handle_message` `feed` `client_feed` `server_feed`
- **`crypto.ssh.kex`**: types `Kex`; constants `KEX_ALGS` `KEX_SUPPORTED` `KEX_MLKEM768X25519` `KEX_CURVE25519` `KEX_ECDH` `KEX_DH`; `kex_method` `kex_keygen` `kex_client_secret` `kex_server_secret` `exchange_hash` `derive_key`
- **`crypto.ssh.keys`**: types `PublicKey` `PrivateKey` `AuthorizedKey`; constants `SIG_ED25519` `SIG_ECDSA_P256` `SIG_ECDSA_P384` `SIG_ECDSA_P521` `SIG_RSA_SHA256` `SIG_RSA_SHA512` `SIG_RSA_SHA1` `OPENSSH_MAGIC` `KEY_FILE_OK` `KEY_FILE_MALFORMED` `KEY_FILE_UNSUPPORTED` `KEY_FILE_ENCRYPTED` `KEY_FILE_BAD_PASSPHRASE` `KEY_FILE_CIPHERS` `KEY_FILE_CIPHER` `KEY_FILE_ROUNDS`; `key_type` `sig_fits` `parse_public_key` `sign` `verify` `marshal_authorized_key` `parse_authorized_key` `fingerprint_sha256` `fingerprint_md5` `private_key` `no_private_key` `generate_key` `parse_private_key` `key_file_cipher` `parse_openssh_key` `marshal_private_key`
- **`crypto.ssh.sftp`**: types `SftpAttrs` `SftpMsg`; constants `SFTP_VERSION` `SFTP_MAX_PACKET` `SFTP_MAX_DATA` `FXP_INIT` `FXP_VERSION` `FXP_OPEN` `FXP_CLOSE` `FXP_READ` `FXP_WRITE` `FXP_LSTAT` `FXP_FSTAT` `FXP_SETSTAT` `FXP_FSETSTAT` `FXP_OPENDIR` `FXP_READDIR` `FXP_REMOVE` `FXP_MKDIR` `FXP_RMDIR` `FXP_REALPATH` `FXP_STAT` `FXP_RENAME` `FXP_READLINK` `FXP_SYMLINK` `FXP_STATUS` `FXP_HANDLE` `FXP_DATA` `FXP_NAME` `FXP_ATTRS` `FXP_EXTENDED` `FXP_EXTENDED_REPLY` `FXF_READ` `FXF_WRITE` `FXF_APPEND` `FXF_CREAT` `FXF_TRUNC` `FXF_EXCL` `SFTP_ATTR_SIZE` `SFTP_ATTR_UIDGID` `SFTP_ATTR_PERMISSIONS` `SFTP_ATTR_ACMODTIME` `SFTP_ATTR_EXTENDED` `FX_OK` `FX_EOF` `FX_NO_SUCH_FILE` `FX_PERMISSION_DENIED` `FX_FAILURE` `FX_BAD_MESSAGE` `FX_NO_CONNECTION` `FX_CONNECTION_LOST` `FX_OP_UNSUPPORTED` `S_IFMT` `S_IFDIR` `S_IFREG` `S_IFLNK`; `no_attrs` `perm_attrs` `is_dir_attrs` `is_reg_attrs` `is_link_attrs` `put_attrs` `get_attrs` `sftp_packet_len` `sftp_end` `sftp_req` `sftp_parse` `sftp_init` `sftp_path_req` `sftp_handle_req` `sftp_open` `sftp_read` `sftp_write` `sftp_setstat` `sftp_mkdir` `sftp_extended` `sftp_version` `sftp_status_text` `sftp_status` `sftp_status_message` `sftp_handle` `sftp_data` `sftp_attrs` `sftp_name_begin` `sftp_name_add` `sftp_name_end` `sftp_get_status` `sftp_extension` `sftp_longname`

<!-- /api-index -->
