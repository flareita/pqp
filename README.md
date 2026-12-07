# pqp -[ post-quantum privacy

`pqp` is a small OpenPGP tool that only uses  **post-quantum cryptography** as
specified by **RFC 9980**. Its command line follows GnuPG so the usual
`-e -d -s -b --verify -r -u -a -o` commands work as expected but its formats don't, nothing classical or legacy is accepted.

| What | Algorithm |
|---|---|
| Signatures | ML-DSA-65+Ed25519 (default), ML-DSA-87+Ed448, SLH-DSA-SHAKE-128s/128f/256s |
| Encryption | ML-KEM-768+X25519 (default), ML-KEM-1024+X448 |
| Data | AES-256-OCB, RFC 9580 SEIPDv2 (authenticated), hardware AES |
| Keys | OpenPGP v6 only |

The composite algorithms remain secure as long as either half holds, an
attacker must break both the post-quantum and the elliptic-curve component.

## What pqp refuses

- Keys that are not v6, or that contain any classical algorithm (RSA, DSA,
  ECDSA, EdDSA, ECDH, ElGamal, …), even as one subkey.
- SEIPDv1 (CFB + MDC), legacy SED, and GnuPG's OCB format.
- Any cipher other than AES-256 (AES-128 has only 64-bit security against
  Grover's algorithm).
- Password-only (symmetric) messages. `-c`/`--symmetric` does not exist.

## Build

```console
cargo build --release
./target/release/pqp --version
```
I also provided a script that cross-compiles for win/mac/linux  


`--version` shows the AES backend in use. On Apple Silicon it uses the ARMv8
Crypto Extensions, and on x86-64 it uses AES-NI. Both are detected at runtime.
`.cargo/config.toml` enables the ARMv8 code path.

The keyring is `~/.pqp`, or `--homedir DIR` / `PQP_HOME`. Directories are
created with mode 0700. pqp refuses an existing directory that other users can
access, and it never changes the permissions of an existing directory.

## Usage

```console
# Key with the default suite and a 2-year validity (default)
pqp --quick-generate-key 'Alice <alice@example.com>'
pqp --quick-generate-key 'Alice <alice@example.com>' ml-dsa-87+ed448 default 1y
pqp --generate-key                         # interactive

# Keys
pqp -k                                     # list (shows expiry / EXPIRED / REVOKED)
pqp -K                                     # secret keys
pqp -a --export alice@example.com -o alice.asc
pqp --import bob.asc

# Encrypt (and sign) / decrypt
pqp -e -r bob@example.com message.txt          # -> message.txt.gpg
pqp -sea -r bob@example.com message.txt        # signed, armored -> message.txt.asc
pqp -d -o message.txt message.txt.gpg

# Signatures
pqp -b -a message.txt                          # detached -> message.txt.asc
pqp --verify message.txt.asc message.txt
pqp -s -o signed.gpg message.txt               # inline
pqp --verify -o content.txt signed.gpg
```

### Key selection

- An e-mail address matches exactly: `-r bob@example.com`.
- 16 or more hex digits are a key ID or fingerprint prefix (for v6 keys,
  the key ID is the first 16 digits). Shorter hex such as `0xABCD` is refused.
- Anything else matches a user-ID substring: `-r Bob`. Words such as `Ed` or
  `Ada` stay names; they are never treated as fingerprint fragments.
- An ambiguous name is an error. pqp never guesses, and it prints every
  recipient it encrypts to.

### Expiry

New keys expire after 2 years by default. EXPIRE can be `1y`, `6m`, `90d`,
`2w`, `30` (days), `2028-12-31`, or `never`.

```console
pqp --quick-set-expire <FINGERPRINT> 1y      # also works on an already expired key
pqp -a --export <FINGERPRINT> -o alice.asc   # then send the updated key
```

- Expired keys cannot sign and cannot be encrypted to.
- Expired keys can still decrypt, so old messages stay readable.
- A signature made **before** the key expired is still reported as good, with a
  note. A signature made after expiry is BAD.
- Importing an updated key merges it into the stored copy. The newest
  self-signature decides the expiry.

### Revocation

Key generation also stores a revocation certificate in
`~/.pqp/revocs/<FINGERPRINT>.rev`. Like GnuPG's, it is disarmed: delete the
`:` before `-----BEGIN` to use it. A fresh one can be made at any time:

```console
pqp --generate-revocation alice@example.com --revocation-reason 2 -o alice.rev
pqp --import alice.rev        # revokes the key; send it to your correspondents
```

A revoked key cannot sign, cannot be encrypted to, and its signatures are
reported as BAD. Importing an old copy of the key never removes a revocation.

### Passphrases

- Sources: `--passphrase-file FILE` (first line), `PQP_PASSPHRASE`, or
  `--passphrase` (visible in the process list). If none is given, pqp prompts
  on the terminal. `--passphrase-file` cannot be combined with the other two.
- In `--batch` mode a new key requires a passphrase. Use `--passphrase ''`
  to create an unprotected key on purpose.
- Secret keys are protected with AES-256-OCB and Argon2 (RFC 9106 parameters:
  t=3, p=4, 64 MiB).

### Output files

Files are written with mode 0600 through a temporary file and an atomic
rename. An existing file is overwritten only with `--yes`. Without `-o`,
output names follow GnuPG (`.gpg`, `.asc`, `.sig`), and stdin goes to stdout.

### Exit status (as in GnuPG)

| Code | Meaning |
|---:|---|
| 0 | success; a signature, if present, is good |
| 1 | BAD signature (wrong data, revoked key, made after expiry, …) |
| 2 | error, or a signature that cannot be checked (unknown key) |

`-d` always writes the plaintext, because its integrity is guaranteed by the
AEAD tag. The exit status tells whether the **sender** is authenticated. A
message without a signature exits 0, with a note that its sender is not
authenticated.

## Security notes

- This is a small tool built on [rPGP](https://crates.io/crates/pgp) 0.21 with
  the `pqc` feature (`ml-dsa 0.0.4`, `ml-kem 0.2.3`, `slh-dsa 0.0.3`). None of
  these has an independent audit.
- There is no web of trust. Whoever controls your keyring decides who
  "Bob" is, so check fingerprints out of band.
- OpenPGP does not hide metadata such as recipient key IDs and message size.
- Files are read whole into memory. Decompressed content is capped at 1 GiB.

## Interoperability

Tested against `rsop` 0.12 (RFC 9980 profile) in both directions: encryption,
decryption, and signature creation and verification. The test suite includes
the ML-DSA-65/87 vectors from RFC 9980 Appendix A. GnuPG 2.5 cannot
interoperate, because it uses the LibrePGP Kyber encoding rather than RFC 9980.

## Tests

```console
cargo test
```

The tests cover the ML-DSA-65/87 vectors from RFC 9980 Appendix A and the full
flow between two keyrings.
They also cover tamper detection, expired keys (with a simulated clock that is
only compiled into debug builds), revocation, strict key selection, passphrase
handling, file permissions, and the rejection of classical keys, SEIPDv1 and
AES-128.

## Layout

```
src/main.rs     GnuPG-style command line, output and exit status
src/keyring.rs  storage, lookup, PQ-only policy, expiry and revocation, merging
src/ops.rs      keygen, expiry, revocation, sign/verify, encrypt/decrypt
src/util.rs     files, passphrases, dates
src/suite.rs    RFC 9980 suites
src/accel.rs    AES backend report
```

## License

pqp is written by [flare](https://github.com/flareita).

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

The Rust crates linked into the binary keep their own licenses; the full
texts are reproduced in [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).
