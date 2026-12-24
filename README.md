# pqp -[ post-quantum privacy

`pqp` is a small OpenPGP tool that focuses on post-quantum cryptography as
specified by **RFC 9980**. Its command line follows GnuPG. If you know `gpg` you
already know `pqp`.

## Everyday use

Install or update it with Homebrew, on macOS and Linux:

```console
brew install flareita/tap/pqp
```

Programs for Windows, macOS and Linux are also on the
[releases page](https://github.com/flareita/pqp/releases), with `SHA256SUMS`.

```console
# 1. Create your key (you will be asked for a passphrase)
pqp --quick-generate-key 'Alice <alice@example.com>'

# 2. Share your public key and import your friend's
pqp -a --export alice@example.com -o alice.asc
pqp --import bob.asc

# 3. Sign a file and verify a signature
pqp -b -a contract.pdf                         # writes contract.pdf.asc
pqp --verify contract.pdf.asc contract.pdf

# 4. Encrypt a file for Bob and decrypt one sent to you
pqp -e -r bob@example.com photo.jpg            # writes photo.jpg.pqp
pqp -d -o photo.jpg photo.jpg.pqp

# 5. Or encrypt with just a password, no keys needed
pqp -c notes.txt                               # writes notes.txt.pqp
pqp -d -o notes.txt notes.txt.pqp
```

That is all most people need. The rest of this page covers the details.

## Algorithms

| What | Algorithm |
|---|---|
| Signatures | ML-DSA-65+Ed25519 (default), ML-DSA-87+Ed448, SLH-DSA-SHAKE-128s/128f/256s |
| Encryption | ML-KEM-768+X25519 (default), ML-KEM-1024+X448 |
| Data | AES-256-OCB, RFC 9580 SEIPDv2 (authenticated), hardware AES |
| Passwords (`-c`) | Argon2 (RFC 9106, 64 MiB), v6 SKESK, AES-256-OCB |
| Keys | OpenPGP v6 only |
| Hashes | SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512 |
| HMAC | the same five hashes |

The composite algorithms remain secure as long as either half holds. An
attacker must break both the post-quantum and the elliptic-curve component.

## What pqp refuses

* Keys that are not v6 or that contain any classical algorithm (RSA, DSA,
  ECDSA, EdDSA, ECDH, ElGamal, …), even as one subkey.
* SEIPDv1 (CFB + MDC), legacy SED and GnuPG's OCB format.
* Any cipher other than AES-256. AES-128 has only 64-bit security against
  Grover's algorithm.
* Old password messages (v4 SKESK with SEIPDv1) and fast password hashes
  (Simple or Salted S2K). `-c` writes RFC 9580 v6 SKESK with Argon2.
* Hashes shorter than 256 bits (MD5, SHA-1, RIPEMD-160, SHA-224).

## All commands

The commands and options have the same names as in GnuPG.

```console
# Keys
pqp --quick-generate-key 'Alice <alice@example.com>' ml-dsa-87+ed448 default 1y
pqp --generate-key                             # interactive
pqp -k                                         # list (shows expiry, EXPIRED, REVOKED)
pqp -K                                         # secret keys
pqp --fingerprint alice@example.com
pqp -a --export alice@example.com -o alice.asc
pqp -a --export-secret-keys alice@example.com -o alice-secret.asc
pqp --import bob.asc

# Encrypt, sign, decrypt
pqp -e -r bob@example.com message.txt          # -> message.txt.pqp
pqp -sea -r bob@example.com message.txt        # signed, armored -> message.txt.asc
pqp -d -o message.txt message.txt.pqp

# Password encryption
pqp -c message.txt                             # -> message.txt.pqp
pqp -c -s -a message.txt                       # signed, armored
pqp -c -e -r bob@example.com message.txt       # Bob's key or the password

# Signatures
pqp -b -a message.txt                          # detached -> message.txt.asc
pqp --verify message.txt.asc message.txt
pqp -s -o signed.pqp message.txt               # inline
pqp --verify -o content.txt signed.pqp

# Expiry and revocation
pqp --quick-set-expire <FINGERPRINT> 1y
pqp --generate-revocation alice@example.com -o alice.rev

# Hashes and HMAC
pqp --print-md SHA256 file.iso
pqp --print-mds file.iso
pqp --hmac SHA3-256 --hmac-key-file key.bin file.iso
```

### Key selection

* An e-mail address matches exactly: `-r bob@example.com`.
* 16 or more hex digits are a key ID or fingerprint prefix. For v6 keys the
  key ID is the first 16 digits. Shorter hex such as `0xABCD` is refused.
* Anything else matches a user-ID substring: `-r Bob`. Words such as `Ed` or
  `Ada` stay names. They are never treated as fingerprint fragments.
* An ambiguous name is an error. pqp never guesses and it prints every
  recipient it encrypts to.

### Expiry

New keys expire after 2 years by default. EXPIRE can be `1y`, `6m`, `90d`,
`2w`, `30` (days), `2028-12-31` or `never`.

```console
pqp --quick-set-expire <FINGERPRINT> 1y      # also works on an already expired key
pqp -a --export <FINGERPRINT> -o alice.asc   # then send the updated key
```

* Expired keys cannot sign and cannot be encrypted to.
* Expired keys can still decrypt. Old messages stay readable.
* A signature made **before** the key expired is still reported as good, with a
  note. A signature made after expiry is BAD.
* Importing an updated key merges it into the stored copy. The newest
  self-signature decides the expiry.

### Revocation

Key generation also stores a revocation certificate in
`~/.pqp/revocs/<FINGERPRINT>.rev`. Like GnuPG's, it is disarmed: delete the
`:` before `-----BEGIN` to use it. A fresh one can be made at any time:

```console
pqp --generate-revocation alice@example.com --revocation-reason 2 -o alice.rev
pqp --import alice.rev        # revokes the key, send it to your correspondents
```

A revoked key cannot sign and cannot be encrypted to. Its signatures are
reported as BAD. Importing an old copy of the key never removes a revocation.

### Password encryption

`-c` (`--symmetric`) encrypts with a password, as in GnuPG. AES-256 has
128-bit security against Grover's algorithm. A message protected by a strong
password is safe against quantum computers too.

* The password is asked twice. It cannot be empty.
* The key is derived with Argon2 (t=3, p=4, 64 MiB) and a random salt.
* `-c -e -r NAME` makes a message that opens with the recipient's key or
  with the password. `-c -s` also signs it.
* `-d` tries your secret keys first. If none of them fits and the message has
  a password, pqp asks for it.
* With `--passphrase`, `--passphrase-file` or `PQP_PASSPHRASE` the same value
  is the message password and the passphrase of the signing key.

### Hashes and HMAC

`--print-md` and `--print-mds` work as in GnuPG, with the same output format.
Scripts written for `gpg --print-md SHA256` work unchanged.

```console
$ pqp --print-md SHA256 abc.txt
abc.txt: BA7816BF 8F01CFEA 414140DE 5DAE2223 B00361A3 96177A9C B410FF61 F20015AD
```

* Algorithms: `SHA256`, `SHA384`, `SHA512`, `SHA3-256`, `SHA3-512`. Names are
  case-insensitive and dashes are optional.
* `--print-mds` (or `--print-md '*'`) prints all five.
* pqp reads stdin when no file is given or the file is `-`.
* A file that cannot be read is reported and skipped. The exit status is then 2.

note: GnuPG has no HMAC command. `--hmac` is a pqp extension with the same output 
format as `--print-md`.

```console
head -c 32 /dev/urandom > key.bin
pqp --hmac SHA256 --hmac-key-file key.bin file.iso
pqp --hmac SHA3-256 --hmac-key-file key.bin file.iso
```

* The key is the whole file, byte for byte. A trailing newline is part of the
  key. `echo secret > key.bin` gives a different key than `printf secret`.
* `--hmac-key-file -` reads the key from stdin. The data must then come from
  files.
* Keys of any length are accepted. A key shorter than the hash output (32
  bytes for the 256-bit hashes) works but pqp prints a warning. A key longer
  than the hash block is hashed first (RFC 2104) and adds no strength.

### Passphrases

* Sources: `--passphrase-file FILE` (first line), `PQP_PASSPHRASE` or
  `--passphrase` (visible in the process list). If none is given, pqp prompts
  on the terminal. `--passphrase-file` cannot be combined with the other two.
* The same sources give the message password for `-c` and `-d`.
* In `--batch` mode a new key requires a passphrase. Use `--passphrase ''`
  to create an unprotected key on purpose.
* Secret keys are protected with AES-256-OCB and Argon2 (RFC 9106 parameters:
  t=3, p=4, 64 MiB).

### Keyring

The keyring is `~/.pqp`. Change it with `--homedir DIR` or `PQP_HOME`.
Directories are created with mode 0700. pqp refuses an existing directory that
other users can access. It never changes the permissions of an existing directory.

### Output files

Files are written with mode 0600 through a temporary file and an atomic
rename. An existing file is overwritten only with `--yes`. Without `-o`,
output names follow GnuPG with one change: encrypted and signed files end
in `.pqp` instead of `.gpg`. Armored output ends in `.asc` and binary detached
signatures in `.sig`. stdin goes to stdout.

### Exit status (as in GnuPG)

| Code | Meaning |
|---:|---|
| 0 | success, a signature (if present) is good |
| 1 | BAD signature (wrong data, revoked key, made after expiry, …) |
| 2 | error or a signature that cannot be checked (unknown key) |

`-d` always writes the plaintext, because its integrity is guaranteed by the
AEAD tag. The exit status tells whether the **sender** is authenticated. A
message without a signature exits 0, with a note that its sender is not
authenticated.

## Build

```console
cargo build --release
./target/release/pqp --version
```

`build.py` cross-compiles release binaries for Windows, macOS and Linux.

`--version` shows the AES backend in use. On Apple Silicon it uses the ARMv8
Crypto Extensions. On x86-64 it uses AES-NI. Both are detected at runtime.

## Security notes

* This is a small tool built on [rPGP](https://crates.io/crates/pgp) 0.23 with
  the `pqc` feature (`ml-dsa 0.1.3`, `ml-kem 0.3.7`, `slh-dsa 0.2.0`). None of
  these has an independent audit.
* There is no web of trust. Whoever controls your keyring decides who
  "Bob" is. Check fingerprints out of band.
* OpenPGP does not hide metadata such as recipient key IDs and message size.
* Files are read whole into memory. Decompressed content is capped at 1 GiB.
  Hashes and HMACs are streamed. Files of any size work.

## Interoperability

Tested against `rsop` 0.12 (RFC 9980 profile) in both directions: encryption,
decryption, signature creation and verification. The test suite includes
the ML-DSA-65/87 vectors from RFC 9980 Appendix A. GnuPG 2.5 cannot
interoperate, because it uses the LibrePGP Kyber encoding rather than RFC 9980.

Password messages written by `pqp -c` decrypt with Sequoia `sq` 1.3.1. `sq`
itself still writes password-only messages as v4 SKESK with SEIPDv1, which
pqp refuses.

## Tests

```console
cargo test
```

The tests cover the ML-DSA-65/87 vectors from RFC 9980 Appendix A and the full
flow between two keyrings.
They also cover tamper detection, expired keys (with a simulated clock that is
only compiled into debug builds), revocation, strict key selection, passphrase
handling, password encryption, file permissions and the rejection of
classical keys, SEIPDv1, fast password hashes and AES-128. Hashes are checked against the FIPS 180-4 and FIPS 202 examples. HMAC
is checked against RFC 4231 and the NIST HMAC-SHA3 examples.

## Layout

```
src/main.rs      GnuPG-style command line, output and exit status
src/keyring.rs   storage, lookup, PQ-only policy, expiry and revocation, merging
src/ops.rs       keygen, expiry, revocation, sign/verify, encrypt/decrypt, passwords
src/checksum.rs  hashes and HMAC, GnuPG --print-md format
src/util.rs      files, passphrases, dates
src/suite.rs     RFC 9980 suites
src/accel.rs     AES backend report
```

## License

pqp is written by [flare](https://github.com/flareita).

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

The Rust crates linked into the binary keep their own licenses. The full
texts are reproduced in [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).
