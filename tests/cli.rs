// Copyright 2026 flare
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use tempfile::TempDir;

const YEAR: u64 = 365 * 86_400;

struct Env {
    home: TempDir,
    work: TempDir,
    now: Option<u64>,
}

impl Env {
    fn new() -> Self {
        Self {
            home: TempDir::new().unwrap(),
            work: TempDir::new().unwrap(),
            now: None,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pqp"));
        command
            .arg("--homedir")
            .arg(self.home.path().join("ring"))
            .arg("--batch")
            .env_remove("PQP_HOME")
            .env_remove("PQP_PASSPHRASE")
            .env_remove("PQP_TEST_NOW")
            .args(args);
        if let Some(now) = self.now {
            command.env("PQP_TEST_NOW", now.to_string());
        }
        command.output().expect("running pqp")
    }

    fn ok(&self, args: &[&str]) -> Output {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "pqp {args:?} failed ({:?})\nstdout: {}\nstderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn fails(&self, args: &[&str], code: i32, needle: &str) -> String {
        let output = self.run(args);
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert_eq!(
            output.status.code(),
            Some(code),
            "pqp {args:?}: expected exit {code}\nstderr: {stderr}"
        );
        assert!(
            stderr.contains(needle),
            "pqp {args:?}: stderr lacks {needle:?}:\n{stderr}"
        );
        stderr
    }

    fn file(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.work.path().join(name);
        fs::write(&path, bytes).unwrap();
        s(&path)
    }

    fn path(&self, name: &str) -> String {
        s(&self.work.path().join(name))
    }

    fn keygen(&self, uid: &str, expire: &str) {
        self.ok(&[
            "--passphrase",
            "",
            "--quick-generate-key",
            uid,
            "default",
            "default",
            expire,
        ]);
    }

    fn fingerprint(&self, name: &str) -> String {
        let listing = String::from_utf8(self.ok(&["-k", name]).stdout).unwrap();
        listing
            .lines()
            .nth(1)
            .expect("fingerprint line")
            .trim()
            .to_string()
    }
}

fn s(path: &Path) -> String {
    path.to_str().unwrap().to_string()
}

fn fixture(name: &str) -> String {
    s(&Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Alice and Bob in separate keyrings, each knowing the other's public key.
fn alice_and_bob() -> (Env, Env) {
    let alice = Env::new();
    let bob = Env::new();
    alice.keygen("Alice <alice@example.com>", "1y");
    bob.keygen("Bob <bob@example.com>", "1y");
    let alice_pub = alice.path("alice.asc");
    let bob_pub = bob.path("bob.asc");
    alice.ok(&["-a", "--export", "alice@example.com", "-o", &alice_pub]);
    bob.ok(&["-a", "--export", "bob@example.com", "-o", &bob_pub]);
    alice.ok(&["--import", &bob_pub]);
    bob.ok(&["--import", &alice_pub]);
    (alice, bob)
}

#[test]
fn rfc9980_test_vectors() {
    for (alg, message) in [("65", "Testing\n"), ("87", "Testing\n")] {
        let env = Env::new();
        let data = env.file("msg.txt", message.as_bytes());
        env.ok(&[
            "--import",
            &fixture(&format!("v6-mldsa-{alg}-sample-sk.asc")),
        ]);
        env.ok(&[
            "--verify",
            &fixture(&format!("v6-mldsa-{alg}-sample-signature.asc")),
            &data,
        ]);
        let out = env.path("out.txt");
        env.ok(&[
            "-d",
            "-o",
            &out,
            &fixture(&format!("v6-mldsa-{alg}-sample-message.asc")),
        ]);
        assert_eq!(fs::read_to_string(&out).unwrap(), message);

        let tampered = env.file("tampered.txt", b"Testing?\n");
        env.fails(
            &[
                "--verify",
                &fixture(&format!("v6-mldsa-{alg}-sample-signature.asc")),
                &tampered,
            ],
            1,
            "BAD signature",
        );
    }
}

#[test]
fn sign_encrypt_decrypt_verify_between_keyrings() {
    let (alice, bob) = alice_and_bob();
    let message = alice.file("message.txt", b"post-quantum hello\n");

    // Sign + encrypt (GnuPG default output name: message.txt.asc with -a).
    let out = alice.ok(&["-sea", "-r", "bob@example.com", &message]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("encrypting to") && stderr.contains("Bob <bob@example.com>"));
    let encrypted = fs::read(format!("{message}.asc")).unwrap();
    assert!(encrypted.starts_with(b"-----BEGIN PGP MESSAGE-----"));

    let ciphertext = bob.file("message.asc", &encrypted);
    let plain = bob.path("plain.txt");
    let out = bob.ok(&["-d", "-o", &plain, &ciphertext]);
    assert_eq!(fs::read(&plain).unwrap(), b"post-quantum hello\n");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Good signature from") && stderr.contains("Alice"),
        "{stderr}"
    );

    // Alice cannot read it: it is encrypted to Bob only.
    alice.fails(
        &["-d", "-o", &alice.path("x"), &format!("{message}.asc")],
        2,
        "no secret key",
    );

    // Detached and inline signatures.
    alice.ok(&["-b", &message]);
    let sig = bob.file("message.sig", &fs::read(format!("{message}.sig")).unwrap());
    let data = bob.file("message.txt", b"post-quantum hello\n");
    bob.ok(&["--verify", &sig, &data]);
    let wrong = bob.file("wrong.txt", b"post-quantum bye\n");
    bob.fails(&["--verify", &sig, &wrong], 1, "BAD signature");

    alice.ok(&["-s", "-a", "-o", &alice.path("inline.asc"), &message]);
    let inline = bob.file("inline.asc", &fs::read(alice.path("inline.asc")).unwrap());
    let content = bob.path("content.txt");
    bob.ok(&["--verify", "-o", &content, &inline]);
    assert_eq!(fs::read(&content).unwrap(), b"post-quantum hello\n");
}

#[test]
fn unsigned_and_unknown_signatures_are_reported() {
    let (alice, bob) = alice_and_bob();
    let carol = Env::new();
    carol.keygen("Carol <carol@example.com>", "1y");
    let bob_pub = carol.file("bob.asc", &fs::read(bob.path("bob.asc")).unwrap());
    carol.ok(&["--import", &bob_pub]);

    // Signed by Carol, whom Bob does not know: plaintext, but exit status 2.
    let message = carol.file("m.txt", b"from carol\n");
    carol.ok(&[
        "-se",
        "-r",
        "bob@example.com",
        "-o",
        &carol.path("m.pqp"),
        &message,
    ]);
    let ciphertext = bob.file("m.pqp", &fs::read(carol.path("m.pqp")).unwrap());
    bob.fails(
        &["-d", "-o", &bob.path("m.txt"), &ciphertext],
        2,
        "no public key",
    );

    // Not signed: decrypts with exit 0 and a note.
    let message = alice.file("u.txt", b"unsigned\n");
    alice.ok(&[
        "-e",
        "-r",
        "bob@example.com",
        "-o",
        &alice.path("u.pqp"),
        &message,
    ]);
    let ciphertext = bob.file("u.pqp", &fs::read(alice.path("u.pqp")).unwrap());
    let out = bob.ok(&["-d", "-o", &bob.path("u.txt"), &ciphertext]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("not signed"));
}

#[test]
fn tampered_ciphertext_is_rejected() {
    let (alice, bob) = alice_and_bob();
    let message = alice.file("m.txt", b"integrity matters\n");
    alice.ok(&[
        "-e",
        "-r",
        "bob@example.com",
        "-o",
        &alice.path("m.pqp"),
        &message,
    ]);
    let mut ciphertext = fs::read(alice.path("m.pqp")).unwrap();
    let last = ciphertext.len() - 1;
    ciphertext[last] ^= 1; // the final AEAD tag
    let tampered = bob.file("m.pqp", &ciphertext);
    let out = bob.run(&["-d", "-o", &bob.path("m.txt"), &tampered]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        !Path::new(&bob.path("m.txt")).exists(),
        "plaintext released"
    );
}

#[test]
fn expired_keys_cannot_sign_or_receive_but_old_signatures_stay_good() {
    let (mut alice, mut bob) = alice_and_bob();
    let message = alice.file("m.txt", b"signed while valid\n");
    alice.ok(&["-b", &message]);
    let sig = bob.file("m.txt.sig", &fs::read(format!("{message}.sig")).unwrap());
    let data = bob.file("m.txt", b"signed while valid\n");

    // Two years later both 1-year keys have expired.
    let later = now() + 2 * YEAR;
    alice.now = Some(later);
    bob.now = Some(later);

    let listing = String::from_utf8(alice.ok(&["-k"]).stdout).unwrap();
    assert!(listing.contains("EXPIRED"), "{listing}");
    alice.fails(
        &["-b", "-o", &alice.path("late.sig"), &message],
        2,
        "EXPIRED",
    );
    alice.fails(
        &[
            "-e",
            "-r",
            "bob@example.com",
            "-o",
            &alice.path("x.pqp"),
            &message,
        ],
        2,
        "EXPIRED",
    );

    let out = bob.ok(&["--verify", &sig, &data]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Good signature") && stderr.contains("expired"),
        "{stderr}"
    );

    // Extending the expiry makes the key usable again, and the update
    // propagates through export/import.
    let fingerprint = alice.fingerprint("alice@example.com");
    alice.ok(&["--quick-set-expire", &fingerprint, "3y"]);
    alice.ok(&["-b", "-o", &alice.path("new.sig"), &message]);
    alice.ok(&[
        "-a",
        "--export",
        &fingerprint,
        "-o",
        &alice.path("alice2.asc"),
    ]);
    let update = bob.file("alice2.asc", &fs::read(alice.path("alice2.asc")).unwrap());
    let out = bob.ok(&["--import", &update]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("updated"));
    let new_sig = bob.file("new.sig", &fs::read(alice.path("new.sig")).unwrap());
    bob.ok(&["--verify", &new_sig, &data]);
}

#[test]
fn revocation_certificate_disables_a_key() {
    let (alice, bob) = alice_and_bob();
    let fingerprint = alice.fingerprint("alice@example.com");
    let message = alice.file("m.txt", b"before revocation\n");
    alice.ok(&["-b", &message]);

    // The certificate stored at key generation revokes the key.
    let revocation = alice
        .home
        .path()
        .join("ring/revocs")
        .join(format!("{fingerprint}.rev"));
    let stored = fs::read_to_string(revocation).unwrap();
    // Disarmed: importing it as stored does nothing.
    let disarmed = bob.file("disarmed.rev", stored.as_bytes());
    bob.fails(
        &["--import", &disarmed],
        2,
        "not a post-quantum OpenPGP key",
    );
    let armed = stored.replace(":-----BEGIN", "-----BEGIN");
    let revocation = bob.file("alice.rev", armed.as_bytes());
    let out = bob.ok(&["--import", &revocation]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("REVOKED"));

    let data = bob.file("m.txt", b"before revocation\n");
    bob.fails(&["-e", "-r", "alice@example.com", &data], 2, "REVOKED");
    let sig = bob.file("m.sig", &fs::read(format!("{message}.sig")).unwrap());
    bob.fails(&["--verify", &sig, &data], 1, "REVOKED");

    // Re-importing the old certificate does not undo the revocation.
    let old = bob.file("alice-old.asc", &fs::read(alice.path("alice.asc")).unwrap());
    bob.ok(&["--import", &old]);
    let listing = String::from_utf8(bob.ok(&["-k", "alice@example.com"]).stdout).unwrap();
    assert!(listing.contains("REVOKED"), "{listing}");

    // Alice can also make a fresh one on demand.
    let out = alice.ok(&[
        "--generate-revocation",
        &fingerprint,
        "--revocation-reason",
        "2",
    ]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("BEGIN PGP SIGNATURE"));
}

#[test]
fn key_selection_is_strict() {
    let env = Env::new();
    env.keygen("Ed <ed@example.com>", "1y");
    env.keygen("Edward <edward@example.com>", "1y");
    let data = env.file("m.txt", b"x");

    // "ed" is a user ID substring, never a fingerprint fragment.
    env.fails(&["-e", "-r", "ed", &data], 2, "ambiguous");
    // An e-mail address matches exactly.
    env.ok(&[
        "-e",
        "-r",
        "ed@example.com",
        "-o",
        &env.path("m.pqp"),
        &data,
    ]);
    // Short hex fragments are not accepted as key IDs.
    env.fails(&["-e", "-r", "0xABCD", &data], 2, "too short");
    // A key ID (first 16 hex digits of the v6 fingerprint) works.
    let fingerprint = env.fingerprint("edward@example.com");
    env.ok(&[
        "-e",
        "-r",
        &fingerprint[..16],
        "-o",
        &env.path("m2.pqp"),
        &data,
    ]);
}

#[test]
fn passphrases_and_files_are_handled_safely() {
    let env = Env::new();
    // Batch key generation without a passphrase must be explicit.
    env.fails(
        &["--quick-generate-key", "Dana <dana@example.com>"],
        2,
        "passphrase is required",
    );
    env.ok(&[
        "--passphrase",
        "correct horse",
        "--quick-generate-key",
        "Dana <dana@example.com>",
    ]);
    let data = env.file("m.txt", b"protected\n");
    env.fails(&["-b", &data], 2, "passphrase is required");
    env.fails(
        &["--passphrase", "wrong", "-b", &data],
        2,
        "wrong passphrase",
    );
    let passfile = env.file("pass", b"correct horse\n");
    env.ok(&["--passphrase-file", &passfile, "-b", &data]);

    // Existing outputs are not overwritten without --yes; files are 0600.
    env.fails(
        &["--passphrase-file", &passfile, "-b", &data],
        2,
        "already exists",
    );
    env.ok(&["--passphrase-file", &passfile, "--yes", "-b", &data]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(format!("{data}.sig"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let exported = env.path("secret.asc");
        env.ok(&["--export-secret-keys", "-a", "-o", &exported]);
        let mode = fs::metadata(&exported).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[cfg(unix)]
#[test]
fn unsafe_home_directory_is_refused_not_chmodded() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    let home = env.home.path().join("ring");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
    env.fails(&["-k"], 2, "unsafe permissions");
    let mode = fs::metadata(&home).unwrap().permissions().mode();
    assert_eq!(
        mode & 0o777,
        0o755,
        "pqp must not chmod an existing directory"
    );
}

#[test]
fn removed_classical_options_are_rejected() {
    let env = Env::new();
    let data = env.file("m.txt", b"x");
    for option in ["--rfc4880", "--cipher-algo"] {
        let out = env.run(&[option, &data]);
        assert!(!out.status.success(), "{option} was accepted");
    }
}

#[test]
fn version_reports_algorithms_and_aes_backend() {
    let env = Env::new();
    let out = String::from_utf8(env.ok(&["--version"]).stdout).unwrap();
    assert!(out.contains("pqp (post-quantum privacy)"));
    assert!(out.contains("AES-256-OCB"));
    assert!(out.contains("ML-KEM-768+X25519"));
    if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
        assert!(out.contains("hardware"), "{out}");
    }
}

#[test]
fn message_digests_follow_gnupg_print_md() {
    let env = Env::new();
    let file = env.file("abc.txt", b"abc");
    // Same layout as gpg: the hash wraps before column 80, under the first group.
    let output = env.ok(&["--print-md", "sha256", &file]);
    let pad = " ".repeat(file.len() + 2);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!(
            "{file}: BA7816BF 8F01CFEA 414140DE 5DAE2223 B00361A3 96177A9C\n\
             {pad}B410FF61 F20015AD\n"
        )
    );
    let output = env.ok(&["--print-md", "SHA256", "-"]);
    assert!(output.stdout.starts_with(b"E3B0C442 98FC1C14"));

    let output = env.ok(&["--print-mds", &file]);
    let text = String::from_utf8(output.stdout).unwrap();
    for label in [
        "SHA256 = ",
        "SHA384 = ",
        "SHA512 = ",
        "SHA3-256 = ",
        "SHA3-384 = ",
        "SHA3-512 = ",
    ] {
        assert!(text.contains(label), "missing {label}:\n{text}");
    }
    assert!(
        !text.contains("SHA224") && !text.contains("SHA1 "),
        "{text}"
    );

    env.fails(&["--print-md", "SHA1", &file], 2, "legacy");
    env.fails(&["--print-md", "SHA224", &file], 2, "256-bit");
    let output = env.run(&["--print-md", "SHA3-256", &file, &env.path("missing")]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("3A985DA7 4FE225B2")
    );
}

#[test]
fn hmac_uses_the_key_file_byte_for_byte() {
    let env = Env::new();
    let data = env.file("data.txt", b"Hi There");
    let key = env.file("key.bin", &[0x0b; 20]);
    let output = env.ok(&["--hmac", "SHA256", "--hmac-key-file", &key, &data]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("B0344C61 D8DB3853 5CA8AFCE AF0BF12B"),
        "{text}"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("needs at least 32"));

    let key = env.file("key3.bin", &(0u8..32).collect::<Vec<_>>());
    let data = env.file("sample.txt", b"Sample message for keylen<blocklen");
    let output = env.ok(&["--hmac", "SHA3-256", "--hmac-key-file", &key, &data]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("4FE8E202 C4F058E8 DDDC23D8 C34E4673"),
        "{text}"
    );
    assert!(output.stderr.is_empty());

    env.fails(&["--hmac", "SHA256", &data], 2, "--hmac-key-file");
    env.fails(
        &["--hmac-key-file", &key, "--print-md", "SHA256", &data],
        2,
        "needs --hmac",
    );
    let empty = env.file("empty.bin", b"");
    env.fails(
        &["--hmac", "SHA256", "--hmac-key-file", &empty, &data],
        2,
        "empty",
    );
    env.fails(&["--hmac", "SHA256", "--hmac-key-file", "-"], 2, "stdin");
}

#[test]
fn password_encryption_like_gpg_symmetric() {
    let (alice, bob) = alice_and_bob();
    let message = alice.file("secret.txt", b"quantum-safe with a password\n");

    // -c alone: password only, GnuPG output name.
    alice.ok(&["--passphrase", "correct horse", "-c", &message]);
    let encrypted = fs::read(format!("{message}.pqp")).unwrap();
    let copy = bob.file("secret.pqp", &encrypted);
    let plain = bob.path("plain.txt");
    let out = bob.ok(&["--passphrase", "correct horse", "-d", "-o", &plain, &copy]);
    assert_eq!(fs::read(&plain).unwrap(), b"quantum-safe with a password\n");
    assert!(String::from_utf8_lossy(&out.stderr).contains("message password"));
    bob.fails(
        &["--passphrase", "wrong", "-d", "-o", &bob.path("x"), &copy],
        2,
        "wrong password",
    );
    bob.fails(
        &["-d", "-o", &bob.path("y"), &copy],
        2,
        "encrypted with a password",
    );

    // -c -s: signed by Alice (her key is unprotected, the password unlocks nothing else).
    let signed = alice.path("signed.asc");
    alice.ok(&[
        "--passphrase",
        "pw",
        "-c",
        "-s",
        "-a",
        "-o",
        &signed,
        &message,
    ]);
    let copy = bob.file("signed.asc", &fs::read(&signed).unwrap());
    let out = bob.ok(&[
        "--passphrase",
        "pw",
        "-d",
        "-o",
        &bob.path("signed.txt"),
        &copy,
    ]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("Good signature from"));

    // -c -e -r: Bob opens it with his key, anyone else with the password.
    let both = alice.path("both.pqp");
    alice.ok(&[
        "--passphrase",
        "pw",
        "-c",
        "-e",
        "-r",
        "bob@example.com",
        "-o",
        &both,
        &message,
    ]);
    let copy = bob.file("both.pqp", &fs::read(&both).unwrap());
    let out = bob.ok(&["-d", "-o", &bob.path("both-bob.txt"), &copy]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("decrypted with"));
    let stranger = Env::new();
    let copy = stranger.file("both.pqp", &fs::read(&both).unwrap());
    stranger.ok(&[
        "--passphrase",
        "pw",
        "-d",
        "-o",
        &stranger.path("both.txt"),
        &copy,
    ]);
    assert_eq!(
        fs::read(stranger.path("both.txt")).unwrap(),
        b"quantum-safe with a password\n"
    );

    alice.fails(
        &["--passphrase", "", "-c", "-o", &alice.path("e"), &message],
        2,
        "empty",
    );
    alice.fails(
        &["--passphrase", "pw", "-c", "-b", &message],
        2,
        "--detach-sign",
    );
    alice.fails(
        &[
            "--passphrase",
            "pw",
            "-c",
            "-r",
            "bob@example.com",
            &message,
        ],
        2,
        "needs --encrypt",
    );
    alice.fails(
        &["-c", "-o", &alice.path("n"), &message],
        2,
        "needs a password",
    );
}
