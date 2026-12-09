// Copyright 2026 flare
// SPDX-License-Identifier: MIT OR Apache-2.0

//! pqp — post-quantum privacy.
//!
//! RFC 9980 post-quantum OpenPGP with a GnuPG-style command line.  Only v6
//! keys with ML-DSA/SLH-DSA signatures and ML-KEM encryption are accepted,
//! and data is encrypted only with AES-256-OCB (RFC 9580 SEIPDv2).

mod accel;
mod checksum;
mod keyring;
mod ops;
mod suite;
mod util;

use anyhow::{Context, Result, bail};
use clap::{ArgAction, Parser};
use pgp::{
    packet::{RevocationCode, Signature, SignatureType},
    types::KeyDetails,
};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use crate::{
    keyring::{ImportOutcome, KeyEntry, Keyring},
    ops::{GoodSignature, SignatureProblem, Unlock},
    suite::Suite,
};

/// pqp — post-quantum privacy (RFC 9980 OpenPGP, GnuPG-style command line)
#[derive(Parser, Debug)]
#[command(
    name = "pqp",
    disable_version_flag = true,
    about = "pqp — post-quantum privacy: RFC 9980 OpenPGP with a GnuPG-style command line",
    after_help = "Examples:\n  \
        pqp --quick-generate-key 'Alice <alice@example.com>' default default 2y\n  \
        pqp -a --export alice@example.com > alice.asc\n  \
        pqp --import bob.asc\n  \
        pqp -se -r bob@example.com -o message.pqp message.txt\n  \
        pqp -d -o message.txt message.pqp\n  \
        pqp -c -o backup.tar.pqp backup.tar      (password only)\n  \
        pqp -b -a message.txt            (writes message.txt.asc)\n  \
        pqp --verify message.txt.asc message.txt\n  \
        pqp --quick-set-expire FINGERPRINT 1y\n  \
        pqp --generate-revocation alice@example.com -o alice.rev\n  \
        pqp --print-md SHA256 file.iso\n  \
        pqp --hmac SHA3-256 --hmac-key-file key.bin file.iso"
)]
struct Cli {
    // ---- commands
    /// Encrypt to the recipients given with -r
    #[arg(short = 'e', long = "encrypt", action = ArgAction::SetTrue)]
    encrypt: bool,
    /// Decrypt (and verify an embedded signature)
    #[arg(short = 'd', long = "decrypt", action = ArgAction::SetTrue)]
    decrypt: bool,
    /// Sign (inline), or sign and encrypt together with -e
    #[arg(short = 's', long = "sign", action = ArgAction::SetTrue)]
    sign: bool,
    /// Encrypt with a password (combine with -e to allow both)
    #[arg(short = 'c', long = "symmetric", action = ArgAction::SetTrue)]
    symmetric: bool,
    /// Make a detached signature
    #[arg(short = 'b', long = "detach-sign", action = ArgAction::SetTrue)]
    detach_sign: bool,
    /// Verify: SIGFILE [DATAFILE]
    #[arg(long = "verify", action = ArgAction::SetTrue)]
    verify: bool,
    /// List keys (optionally matching NAMES)
    #[arg(short = 'k', long = "list-keys", visible_alias = "list-public-keys", action = ArgAction::SetTrue)]
    list_keys: bool,
    /// List secret keys
    #[arg(short = 'K', long = "list-secret-keys", action = ArgAction::SetTrue)]
    list_secret_keys: bool,
    /// List keys with fingerprints
    #[arg(long = "fingerprint", action = ArgAction::SetTrue)]
    fingerprint: bool,
    /// Import keys or revocation certificates from FILES (or stdin)
    #[arg(long = "import", action = ArgAction::SetTrue)]
    import: bool,
    /// Export the public key matching NAME
    #[arg(long = "export", action = ArgAction::SetTrue)]
    export: bool,
    /// Export the secret key matching NAME
    #[arg(long = "export-secret-keys", action = ArgAction::SetTrue)]
    export_secret_keys: bool,
    /// Generate a key: USER-ID [ALGO [USAGE [EXPIRE]]]
    #[arg(long = "quick-generate-key", visible_alias = "quick-gen-key", value_name = "USER-ID", num_args = 1..=4)]
    quick_generate_key: Option<Vec<String>>,
    /// Generate a key, asking for the user ID and expiry
    #[arg(long = "generate-key", visible_alias = "gen-key", visible_alias = "full-generate-key", action = ArgAction::SetTrue)]
    generate_key: bool,
    /// Change the expiry of a key: FINGERPRINT EXPIRE
    #[arg(long = "quick-set-expire", num_args = 2, value_names = ["FINGERPRINT", "EXPIRE"])]
    quick_set_expire: Option<Vec<String>>,
    /// Create a revocation certificate for a key
    #[arg(
        long = "generate-revocation",
        visible_alias = "gen-revoke",
        value_name = "NAME"
    )]
    generate_revocation: Option<String>,
    /// Print the message digest of FILES (or stdin) with ALGO
    #[arg(long = "print-md", value_name = "ALGO")]
    print_md: Option<String>,
    /// Print every supported message digest of FILES (or stdin)
    #[arg(long = "print-mds", action = ArgAction::SetTrue)]
    print_mds: bool,
    /// Print the HMAC of FILES (or stdin) with ALGO, keyed by --hmac-key-file
    #[arg(long = "hmac", value_name = "ALGO")]
    hmac: Option<String>,
    /// Show version, algorithms and the AES backend
    #[arg(long = "version", action = ArgAction::SetTrue)]
    version: bool,

    // ---- options
    /// HMAC key: the whole FILE, byte for byte ("-" for stdin)
    #[arg(long = "hmac-key-file", value_name = "FILE")]
    hmac_key_file: Option<PathBuf>,
    /// Recipient (repeatable)
    #[arg(short = 'r', long = "recipient", value_name = "NAME")]
    recipients: Vec<String>,
    /// Key to sign with (or to decrypt with)
    #[arg(short = 'u', long = "local-user", value_name = "NAME")]
    local_user: Option<String>,
    /// Default key to sign with
    #[arg(long = "default-key", value_name = "NAME")]
    default_key: Option<String>,
    /// Write output to FILE ("-" for stdout)
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    output: Option<PathBuf>,
    /// ASCII-armored output
    #[arg(short = 'a', long = "armor", action = ArgAction::SetTrue)]
    armor: bool,
    /// Canonical text signatures
    #[arg(short = 't', long = "textmode", action = ArgAction::SetTrue)]
    textmode: bool,
    /// Passphrase (visible to other processes; prefer --passphrase-file)
    #[arg(long = "passphrase", env = "PQP_PASSPHRASE", hide_env_values = true)]
    passphrase: Option<String>,
    /// Read the passphrase from the first line of FILE
    #[arg(long = "passphrase-file", value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
    /// Revocation reason: 0 none, 1 superseded, 2 compromised, 3 retired
    #[arg(long = "revocation-reason", default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=3))]
    revocation_reason: u8,
    /// Keyring directory (default ~/.pqp)
    #[arg(long = "homedir", env = "PQP_HOME", value_name = "DIR")]
    homedir: Option<PathBuf>,
    /// Never prompt
    #[arg(long = "batch", action = ArgAction::SetTrue)]
    batch: bool,
    /// Never use the terminal for prompts
    #[arg(long = "no-tty", action = ArgAction::SetTrue)]
    no_tty: bool,
    /// Overwrite existing output files
    #[arg(long = "yes", action = ArgAction::SetTrue)]
    yes: bool,
    /// Less output
    #[arg(short = 'q', long = "quiet", action = ArgAction::SetTrue)]
    quiet: bool,
    /// Accepted for GnuPG compatibility (pqp always reads the passphrase itself)
    #[arg(long = "pinentry-mode", value_name = "MODE", hide = true)]
    _pinentry_mode: Option<String>,
    /// Accepted for GnuPG compatibility (pqp has no web of trust)
    #[arg(long = "trust-model", value_name = "MODEL", hide = true)]
    _trust_model: Option<String>,

    /// Files or key names, depending on the command
    #[arg(value_name = "ARGS")]
    args: Vec<String>,
}

fn main() {
    let code = match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("pqp: {error:#}");
            2
        }
    };
    std::process::exit(code);
}

fn run() -> Result<i32> {
    let cli = Cli::parse();
    if cli.version {
        print_version();
        return Ok(0);
    }

    let commands = [
        cli.decrypt,
        cli.verify,
        cli.list_keys || cli.list_secret_keys || cli.fingerprint,
        cli.import,
        cli.export || cli.export_secret_keys,
        cli.quick_generate_key.is_some(),
        cli.generate_key,
        cli.quick_set_expire.is_some(),
        cli.generate_revocation.is_some(),
        cli.encrypt || cli.symmetric || cli.sign || cli.detach_sign,
        cli.print_md.is_some() || cli.print_mds,
        cli.hmac.is_some(),
    ];
    match commands.iter().filter(|c| **c).count() {
        0 => bail!("no command given; see pqp --help"),
        1 => {}
        _ => bail!("conflicting commands"),
    }
    if cli.hmac_key_file.is_some() && cli.hmac.is_none() {
        bail!("--hmac-key-file needs --hmac");
    }
    if cli.print_md.is_some() || cli.print_mds {
        return print_mds(&cli);
    }
    if let Some(algo) = &cli.hmac {
        return print_hmac(&cli, algo);
    }

    let home = match &cli.homedir {
        Some(home) => home.clone(),
        None => util::default_home()?,
    };
    let keyring = Keyring::open(home)?;
    let passphrase = cli.passphrase_value()?;
    let unlock = Unlock {
        passphrase: passphrase.as_deref(),
        can_prompt: cli.can_prompt(),
    };

    if let Some(values) = &cli.quick_generate_key {
        return generate_key(&keyring, &cli, passphrase.clone(), Some(values));
    }
    if cli.generate_key {
        return generate_key(&keyring, &cli, passphrase.clone(), None);
    }
    if let Some(values) = &cli.quick_set_expire {
        return set_expire(&keyring, &cli, &values[0], &values[1], &unlock);
    }
    if let Some(name) = &cli.generate_revocation {
        return generate_revocation(&keyring, &cli, name, &unlock);
    }
    if cli.list_keys || cli.list_secret_keys || cli.fingerprint {
        return list_keys(&keyring, &cli);
    }
    if cli.import {
        return import(&keyring, &cli);
    }
    if cli.export || cli.export_secret_keys {
        return export(&keyring, &cli);
    }
    if cli.decrypt {
        return decrypt(&keyring, &cli, &unlock);
    }
    if cli.verify {
        return verify(&keyring, &cli);
    }
    if cli.detach_sign && (cli.encrypt || cli.symmetric) {
        bail!("--detach-sign cannot be combined with --encrypt or --symmetric");
    }
    if cli.encrypt || cli.symmetric {
        return encrypt(&keyring, &cli, &unlock);
    }
    sign(&keyring, &cli, &unlock)
}

impl Cli {
    fn passphrase_value(&self) -> Result<Option<String>> {
        match (&self.passphrase, &self.passphrase_file) {
            (Some(_), Some(_)) => {
                bail!("--passphrase and --passphrase-file are mutually exclusive")
            }
            (_, Some(path)) => {
                let contents = fs::read_to_string(path)
                    .with_context(|| format!("reading passphrase file {}", path.display()))?;
                Ok(Some(contents.lines().next().unwrap_or("").to_string()))
            }
            (passphrase, None) => Ok(passphrase.clone()),
        }
    }

    fn can_prompt(&self) -> bool {
        !self.batch && !self.no_tty && util::stdin_is_terminal()
    }

    fn note(&self, message: impl AsRef<str>) {
        if !self.quiet {
            eprintln!("pqp: {}", message.as_ref());
        }
    }

    fn single_input(&self) -> Result<PathBuf> {
        match self.args.as_slice() {
            [] => Ok(PathBuf::from("-")),
            [file] => Ok(PathBuf::from(file)),
            _ => bail!("exactly one input file is supported"),
        }
    }

    /// GnuPG naming with pqp's own extension: FILE.pqp, FILE.asc with --armor,
    /// FILE.sig for binary detached signatures; stdin goes to stdout.
    fn output_for(&self, input: &Path, detached: bool) -> PathBuf {
        if let Some(output) = &self.output {
            return output.clone();
        }
        if input == Path::new("-") {
            return PathBuf::from("-");
        }
        let extension = match (detached, self.armor) {
            (_, true) => "asc",
            (true, false) => "sig",
            (false, false) => "pqp",
        };
        let mut path = input.as_os_str().to_os_string();
        path.push(".");
        path.push(extension);
        PathBuf::from(path)
    }

    fn write(&self, path: &Path, data: &[u8]) -> Result<()> {
        util::write_output(Some(path), data, self.yes)
    }

    fn signer_query(&self) -> Option<&str> {
        self.local_user.as_deref().or(self.default_key.as_deref())
    }
}

fn print_version() {
    println!("pqp (post-quantum privacy) {}", env!("CARGO_PKG_VERSION"));
    println!(
        "Signatures: ML-DSA-65+Ed25519, ML-DSA-87+Ed448, SLH-DSA-SHAKE-128s/128f/256s (RFC 9980)"
    );
    println!("Encryption: ML-KEM-768+X25519, ML-KEM-1024+X448 (RFC 9980)");
    println!("Cipher:     AES-256-OCB, RFC 9580 SEIPDv2 (authenticated)");
    println!("AES:        {}", accel::aes_backend());
    println!("Hash:       SHA256, SHA384, SHA512, SHA3-256, SHA3-384, SHA3-512");
    println!("HMAC:       SHA256, SHA384, SHA512, SHA3-256, SHA3-384, SHA3-512");
}

// ---------------------------------------------------------------- digests

/// `--print-md ALGO` and `--print-mds`, in GnuPG's format. `--print-md '*'`
/// is the same as `--print-mds`.
fn print_mds(cli: &Cli) -> Result<i32> {
    let algos: Vec<checksum::Algo> = match cli.print_md.as_deref() {
        Some("*") | None => checksum::Algo::ALL.to_vec(),
        Some(name) => vec![checksum::Algo::parse(name)?],
    };
    let labelled = cli.print_mds || cli.print_md.as_deref() == Some("*");
    digest_files(
        cli,
        || Ok(algos.iter().map(|a| a.hasher()).collect()),
        |i| labelled.then(|| algos[i].name()),
    )
}

/// `--hmac ALGO --hmac-key-file KEY [FILES]`, printed like `--print-md`.
fn print_hmac(cli: &Cli, algo: &str) -> Result<i32> {
    let algo = checksum::Algo::parse(algo)?;
    let Some(key_file) = &cli.hmac_key_file else {
        bail!("--hmac needs --hmac-key-file FILE");
    };
    let key = if key_file == Path::new("-") {
        if cli.args.is_empty() || cli.args.iter().any(|a| a == "-") {
            bail!("the HMAC key and the data cannot both come from stdin");
        }
        let mut key = Vec::new();
        io::Read::read_to_end(&mut io::stdin().lock(), &mut key)
            .context("reading the HMAC key from stdin")?;
        key
    } else {
        fs::read(key_file)
            .with_context(|| format!("reading HMAC key file {}", key_file.display()))?
    };
    if key.is_empty() {
        bail!("the HMAC key is empty");
    }
    if key.len() < algo.output_len() {
        cli.note(format!(
            "warning: the HMAC key has {} bytes; HMAC-{} needs at least {} for full strength",
            key.len(),
            algo.name(),
            algo.output_len()
        ));
    }
    digest_files(cli, || Ok(vec![algo.hmac(&key)]), |_| None)
}

/// Streams each file (stdin without FILES) through fresh hashers and prints
/// one GnuPG-style line per hasher. A file that cannot be read is reported
/// and skipped, and the exit status becomes 2, as in GnuPG.
fn digest_files(
    cli: &Cli,
    make: impl Fn() -> Result<Vec<Box<dyn checksum::Hasher>>>,
    label: impl Fn(usize) -> Option<&'static str>,
) -> Result<i32> {
    let files: Vec<&str> = if cli.args.is_empty() {
        vec!["-"]
    } else {
        cli.args.iter().map(String::as_str).collect()
    };
    let mut status = 0;
    let mut stdout = io::stdout().lock();
    for file in files {
        let mut hashers = make()?;
        let read =
            checksum::open(file).and_then(|reader| checksum::digest_reader(reader, &mut hashers));
        if let Err(error) = read {
            eprintln!("pqp: {file}: {error}");
            status = 2;
            continue;
        }
        let name = (file != "-").then_some(file);
        for (i, hasher) in hashers.into_iter().enumerate() {
            let line = checksum::format_gpg(name, label(i), &hasher.finish());
            stdout.write_all(line.as_bytes())?;
        }
    }
    stdout.flush()?;
    Ok(status)
}

// ---------------------------------------------------------------- keys

fn generate_key(
    keyring: &Keyring,
    cli: &Cli,
    passphrase: Option<String>,
    quick: Option<&Vec<String>>,
) -> Result<i32> {
    let now = util::now();
    let (uid, suite, expires) = match quick {
        Some(values) => {
            let suite = match values.get(1).map(String::as_str) {
                None | Some("default" | "-") => Suite::default(),
                Some(algo) => Suite::parse(algo)?,
            };
            if let Some(usage) = values.get(2)
                && !matches!(usage.as_str(), "default" | "-")
            {
                bail!(
                    "USAGE must be 'default': pqp always creates a signing primary key \
                     and an encryption subkey"
                );
            }
            let expiry = values.get(3).map(String::as_str).unwrap_or("default");
            (values[0].clone(), suite, util::parse_expiry(expiry, now)?)
        }
        None => {
            if !cli.can_prompt() {
                bail!("--generate-key is interactive; use --quick-generate-key in batch mode");
            }
            let uid = prompt_line("User ID (e.g. Alice <alice@example.com>): ")?;
            let expiry = prompt_line(&format!(
                "Key expires after (e.g. 1y, 6m, 2027-12-31, never) [{}]: ",
                util::DEFAULT_EXPIRY
            ))?;
            (uid, Suite::default(), util::parse_expiry(&expiry, now)?)
        }
    };

    let passphrase = util::new_key_passphrase(passphrase, cli.can_prompt())?;
    if passphrase.is_none() {
        cli.note("warning: the secret key is NOT protected by a passphrase");
    }
    let generated = ops::keygen(keyring, &uid, suite, passphrase, expires)?;
    let entry = &generated.entry;
    cli.note(format!("key {} created", entry.fingerprint));
    cli.note(format!(
        "user ID: {}",
        entry.primary_uid().unwrap_or("<none>")
    ));
    cli.note(format!("algorithms: {}", suite.name()));
    cli.note(entry.status(util::now()).describe());
    cli.note(format!(
        "revocation certificate stored as {}",
        generated.revocation_path.display()
    ));
    Ok(0)
}

fn set_expire(
    keyring: &Keyring,
    cli: &Cli,
    query: &str,
    expire: &str,
    unlock: &Unlock<'_>,
) -> Result<i32> {
    let expires = util::parse_expiry(expire, util::now())?;
    let entry = ops::set_expire(keyring, query, expires, unlock)?;
    cli.note(format!(
        "key {}: {}",
        entry.describe(),
        entry.status(util::now()).describe()
    ));
    cli.note("export the public key again and send it to your correspondents");
    Ok(0)
}

fn generate_revocation(
    keyring: &Keyring,
    cli: &Cli,
    name: &str,
    unlock: &Unlock<'_>,
) -> Result<i32> {
    let code = match cli.revocation_reason {
        1 => RevocationCode::KeySuperseded,
        2 => RevocationCode::KeyCompromised,
        3 => RevocationCode::KeyRetired,
        _ => RevocationCode::NoReason,
    };
    let certificate = ops::generate_revocation(keyring, name, code, "", unlock)?;
    util::write_output(cli.output.as_deref(), &certificate, cli.yes)?;
    Ok(0)
}

fn list_keys(keyring: &Keyring, cli: &Cli) -> Result<i32> {
    let mut entries = if cli.args.is_empty() {
        keyring.load()?
    } else {
        let mut found: Vec<KeyEntry> = Vec::new();
        for name in &cli.args {
            for entry in keyring.find(name)? {
                if !found.iter().any(|k| k.fingerprint == entry.fingerprint) {
                    found.push(entry);
                }
            }
        }
        found
    };
    if cli.list_secret_keys {
        entries.retain(KeyEntry::is_secret);
    }
    if entries.is_empty() {
        cli.note("no keys found");
        return Ok(if cli.args.is_empty() { 0 } else { 2 });
    }

    let now = util::now();
    let mut out = String::new();
    for entry in &entries {
        let cert = &entry.cert;
        let flags = keyring::direct_key_signature(cert, now)
            .map(flags_text)
            .unwrap_or_default();
        out += &format!(
            "{}   {:<20} {} [{}] [{}]\n      {}\n",
            if entry.is_secret() { "sec" } else { "pub" },
            keyring::algorithm_name(cert.primary_key.algorithm()),
            util::format_date(cert.primary_key.created_at().as_secs()),
            flags,
            entry.status(now).describe(),
            entry.fingerprint
        );
        for uid in &entry.uids {
            out += &format!("uid   {uid}\n");
        }
        for subkey in &cert.public_subkeys {
            let binding = subkey
                .signatures
                .iter()
                .filter(|sig| sig.typ() == Some(SignatureType::SubkeyBinding))
                .max_by_key(|sig| sig.created().map(|t| t.as_secs()));
            out += &format!(
                "{}   {:<20} {} [{}]\n",
                if entry.is_secret() { "ssb" } else { "sub" },
                keyring::algorithm_name(subkey.key.algorithm()),
                util::format_date(subkey.key.created_at().as_secs()),
                binding.map(flags_text).unwrap_or_default()
            );
        }
        out.push('\n');
    }
    print!("{out}");
    Ok(0)
}

fn flags_text(signature: &Signature) -> String {
    let flags = signature.key_flags();
    let mut out = String::new();
    for (set, letter) in [
        (flags.sign(), 'S'),
        (flags.certify(), 'C'),
        (flags.encrypt_comms() || flags.encrypt_storage(), 'E'),
        (flags.authentication(), 'A'),
    ] {
        if set {
            out.push(letter);
        }
    }
    out
}

fn import(keyring: &Keyring, cli: &Cli) -> Result<i32> {
    let files = if cli.args.is_empty() {
        vec!["-".to_string()]
    } else {
        cli.args.clone()
    };
    for file in files {
        let bytes = util::read_input(Path::new(&file))?;
        let imported = keyring
            .import(&bytes)
            .with_context(|| format!("importing {file}"))?;
        let entry = &imported.entry;
        let kind = if entry.is_secret() {
            "secret"
        } else {
            "public"
        };
        let what = match imported.outcome {
            ImportOutcome::New => format!("{kind} key imported"),
            ImportOutcome::Updated => format!("{kind} key updated"),
            ImportOutcome::Revoked => "key REVOKED".into(),
            ImportOutcome::Unchanged => format!("{kind} key unchanged"),
        };
        cli.note(format!(
            "{}: {what} [{}]",
            entry.describe(),
            entry.status(util::now()).describe()
        ));
    }
    Ok(0)
}

fn export(keyring: &Keyring, cli: &Cli) -> Result<i32> {
    let secret = cli.export_secret_keys;
    let entry = match cli.args.as_slice() {
        [] => {
            let mut all = keyring.load()?;
            if secret {
                all.retain(KeyEntry::is_secret);
            }
            match all.len() {
                1 => all.remove(0),
                0 => bail!("no key to export"),
                _ => bail!("several keys in the keyring; name the one to export"),
            }
        }
        [name] => keyring.find_one(name, |key| {
            if secret && !key.is_secret() {
                bail!("no secret key")
            }
            Ok(())
        })?,
        _ => bail!("export one key at a time"),
    };

    let data = if secret {
        let key = entry.secret_key()?;
        if !keyring::secret_key_encrypted(key) {
            cli.note("warning: exporting an UNPROTECTED secret key");
        }
        armored_or_binary(cli.armor, key.to_armored_string(None.into()), key)?
    } else {
        armored_or_binary(
            cli.armor,
            entry.cert.to_armored_string(None.into()),
            &entry.cert,
        )?
    };
    util::write_output(cli.output.as_deref(), &data, cli.yes)?;
    Ok(0)
}

fn armored_or_binary(
    armor: bool,
    armored: pgp::errors::Result<String>,
    key: &impl pgp::ser::Serialize,
) -> Result<Vec<u8>> {
    if armor {
        Ok(armored.context("armoring key")?.into_bytes())
    } else {
        let mut out = Vec::new();
        key.to_writer(&mut out).context("serializing key")?;
        Ok(out)
    }
}

// ------------------------------------------------------------ messages

fn sign(keyring: &Keyring, cli: &Cli, unlock: &Unlock<'_>) -> Result<i32> {
    let input = cli.single_input()?;
    let signer = ops::signer(keyring, cli.signer_query())?;
    let data = util::read_input(&input)?;
    let output = ops::sign(
        &signer,
        data,
        cli.detach_sign,
        cli.textmode,
        cli.armor,
        unlock,
    )?;
    let target = cli.output_for(&input, cli.detach_sign);
    cli.write(&target, &output)?;
    cli.note(format!("signed with {}", signer.describe()));
    Ok(0)
}

fn encrypt(keyring: &Keyring, cli: &Cli, unlock: &Unlock<'_>) -> Result<i32> {
    if cli.encrypt && cli.recipients.is_empty() {
        bail!("--encrypt needs at least one --recipient");
    }
    if !cli.encrypt && !cli.recipients.is_empty() {
        bail!("--recipient needs --encrypt (use -c -e -r to allow a password and keys)");
    }
    let input = cli.single_input()?;
    let recipients = ops::recipients(keyring, &cli.recipients)?;
    let signer = if cli.sign {
        Some(ops::signer(keyring, cli.signer_query())?)
    } else {
        None
    };
    for recipient in &recipients {
        cli.note(format!("encrypting to {}", recipient.describe()));
    }
    let password = if cli.symmetric {
        Some(util::new_message_password(
            unlock.passphrase,
            unlock.can_prompt,
        )?)
    } else {
        None
    };
    if password.is_some() {
        cli.note("encrypting with a password");
    }
    let data = util::read_input(&input)?;
    let output = ops::encrypt(
        &recipients,
        password.as_ref(),
        signer.as_ref(),
        data,
        cli.armor,
        unlock,
    )?;
    let target = cli.output_for(&input, false);
    cli.write(&target, &output)?;
    if let Some(signer) = &signer {
        cli.note(format!("signed with {}", signer.describe()));
    }
    Ok(0)
}

fn decrypt(keyring: &Keyring, cli: &Cli, unlock: &Unlock<'_>) -> Result<i32> {
    let input = cli.single_input()?;
    let ciphertext = util::read_input(&input)?;
    let result = ops::decrypt(keyring, &ciphertext, cli.local_user.as_deref(), unlock)?;
    util::write_output(cli.output.as_deref(), &result.plaintext, cli.yes)?;
    match &result.key {
        Some(key) => cli.note(format!("decrypted with {}", key.describe())),
        None => cli.note("decrypted with the message password"),
    }
    Ok(match result.signature {
        None => {
            cli.note("note: the message is not signed; its sender is not authenticated");
            0
        }
        Some(signature) => report_signature(cli, signature),
    })
}

fn verify(keyring: &Keyring, cli: &Cli) -> Result<i32> {
    let result = match cli.args.as_slice() {
        [] => bail!("--verify needs a signature file"),
        [signed] => {
            let input = util::read_input(Path::new(signed))?;
            if keyring::parse_detached_signature(&input).is_ok() {
                bail!("{signed} is a detached signature; give the signed file too");
            }
            let (content, result) = ops::verify_inline(keyring, &input)?;
            if result.is_ok()
                && let Some(output) = &cli.output
            {
                util::write_output(Some(output), &content, cli.yes)?;
            }
            result
        }
        [signature, data] => {
            let signature = util::read_input(Path::new(signature))?;
            let data = util::read_input(Path::new(data))?;
            ops::verify_detached(keyring, &signature, &data)?
        }
        _ => bail!("--verify takes SIGFILE [DATAFILE]"),
    };
    Ok(report_signature(cli, result))
}

/// Report on stderr like GnuPG; returns the exit status.
fn report_signature(cli: &Cli, result: Result<GoodSignature, SignatureProblem>) -> i32 {
    match result {
        Ok(good) => {
            cli.note(format!(
                "Good signature from {} made {}",
                good.signer.describe(),
                util::format_date(good.created)
            ));
            if let Some(at) = good.key_expired_at {
                cli.note(format!(
                    "note: the signing key expired on {} (after the signature was made)",
                    util::format_date(at)
                ));
            }
            0
        }
        Err(problem) => {
            // Always shown, even with --quiet.
            eprintln!("pqp: {problem}");
            problem.exit_code()
        }
    }
}

fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush().context("flushing prompt")?;
    let mut line = String::new();
    io::stdin().read_line(&mut line).context("reading input")?;
    Ok(line.trim().to_string())
}
