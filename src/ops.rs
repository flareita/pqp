// Copyright 2026 flare
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Key generation and maintenance, signing, verification, encryption and
//! decryption.  Only RFC 9980 keys and RFC 9580 SEIPDv2 with AES-256 are used.
//! Password-encrypted messages use v6 SKESK packets with Argon2.

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use pgp::{
    composed::{
        DecryptionOptions, DetachedSignature, EncryptionCaps, Esk, Message, MessageBuilder,
        SecretKeyParamsBuilder, SignedSecretKey, SubkeyParamsBuilder, TheRing,
    },
    crypto::{
        aead::{AeadAlgorithm, ChunkSize},
        sym::SymmetricKeyAlgorithm,
    },
    packet::{
        ProtectedDataConfig, RevocationCode, Signature, SignatureConfig, SignatureType, Subpacket,
        SubpacketData, SymEncryptedProtectedDataConfig, SymKeyEncryptedSessionKey,
    },
    ser::Serialize,
    types::{
        ExpirationDuration, KeyDetails, KeyVersion, Password, SigningKey, StringToKey, Timestamp,
    },
};
use smallvec::smallvec;
use std::{io::Read, num::NonZeroU32, path::PathBuf};

use crate::{
    keyring::{self, KeyEntry, KeyStatus, Keyring},
    suite::Suite,
    util,
};

/// The only symmetric cipher and AEAD mode pqp produces.
pub const CIPHER: SymmetricKeyAlgorithm = SymmetricKeyAlgorithm::AES256;
pub const AEAD: AeadAlgorithm = AeadAlgorithm::Ocb;

/// Argon2 for message passwords, the second recommended option of RFC 9106
/// (t=3, p=4, 2^16 KiB = 64 MiB), as for secret keys.
const ARGON2_T: u8 = 3;
const ARGON2_P: u8 = 4;
const ARGON2_M_ENC: u8 = 16;

/// Upper bound for decompressed plaintext (compression bombs).
const MAX_DECOMPRESSED: u64 = 1 << 30;

/// Tolerated clock skew for signatures dated in the future.
const CLOCK_SKEW: u32 = 300;

/// How to obtain passphrases for secret keys.
pub struct Unlock<'a> {
    pub passphrase: Option<&'a str>,
    pub can_prompt: bool,
}

impl Unlock<'_> {
    fn password(&self, key: &KeyEntry) -> Result<Password> {
        let secret = key.secret_key()?;
        util::unlock_passphrase(
            self.passphrase,
            keyring::secret_key_encrypted(secret),
            self.can_prompt,
            &key.describe(),
        )
    }
}

// ---------------------------------------------------------------- keys

pub struct Generated {
    pub entry: KeyEntry,
    pub revocation_path: PathBuf,
}

pub fn keygen(
    keyring: &Keyring,
    user_id: &str,
    suite: Suite,
    passphrase: Option<String>,
    expires: Option<u32>,
) -> Result<Generated> {
    if user_id.trim().is_empty() {
        bail!("user ID must not be empty");
    }
    if keyring
        .load()?
        .iter()
        .any(|key| key.uids.iter().any(|uid| uid == user_id))
    {
        bail!("a key with user ID '{user_id}' already exists");
    }

    let subkey = SubkeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(suite.encryption_key_type())
        .can_encrypt(EncryptionCaps::All)
        .passphrase(passphrase.clone())
        .build()
        .context("building encryption subkey parameters")?;

    let params = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(suite.signing_key_type())
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id(user_id.to_string())
        .passphrase(passphrase.clone())
        .feature_seipd_v1(false)
        .feature_seipd_v2(true)
        .preferred_symmetric_algorithms(smallvec![CIPHER])
        .preferred_aead_algorithms(smallvec![(CIPHER, AEAD)])
        .preferred_hash_algorithms(smallvec![suite.hash()])
        .subkey(subkey)
        .build()
        .context("building secret key parameters")?;

    let mut secret = params
        .generate(&mut rand::rng())
        .context("generating post-quantum key")?;
    let password = passphrase
        .map(Password::from)
        .unwrap_or_else(Password::empty);
    set_expiration(&mut secret, &password, expires)?;
    secret
        .verify_bindings()
        .context("generated key failed self-signature verification")?;

    let revocation = revocation_signature(&secret, &password, RevocationCode::NoReason, "")?;
    let entry = KeyEntry {
        fingerprint: keyring::fingerprint_hex(&secret.primary_key),
        uids: Vec::new(),
        cert: secret.to_public_key(),
        secret: Some(secret),
        path: PathBuf::new(),
    };
    let path = keyring.save(&entry)?;
    let revocation_path = keyring
        .revocs_dir
        .join(format!("{}.rev", entry.fingerprint));
    util::write_atomic(
        &revocation_path,
        &armor_revocation(&revocation, &entry, true)?,
    )?;

    let mut entry = entry;
    entry.path = path;
    entry.uids = keyring::uids_of(&entry.cert);
    Ok(Generated {
        entry,
        revocation_path,
    })
}

/// Replace the direct-key self-signature with a fresh one carrying the new
/// expiry (absolute time, `None` = never).  On v6 keys this signature sets
/// the expiry of the whole key.
fn set_expiration(
    secret: &mut SignedSecretKey,
    password: &Password,
    expires: Option<u32>,
) -> Result<()> {
    let primary = &secret.primary_key;
    let created = primary.created_at().as_secs();
    let public = secret.to_public_key();
    let current = keyring::direct_key_signature(&public, util::now().max(created))
        .context("key has no valid direct-key self-signature")?;
    let template = current.config().context("unsupported self-signature")?;

    let mut config = SignatureConfig::v6(
        &mut rand::rng(),
        SignatureType::Key,
        primary.algorithm(),
        primary.hash_alg(),
    )?;
    // Never older than the signature it replaces (we replace the whole list).
    let now = util::now().max(current.created().map(|t| t.as_secs()).unwrap_or(0));
    config.hashed_subpackets = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
        Timestamp::from_secs(now),
    ))?];
    config.hashed_subpackets.extend(
        template
            .hashed_subpackets()
            .filter(|p| {
                !matches!(
                    p.data,
                    SubpacketData::SignatureCreationTime(_) | SubpacketData::KeyExpirationTime(_)
                )
            })
            .cloned(),
    );
    if let Some(at) = expires {
        if at <= created {
            bail!("expiry must be after the key creation time");
        }
        config
            .hashed_subpackets
            .push(Subpacket::regular(SubpacketData::KeyExpirationTime(
                ExpirationDuration::from_secs(
                    NonZeroU32::new(at - created)
                        .context("expiry must be after the key creation time")?,
                ),
            ))?);
    }
    let signature = config
        .sign_key(primary, password, primary.public_key())
        .context("signing the new self-signature (wrong passphrase?)")?;
    secret.details.direct_signatures = vec![signature];
    Ok(())
}

pub fn set_expire(
    keyring: &Keyring,
    query: &str,
    expires: Option<u32>,
    unlock: &Unlock<'_>,
) -> Result<KeyEntry> {
    // Expired keys are accepted here: extending them is the point.
    let mut entry = keyring.find_one(query, |key| {
        if !key.is_secret() {
            bail!("no secret key");
        }
        if key.status(util::now()) == KeyStatus::Revoked {
            bail!("key is revoked");
        }
        Ok(())
    })?;
    let password = unlock.password(&entry)?;
    let secret = entry.secret.as_mut().expect("filtered on secret keys");
    set_expiration(secret, &password, expires)?;
    entry.cert = secret.to_public_key();
    keyring.save(&entry)?;
    Ok(entry)
}

fn revocation_signature(
    secret: &SignedSecretKey,
    password: &Password,
    code: RevocationCode,
    reason: &str,
) -> Result<Signature> {
    let primary = &secret.primary_key;
    let mut config = SignatureConfig::v6(
        &mut rand::rng(),
        SignatureType::KeyRevocation,
        primary.algorithm(),
        primary.hash_alg(),
    )?;
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))?,
        Subpacket::regular(SubpacketData::RevocationReason(
            code,
            Bytes::from(reason.as_bytes().to_vec()),
        ))?,
    ];
    config
        .sign_key(primary, password, primary.public_key())
        .context("signing the revocation (wrong passphrase?)")
}

/// Armored revocation certificate with an explanatory preamble.  The copy
/// stored at key generation is "disarmed" like GnuPG's: a ':' before the
/// armor header prevents an accidental import.
fn armor_revocation(signature: &Signature, entry: &KeyEntry, disarm: bool) -> Result<Vec<u8>> {
    let armored = DetachedSignature {
        signature: signature.clone(),
    }
    .to_armored_string(None.into())
    .context("armoring revocation")?;
    let (armored, how) = if disarm {
        (
            format!(":{armored}"),
            "To use it, remove the ':' before -----BEGIN and run: pqp --import FILE",
        )
    } else {
        (
            armored,
            "Importing it (pqp --import FILE) revokes the key permanently.",
        )
    };
    Ok(format!(
        "This is a revocation certificate for the pqp key\n\n  {}\n  {}\n\n\
         {how}\n\
         Keep it safe and offline; publish it only if the key is lost or compromised.\n\n\
         {armored}",
        entry.fingerprint,
        entry.primary_uid().unwrap_or("<no user id>")
    )
    .into_bytes())
}

/// A new armored revocation certificate for one of our keys.
pub fn generate_revocation(
    keyring: &Keyring,
    query: &str,
    code: RevocationCode,
    reason: &str,
    unlock: &Unlock<'_>,
) -> Result<Vec<u8>> {
    let entry = keyring.find_one(query, |key| {
        if key.is_secret() {
            Ok(())
        } else {
            bail!("no secret key")
        }
    })?;
    let password = unlock.password(&entry)?;
    let signature = revocation_signature(entry.secret_key()?, &password, code, reason)?;
    armor_revocation(&signature, &entry, false)
}

// ------------------------------------------------------------ signatures

fn usable_signer(key: &KeyEntry) -> Result<()> {
    if !key.is_secret() {
        bail!("no secret key");
    }
    let now = util::now();
    match key.status(now) {
        KeyStatus::Valid { .. } if keyring::can_sign(&key.cert, now) => Ok(()),
        KeyStatus::Valid { .. } => bail!("key is not signing-capable"),
        status => bail!("key is {}", status.describe()),
    }
}

/// The signing key: the one named, or the only valid secret key.
pub fn signer(keyring: &Keyring, query: Option<&str>) -> Result<KeyEntry> {
    if let Some(query) = query {
        return keyring.find_one(query, usable_signer);
    }
    let (mut usable, unusable): (Vec<KeyEntry>, Vec<KeyEntry>) = keyring
        .load_secrets()?
        .into_iter()
        .partition(|key| usable_signer(key).is_ok());
    match usable.len() {
        0 => {
            let reasons: Vec<String> = unusable
                .iter()
                .filter_map(|key| {
                    usable_signer(key)
                        .err()
                        .map(|err| format!("\n  {}: {err:#}", key.describe()))
                })
                .collect();
            bail!(
                "no valid secret key to sign with in {}{}",
                keyring.home.display(),
                reasons.concat()
            )
        }
        1 => Ok(usable.remove(0)),
        _ => {
            let list: Vec<String> = usable
                .iter()
                .map(|k| format!("  {}", k.describe()))
                .collect();
            bail!(
                "several secret keys; choose one with -u:\n{}",
                list.join("\n")
            )
        }
    }
}

pub fn sign(
    signer: &KeyEntry,
    data: Vec<u8>,
    detach: bool,
    text: bool,
    armor: bool,
    unlock: &Unlock<'_>,
) -> Result<Vec<u8>> {
    let secret = signer.secret_key()?;
    let password = unlock.password(signer)?;
    let key = &secret.primary_key;
    let hash = key.hash_alg();

    if detach {
        let signature = if text {
            DetachedSignature::sign_text_data(&mut rand::rng(), key, &password, hash, &data[..])
        } else {
            DetachedSignature::sign_binary_data(&mut rand::rng(), key, &password, hash, &data[..])
        }
        .context("creating signature (wrong passphrase?)")?;
        if armor {
            Ok(signature
                .to_armored_string(None.into())
                .context("armoring signature")?
                .into_bytes())
        } else {
            let mut output = Vec::new();
            signature
                .to_writer(&mut output)
                .context("serializing signature")?;
            Ok(output)
        }
    } else {
        let mut builder = MessageBuilder::from_bytes("", data);
        if text {
            builder.sign_text();
        }
        builder.sign(key, password, hash);
        if armor {
            Ok(builder
                .to_armored_string(&mut rand::rng(), Default::default())
                .context("creating signed message (wrong passphrase?)")?
                .into_bytes())
        } else {
            builder
                .to_vec(&mut rand::rng())
                .context("creating signed message (wrong passphrase?)")
        }
    }
}

/// A cryptographically good signature by a key that was valid when it signed.
pub struct GoodSignature {
    pub signer: KeyEntry,
    pub created: u32,
    /// The key has expired since (the signature predates the expiry).
    pub key_expired_at: Option<u32>,
}

/// Why a signature is not acceptable.  The exit status follows GnuPG:
/// 1 for a bad signature, 2 when it cannot be checked.
#[derive(Debug)]
pub enum SignatureProblem {
    Bad(String),
    NoPublicKey(String),
}

impl SignatureProblem {
    pub fn exit_code(&self) -> i32 {
        match self {
            SignatureProblem::Bad(_) => 1,
            SignatureProblem::NoPublicKey(_) => 2,
        }
    }
}

impl std::fmt::Display for SignatureProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignatureProblem::Bad(why) => write!(f, "BAD signature: {why}"),
            SignatureProblem::NoPublicKey(issuer) => {
                write!(f, "can't check signature: no public key {issuer}")
            }
        }
    }
}

impl std::error::Error for SignatureProblem {}

/// Check that `signer` was entitled to make `signature` when it did.
fn check_signature(
    signer: &KeyEntry,
    signature: &Signature,
) -> Result<GoodSignature, SignatureProblem> {
    let now = util::now();
    let bad = |why: String| {
        Err(SignatureProblem::Bad(format!(
            "{why} ({})",
            signer.describe()
        )))
    };
    let Some(created) = signature.created().map(|t| t.as_secs()) else {
        return bad("signature has no creation time".into());
    };
    if created > now.saturating_add(CLOCK_SKEW) {
        return bad(format!(
            "signature is dated in the future ({})",
            util::format_date(created)
        ));
    }
    if let Some(duration) = signature
        .signature_expiration_time()
        .and_then(|d| d.as_secs())
        && created.saturating_add(duration) <= now
    {
        return bad(format!(
            "signature expired on {}",
            util::format_date(created.saturating_add(duration))
        ));
    }
    if created < signer.cert.primary_key.created_at().as_secs() {
        return bad("signature predates the key".into());
    }
    if keyring::is_revoked(&signer.cert) {
        return bad("the signing key is REVOKED".into());
    }
    if !keyring::can_sign(&signer.cert, now) {
        return bad("the key is not signing-capable".into());
    }
    let expires =
        keyring::expiry(&signer.cert, now).map_err(|e| SignatureProblem::Bad(format!("{e:#}")))?;
    if let Some(at) = expires
        && created >= at
    {
        return bad(format!(
            "signature made after the key expired on {}",
            util::format_date(at)
        ));
    }
    Ok(GoodSignature {
        signer: signer.clone(),
        created,
        key_expired_at: expires.filter(|at| *at <= now),
    })
}

fn issuers(signature: &Signature) -> Vec<String> {
    signature
        .issuer_fingerprint()
        .iter()
        .map(|fp| fp.to_string().to_uppercase())
        .collect()
}

fn missing_key(signature: Option<&Signature>) -> SignatureProblem {
    let issuer = signature
        .and_then(|sig| issuers(sig).into_iter().next())
        .unwrap_or_else(|| "(unknown issuer)".into());
    SignatureProblem::NoPublicKey(issuer)
}

pub fn verify_detached(
    keyring: &Keyring,
    signature: &[u8],
    data: &[u8],
) -> Result<Result<GoodSignature, SignatureProblem>> {
    let signature = keyring::parse_detached_signature(signature)?;
    let issuers = issuers(&signature.signature);
    for entry in keyring.load()? {
        if !issuers.is_empty() && !issuers.contains(&entry.fingerprint) {
            continue;
        }
        if signature.verify(&entry.cert, data).is_ok() {
            return Ok(check_signature(&entry, &signature.signature));
        }
        if !issuers.is_empty() {
            return Ok(Err(SignatureProblem::Bad(format!(
                "signature does not match the data ({})",
                entry.describe()
            ))));
        }
    }
    Ok(Err(missing_key(Some(&signature.signature))))
}

/// Verify an inline-signed message; returns the signed content too.
pub fn verify_inline(
    keyring: &Keyring,
    input: &[u8],
) -> Result<(Vec<u8>, Result<GoodSignature, SignatureProblem>)> {
    let message = parse_message(input)?;
    if message.is_encrypted() {
        bail!("message is encrypted; use --decrypt (it verifies the signature too)");
    }
    let (content, message) = read_content(message)?;
    if !message.is_signed() {
        bail!("message is not signed");
    }
    Ok((content, verify_message(keyring, &message)?))
}

fn verify_message(
    keyring: &Keyring,
    message: &Message<'_>,
) -> Result<Result<GoodSignature, SignatureProblem>> {
    for entry in keyring.load()? {
        if let Ok(signature) = message.verify(&entry.cert) {
            return Ok(check_signature(&entry, signature));
        }
    }
    let signature = match message {
        Message::Signed { reader, .. } => reader
            .signature(0)
            .context("reading the message signature")?,
        _ => None,
    };
    Ok(Err(match signature {
        Some(sig)
            if keyring
                .load()?
                .iter()
                .any(|k| issuers(sig).contains(&k.fingerprint)) =>
        {
            SignatureProblem::Bad("signature does not match the message".into())
        }
        other => missing_key(other),
    }))
}

/// Decompress if needed and read the literal data to the end, which also
/// completes the signature hashes.
fn read_content(mut message: Message<'_>) -> Result<(Vec<u8>, Message<'_>)> {
    if message.is_compressed() {
        message = message.decompress().context("decompressing message")?;
    }
    let mut content = Vec::new();
    (&mut message)
        .take(MAX_DECOMPRESSED + 1)
        .read_to_end(&mut content)
        .context("reading message content (authentication failed?)")?;
    if content.len() as u64 > MAX_DECOMPRESSED {
        bail!(
            "message content exceeds {} bytes; refusing",
            MAX_DECOMPRESSED
        );
    }
    Ok((content, message))
}

// ------------------------------------------------------------ encryption

fn usable_recipient(key: &KeyEntry) -> Result<()> {
    let now = util::now();
    let status = key.status(now);
    if !status.is_valid() {
        bail!("key is {}", status.describe());
    }
    keyring::encryption_subkey(&key.cert, now).map(|_| ())
}

pub fn recipients(keyring: &Keyring, queries: &[String]) -> Result<Vec<KeyEntry>> {
    let mut out: Vec<KeyEntry> = Vec::new();
    for query in queries {
        let entry = keyring.find_one(query, usable_recipient)?;
        if !out
            .iter()
            .any(|known| known.fingerprint == entry.fingerprint)
        {
            out.push(entry);
        }
    }
    Ok(out)
}

/// Encrypts to every recipient and, with `password`, also to a password
/// (`-c`). Either one opens the message.
pub fn encrypt(
    recipients: &[KeyEntry],
    password: Option<&Password>,
    signer: Option<&KeyEntry>,
    data: Vec<u8>,
    armor: bool,
    unlock: &Unlock<'_>,
) -> Result<Vec<u8>> {
    if recipients.is_empty() && password.is_none() {
        bail!("at least one recipient (-r) or a password (-c) is required");
    }
    let now = util::now();
    let mut builder = MessageBuilder::from_bytes("", data).seipd_v2(
        &mut rand::rng(),
        CIPHER,
        AEAD,
        ChunkSize::default(),
    );

    if let Some(signer) = signer {
        let secret = signer.secret_key()?;
        let password = unlock.password(signer)?;
        builder.sign(&secret.primary_key, password, secret.primary_key.hash_alg());
    }
    for recipient in recipients {
        let subkey = keyring::encryption_subkey(&recipient.cert, now)?;
        builder
            .encrypt_to_key(&mut rand::rng(), &subkey)
            .with_context(|| format!("encrypting to {}", recipient.describe()))?;
    }
    if let Some(password) = password {
        let s2k = StringToKey::new_argon2(&mut rand::rng(), ARGON2_T, ARGON2_P, ARGON2_M_ENC);
        builder
            .encrypt_with_password(&mut rand::rng(), s2k, password)
            .context("encrypting with the password")?;
    }

    if armor {
        Ok(builder
            .to_armored_string(&mut rand::rng(), Default::default())
            .context("creating encrypted message (wrong passphrase?)")?
            .into_bytes())
    } else {
        builder
            .to_vec(&mut rand::rng())
            .context("creating encrypted message (wrong passphrase?)")
    }
}

pub struct Decrypted {
    pub plaintext: Vec<u8>,
    /// `None` when the message was opened with its password.
    pub key: Option<KeyEntry>,
    /// `None` when the message is not signed.
    pub signature: Option<Result<GoodSignature, SignatureProblem>>,
}

/// Refuse everything but SEIPDv2 with AES-256, addressed to public keys or to
/// passwords through v6 SKESK packets with a slow S2K. Returns whether the
/// message can be opened with a password.
fn check_container(message: &Message<'_>) -> Result<bool> {
    let Message::Encrypted { esk, edata, .. } = message else {
        bail!("input is not an encrypted OpenPGP message");
    };
    let mut has_password = false;
    for esk in esk {
        let Esk::SymKeyEncryptedSessionKey(skesk) = esk else {
            continue;
        };
        let SymKeyEncryptedSessionKey::V6 {
            sym_algorithm, s2k, ..
        } = skesk
        else {
            bail!("refusing a password packet that is not v6 (RFC 9580 SKESK with AEAD)");
        };
        if *sym_algorithm != CIPHER {
            bail!("refusing {sym_algorithm:?}: only AES-256 is accepted");
        }
        if matches!(s2k, StringToKey::Simple { .. } | StringToKey::Salted { .. }) {
            bail!("refusing a fast password hash (S2K): only Argon2 or iterated S2K is accepted");
        }
        has_password = true;
    }
    if !has_password
        && !esk
            .iter()
            .any(|esk| matches!(esk, Esk::PublicKeyEncryptedSessionKey(_)))
    {
        bail!("message is not encrypted to a public key or to a password");
    }
    let pgp::composed::Edata::SymEncryptedProtectedData { reader } = edata else {
        bail!("refusing legacy encryption container (only RFC 9580 SEIPDv2 is accepted)");
    };
    match reader.config() {
        ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 { sym_alg, .. }) => {
            if *sym_alg != CIPHER {
                bail!("refusing {sym_alg:?}: only AES-256 is accepted");
            }
            Ok(has_password)
        }
        _ => bail!("refusing SEIPDv1 (CFB/MDC): only authenticated SEIPDv2 (AEAD) is accepted"),
    }
}

pub fn decrypt(
    keyring: &Keyring,
    ciphertext: &[u8],
    key_query: Option<&str>,
    unlock: &Unlock<'_>,
) -> Result<Decrypted> {
    let probe = parse_message(ciphertext)?;
    let has_password = check_container(&probe)?;
    let addressed = |key: &KeyEntry| -> bool {
        let Message::Encrypted { esk, .. } = &probe else {
            return false;
        };
        esk.iter().any(|esk| match esk {
            Esk::PublicKeyEncryptedSessionKey(pkesk) => key.secret.as_ref().is_some_and(|secret| {
                secret
                    .secret_subkeys
                    .iter()
                    .any(|sub| pkesk.match_identity(sub.public_key()))
            }),
            _ => false,
        })
    };

    let candidates: Vec<KeyEntry> = match key_query {
        Some(query) => vec![keyring.find_one(query, |key| {
            if key.is_secret() {
                Ok(())
            } else {
                bail!("no secret key")
            }
        })?],
        None => keyring.load_secrets()?,
    }
    .into_iter()
    .filter(|key| addressed(key))
    .collect();
    if candidates.is_empty() {
        if has_password {
            return decrypt_with_password(keyring, ciphertext, unlock);
        }
        bail!(
            "no secret key for this message in {}",
            keyring.home.display()
        );
    }

    let mut last_error = None;
    for key in candidates {
        // Expired or revoked keys still decrypt: old messages stay readable.
        let password = unlock.password(&key)?;
        let ring = TheRing {
            secret_keys: vec![key.secret_key()?],
            key_passwords: vec![&password],
            decrypt_options: DecryptionOptions::new(),
            ..Default::default()
        };
        match parse_message(ciphertext)?.decrypt_the_ring(ring, true) {
            Ok((message, _)) => {
                let (plaintext, message) = read_content(message)?;
                let signature = if message.is_signed() {
                    Some(verify_message(keyring, &message)?)
                } else {
                    None
                };
                return Ok(Decrypted {
                    plaintext,
                    key: Some(key),
                    signature,
                });
            }
            Err(err) => last_error = Some(format!("{}: {err}", key.describe())),
        }
    }
    bail!(
        "decryption failed (wrong passphrase?) — {}",
        last_error.unwrap_or_default()
    )
}

fn decrypt_with_password(
    keyring: &Keyring,
    ciphertext: &[u8],
    unlock: &Unlock<'_>,
) -> Result<Decrypted> {
    let password = util::message_password(unlock.passphrase, unlock.can_prompt)?;
    let message = parse_message(ciphertext)?
        .decrypt_with_password(&password)
        .map_err(|_| anyhow::anyhow!("decryption failed: wrong password"))?;
    let (plaintext, message) = read_content(message)?;
    let signature = if message.is_signed() {
        Some(verify_message(keyring, &message)?)
    } else {
        None
    };
    Ok(Decrypted {
        plaintext,
        key: None,
        signature,
    })
}

fn parse_message(bytes: &[u8]) -> Result<Message<'_>> {
    if util::looks_armored(bytes) {
        let (message, _) = Message::from_armor(bytes).context("parsing armored OpenPGP message")?;
        Ok(message)
    } else {
        Message::from_bytes(bytes).context("parsing binary OpenPGP message")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::composed::KeyType;

    fn pq_key() -> SignedSecretKey {
        let subkey = SubkeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(KeyType::MlKem768X25519)
            .can_encrypt(EncryptionCaps::All)
            .build()
            .unwrap();
        SecretKeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(KeyType::MlDsa65Ed25519)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("Test <test@example.com>".into())
            .subkey(subkey)
            .build()
            .unwrap()
            .generate(&mut rand::rng())
            .unwrap()
    }

    #[test]
    fn only_seipd_v2_with_aes256_is_accepted() {
        let cert = pq_key().to_public_key();
        let subkey = keyring::encryption_subkey(&cert, util::now()).unwrap();

        let mut v1 =
            MessageBuilder::from_bytes("", b"x".to_vec()).seipd_v1(&mut rand::rng(), CIPHER);
        v1.encrypt_to_key(&mut rand::rng(), &subkey).unwrap();
        let v1 = v1.to_vec(&mut rand::rng()).unwrap();
        let err = check_container(&parse_message(&v1).unwrap()).unwrap_err();
        assert!(err.to_string().contains("SEIPDv1"), "{err}");

        let mut aes128 = MessageBuilder::from_bytes("", b"x".to_vec()).seipd_v2(
            &mut rand::rng(),
            SymmetricKeyAlgorithm::AES128,
            AEAD,
            ChunkSize::default(),
        );
        aes128.encrypt_to_key(&mut rand::rng(), &subkey).unwrap();
        let aes128 = aes128.to_vec(&mut rand::rng()).unwrap();
        let err = check_container(&parse_message(&aes128).unwrap()).unwrap_err();
        assert!(err.to_string().contains("AES-256"), "{err}");

        let mut good = MessageBuilder::from_bytes("", b"x".to_vec()).seipd_v2(
            &mut rand::rng(),
            CIPHER,
            AEAD,
            ChunkSize::default(),
        );
        good.encrypt_to_key(&mut rand::rng(), &subkey).unwrap();
        let good = good.to_vec(&mut rand::rng()).unwrap();
        assert!(!check_container(&parse_message(&good).unwrap()).unwrap());
    }

    fn password_message(s2k: StringToKey) -> Vec<u8> {
        let mut builder = MessageBuilder::from_bytes("", b"x".to_vec()).seipd_v2(
            &mut rand::rng(),
            CIPHER,
            AEAD,
            ChunkSize::default(),
        );
        builder
            .encrypt_with_password(&mut rand::rng(), s2k, &Password::from("pw"))
            .unwrap();
        builder.to_vec(&mut rand::rng()).unwrap()
    }

    #[test]
    fn password_messages_need_v6_skesk_and_a_slow_s2k() {
        let argon2 = password_message(StringToKey::new_argon2(&mut rand::rng(), 1, 1, 10));
        assert!(check_container(&parse_message(&argon2).unwrap()).unwrap());
        let message = parse_message(&argon2)
            .unwrap()
            .decrypt_with_password(&Password::from("pw"))
            .unwrap();
        assert_eq!(read_content(message).unwrap().0, b"x");

        let salted = password_message(StringToKey::Salted {
            hash_alg: pgp::crypto::hash::HashAlgorithm::Sha256,
            salt: [7; 8],
        });
        let err = check_container(&parse_message(&salted).unwrap()).unwrap_err();
        assert!(err.to_string().contains("fast password hash"), "{err}");

        let mut v4 =
            MessageBuilder::from_bytes("", b"x".to_vec()).seipd_v1(&mut rand::rng(), CIPHER);
        v4.encrypt_with_password(
            StringToKey::new_argon2(&mut rand::rng(), 1, 1, 10),
            &Password::from("pw"),
        )
        .unwrap();
        let v4 = v4.to_vec(&mut rand::rng()).unwrap();
        let err = check_container(&parse_message(&v4).unwrap()).unwrap_err();
        assert!(err.to_string().contains("not v6"), "{err}");
    }

    #[test]
    fn classical_keys_are_rejected() {
        let classic = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(KeyType::Ed25519)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("Classic <classic@example.com>".into())
            .build()
            .unwrap()
            .generate(&mut rand::rng())
            .unwrap();
        let err = keyring::check_policy(&classic.to_public_key()).unwrap_err();
        assert!(err.to_string().contains("not post-quantum"), "{err}");
        keyring::check_policy(&pq_key().to_public_key()).unwrap();
    }
}
