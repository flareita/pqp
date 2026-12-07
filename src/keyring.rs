// Copyright 2026 flare
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Key storage, lookup, algorithm policy, and key validity (expiry and
//! revocation).

use anyhow::{Context, Result, bail};
use pgp::{
    composed::{
        Deserializable, DetachedSignature, SignedPublicKey, SignedPublicSubKey, SignedSecretKey,
    },
    crypto::public_key::PublicKeyAlgorithm,
    packet::{Signature, SignatureType},
    types::{KeyDetails, KeyVersion},
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use crate::util;

/// RFC 9980 signature algorithms accepted for primary keys.
pub fn is_pq_signing(algorithm: PublicKeyAlgorithm) -> bool {
    matches!(
        algorithm,
        PublicKeyAlgorithm::MlDsa65Ed25519
            | PublicKeyAlgorithm::MlDsa87Ed448
            | PublicKeyAlgorithm::SlhDsaShake128s
            | PublicKeyAlgorithm::SlhDsaShake128f
            | PublicKeyAlgorithm::SlhDsaShake256s
    )
}

/// RFC 9980 KEMs accepted for encryption subkeys.
pub fn is_pq_kem(algorithm: PublicKeyAlgorithm) -> bool {
    matches!(
        algorithm,
        PublicKeyAlgorithm::MlKem768X25519 | PublicKeyAlgorithm::MlKem1024X448
    )
}

pub fn algorithm_name(algorithm: PublicKeyAlgorithm) -> String {
    match algorithm {
        PublicKeyAlgorithm::MlDsa65Ed25519 => "ML-DSA-65+Ed25519".into(),
        PublicKeyAlgorithm::MlDsa87Ed448 => "ML-DSA-87+Ed448".into(),
        PublicKeyAlgorithm::SlhDsaShake128s => "SLH-DSA-SHAKE-128s".into(),
        PublicKeyAlgorithm::SlhDsaShake128f => "SLH-DSA-SHAKE-128f".into(),
        PublicKeyAlgorithm::SlhDsaShake256s => "SLH-DSA-SHAKE-256s".into(),
        PublicKeyAlgorithm::MlKem768X25519 => "ML-KEM-768+X25519".into(),
        PublicKeyAlgorithm::MlKem1024X448 => "ML-KEM-1024+X448".into(),
        other => format!("{other:?}"),
    }
}

/// Reject anything that is not a v6 key made only of RFC 9980 algorithms.
pub fn check_policy(cert: &SignedPublicKey) -> Result<()> {
    if cert.primary_key.version() != KeyVersion::V6 {
        bail!("only OpenPGP v6 keys are supported");
    }
    let algorithm = cert.primary_key.algorithm();
    if !is_pq_signing(algorithm) {
        bail!(
            "primary key algorithm {} is not post-quantum (RFC 9980)",
            algorithm_name(algorithm)
        );
    }
    for subkey in &cert.public_subkeys {
        let algorithm = subkey.key.algorithm();
        if !(is_pq_kem(algorithm) || is_pq_signing(algorithm)) {
            bail!(
                "subkey algorithm {} is not post-quantum (RFC 9980)",
                algorithm_name(algorithm)
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    Valid {
        expires: Option<u32>,
    },
    Expired {
        at: u32,
    },
    Revoked,
    /// No valid direct-key self-signature.
    Invalid,
}

impl KeyStatus {
    pub fn is_valid(self) -> bool {
        matches!(self, KeyStatus::Valid { .. })
    }

    pub fn describe(self) -> String {
        match self {
            KeyStatus::Valid { expires: None } => "never expires".into(),
            KeyStatus::Valid { expires: Some(at) } => format!("expires {}", util::format_date(at)),
            KeyStatus::Expired { at } => format!("EXPIRED {}", util::format_date(at)),
            KeyStatus::Revoked => "REVOKED".into(),
            KeyStatus::Invalid => "INVALID (no valid self-signature)".into(),
        }
    }
}

/// The newest signature (by creation time) satisfying `accept`; ties go to
/// the later one in the list.  Signatures dated in the future are ignored.
fn newest(
    signatures: &[Signature],
    now: u32,
    accept: impl Fn(&Signature) -> bool,
) -> Option<&Signature> {
    signatures
        .iter()
        .filter(|sig| sig.created().is_some_and(|t| t.as_secs() <= now))
        .filter(|sig| accept(sig))
        .max_by_key(|sig| sig.created().map(|t| t.as_secs()))
}

/// The current direct-key self-signature (it carries key flags and expiry).
pub fn direct_key_signature(cert: &SignedPublicKey, now: u32) -> Option<&Signature> {
    newest(&cert.details.direct_signatures, now, |sig| {
        sig.typ() == Some(SignatureType::Key) && sig.verify_key(&cert.primary_key).is_ok()
    })
}

pub fn is_revoked(cert: &SignedPublicKey) -> bool {
    cert.details.revocation_signatures.iter().any(|sig| {
        sig.typ() == Some(SignatureType::KeyRevocation) && sig.verify_key(&cert.primary_key).is_ok()
    })
}

/// Absolute expiry of the primary key (`None` = never).
pub fn expiry(cert: &SignedPublicKey, now: u32) -> Result<Option<u32>> {
    let sig = direct_key_signature(cert, now)
        .context("certificate has no valid direct-key self-signature")?;
    Ok(sig
        .key_expiration_time()
        .map(|duration| duration.as_secs())
        .filter(|secs| *secs > 0)
        .map(|secs| cert.primary_key.created_at().as_secs().saturating_add(secs)))
}

pub fn key_status(cert: &SignedPublicKey, now: u32) -> KeyStatus {
    if is_revoked(cert) {
        return KeyStatus::Revoked;
    }
    match expiry(cert, now) {
        Ok(Some(at)) if at <= now => KeyStatus::Expired { at },
        Ok(expires) => KeyStatus::Valid { expires },
        Err(_) => KeyStatus::Invalid,
    }
}

/// The primary key may make data signatures (key flag S on its self-signature).
pub fn can_sign(cert: &SignedPublicKey, now: u32) -> bool {
    direct_key_signature(cert, now).is_some_and(|sig| sig.key_flags().sign())
}

/// The newest valid, unexpired, unrevoked post-quantum encryption subkey.
pub fn encryption_subkey(cert: &SignedPublicKey, now: u32) -> Result<SignedPublicSubKey> {
    cert.public_subkeys
        .iter()
        .filter(|subkey| is_pq_kem(subkey.key.algorithm()))
        .filter(|subkey| {
            let binds = |sig: &Signature, typ| {
                sig.typ() == Some(typ)
                    && sig
                        .verify_subkey_binding(&cert.primary_key, &subkey.key)
                        .is_ok()
            };
            if subkey
                .signatures
                .iter()
                .any(|sig| binds(sig, SignatureType::SubkeyRevocation))
            {
                return false;
            }
            let Some(binding) = newest(&subkey.signatures, now, |sig| {
                binds(sig, SignatureType::SubkeyBinding)
            }) else {
                return false;
            };
            let flags = binding.key_flags();
            let expired = binding
                .key_expiration_time()
                .map(|duration| duration.as_secs())
                .filter(|secs| *secs > 0)
                .is_some_and(|secs| subkey.key.created_at().as_secs().saturating_add(secs) <= now);
            (flags.encrypt_comms() || flags.encrypt_storage()) && !expired
        })
        .max_by_key(|subkey| subkey.key.created_at().as_secs())
        .cloned()
        .with_context(|| {
            format!(
                "key {} has no valid post-quantum encryption subkey",
                fingerprint_hex(cert)
            )
        })
}

/// A key known to the local keyring.
#[derive(Clone)]
pub struct KeyEntry {
    /// Uppercase hex fingerprint of the primary key.
    pub fingerprint: String,
    pub uids: Vec<String>,
    /// The public certificate (derived from `secret` when that is present).
    pub cert: SignedPublicKey,
    pub secret: Option<SignedSecretKey>,
    /// File backing this entry.
    pub path: PathBuf,
}

impl KeyEntry {
    fn new(cert: SignedPublicKey, secret: Option<SignedSecretKey>, path: PathBuf) -> Self {
        Self {
            fingerprint: fingerprint_hex(&cert),
            uids: uids_of(&cert),
            cert,
            secret,
            path,
        }
    }

    pub fn primary_uid(&self) -> Option<&str> {
        self.cert
            .details
            .users
            .iter()
            .find(|user| user.is_primary())
            .and_then(|user| user.id.as_str())
            .or_else(|| self.uids.first().map(String::as_str))
    }

    /// The v6 key ID: the first 16 hex digits of the fingerprint.
    pub fn key_id(&self) -> &str {
        &self.fingerprint[..self.fingerprint.len().min(16)]
    }

    /// `KEYID "Primary UID"`, for messages.
    pub fn describe(&self) -> String {
        match self.primary_uid() {
            Some(uid) => format!("{} \"{uid}\"", self.key_id()),
            None => self.key_id().to_string(),
        }
    }

    pub fn is_secret(&self) -> bool {
        self.secret.is_some()
    }

    pub fn secret_key(&self) -> Result<&SignedSecretKey> {
        self.secret
            .as_ref()
            .with_context(|| format!("no secret key available for {}", self.fingerprint))
    }

    pub fn status(&self, now: u32) -> KeyStatus {
        key_status(&self.cert, now)
    }

    fn matches(&self, query: &Query) -> bool {
        match query {
            Query::Fingerprint(prefix) => self.fingerprint.starts_with(prefix.as_str()),
            Query::Email(email) => self
                .uids
                .iter()
                .any(|uid| email_of(uid).eq_ignore_ascii_case(email)),
            Query::Text(text) => self
                .uids
                .iter()
                .any(|uid| uid.to_lowercase().contains(text.as_str())),
        }
    }
}

enum Query {
    /// At least a full key ID (16 hex digits), matched as a fingerprint prefix.
    Fingerprint(String),
    /// Exact e-mail address (`alice@example.com` or `<alice@example.com>`).
    Email(String),
    /// Case-insensitive substring of a user ID.
    Text(String),
}

impl Query {
    fn parse(query: &str) -> Result<Self> {
        let query = query.trim();
        if query.is_empty() {
            bail!("empty key specification");
        }
        let hex = query
            .strip_prefix("0x")
            .or_else(|| query.strip_prefix("0X"))
            .unwrap_or(query);
        let hex: String = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if hex.chars().all(|c| c.is_ascii_hexdigit()) {
            if hex.len() >= 16 {
                return Ok(Query::Fingerprint(hex.to_ascii_uppercase()));
            }
            if query.starts_with("0x") || query.starts_with("0X") {
                bail!("'{query}' is too short; give at least the 16-digit key ID");
            }
        }
        if query.contains('@') {
            let email = query.trim_start_matches('<').trim_end_matches('>');
            return Ok(Query::Email(email.to_string()));
        }
        Ok(Query::Text(query.to_lowercase()))
    }
}

/// The address inside `<...>`, or the whole user ID when there is none.
fn email_of(uid: &str) -> &str {
    match (uid.rfind('<'), uid.rfind('>')) {
        (Some(start), Some(end)) if start < end => &uid[start + 1..end],
        _ => uid.trim(),
    }
}

pub struct Keyring {
    pub home: PathBuf,
    public_dir: PathBuf,
    secret_dir: PathBuf,
    pub revocs_dir: PathBuf,
}

impl Keyring {
    pub fn open(home: PathBuf) -> Result<Self> {
        let keyring = Self {
            public_dir: home.join("public"),
            secret_dir: home.join("secret"),
            revocs_dir: home.join("revocs"),
            home,
        };
        for dir in [
            &keyring.home,
            &keyring.public_dir,
            &keyring.secret_dir,
            &keyring.revocs_dir,
        ] {
            ensure_private_dir(dir)?;
        }
        Ok(keyring)
    }

    /// Load every key that parses, passes the post-quantum policy and has
    /// valid self-signatures.  Secret keys provide their public certificate.
    pub fn load(&self) -> Result<Vec<KeyEntry>> {
        let mut keys: BTreeMap<String, KeyEntry> = BTreeMap::new();

        for path in key_files(&self.public_dir)? {
            match read_key(&path, parse_public_key) {
                Ok(cert) => {
                    let entry = KeyEntry::new(cert, None, path);
                    keys.insert(entry.fingerprint.clone(), entry);
                }
                Err(err) => warn_ignored(&path, &err),
            }
        }
        for path in key_files(&self.secret_dir)? {
            match read_key(&path, parse_secret_key) {
                Ok(secret) => {
                    let entry = KeyEntry::new(secret.to_public_key(), Some(secret), path);
                    keys.insert(entry.fingerprint.clone(), entry);
                }
                Err(err) => warn_ignored(&path, &err),
            }
        }
        Ok(keys.into_values().collect())
    }

    pub fn load_secrets(&self) -> Result<Vec<KeyEntry>> {
        Ok(self
            .load()?
            .into_iter()
            .filter(KeyEntry::is_secret)
            .collect())
    }

    /// Every key matching `query`.
    pub fn find(&self, query: &str) -> Result<Vec<KeyEntry>> {
        let parsed = Query::parse(query)?;
        Ok(self
            .load()?
            .into_iter()
            .filter(|key| key.matches(&parsed))
            .collect())
    }

    /// Exactly one key matching `query` among those `usable` accepts.
    /// `usable` returns why a key cannot be used, for the error message.
    pub fn find_one(
        &self,
        query: &str,
        usable: impl Fn(&KeyEntry) -> Result<()>,
    ) -> Result<KeyEntry> {
        let matches = self.find(query)?;
        if matches.is_empty() {
            bail!("no key matches '{query}'");
        }
        let mut rejected = Vec::new();
        let mut accepted = Vec::new();
        for key in matches {
            match usable(&key) {
                Ok(()) => accepted.push(key),
                Err(err) => rejected.push(format!("  {}: {err:#}", key.describe())),
            }
        }
        match accepted.len() {
            1 => Ok(accepted.remove(0)),
            0 => bail!("no usable key matches '{query}':\n{}", rejected.join("\n")),
            _ => {
                let list: Vec<String> = accepted
                    .iter()
                    .map(|key| format!("  {}", key.describe()))
                    .collect();
                bail!(
                    "'{query}' is ambiguous; use the fingerprint of one of:\n{}",
                    list.join("\n")
                )
            }
        }
    }

    pub fn save(&self, entry: &KeyEntry) -> Result<PathBuf> {
        let fingerprint = &entry.fingerprint;
        let (path, armor) = match &entry.secret {
            Some(secret) => (
                self.secret_dir.join(format!("{fingerprint}.asc")),
                secret.to_armored_string(None.into()),
            ),
            None => (
                self.public_dir.join(format!("{fingerprint}.asc")),
                entry.cert.to_armored_string(None.into()),
            ),
        };
        let armor = armor.context("serializing key")?;
        util::write_atomic(&path, armor.as_bytes())?;
        Ok(path)
    }

    /// Import one transferable public or secret key, or a revocation
    /// certificate.  Existing keys are merged, never replaced: an import can
    /// add revocations, newer self-signatures and subkeys, but it cannot drop
    /// a revocation or overwrite secret key material.
    pub fn import(&self, bytes: &[u8]) -> Result<Imported> {
        // Skip a text preamble (as in revocation certificates).
        let bytes = find(bytes, b"\n-----BEGIN PGP")
            .filter(|_| !util::looks_armored(bytes))
            .map_or(bytes, |at| &bytes[at + 1..]);
        let secret_error = match parse_secret_key(bytes) {
            Ok(secret) => {
                secret
                    .verify_bindings()
                    .context("secret key self-signatures are invalid")?;
                let cert = secret.to_public_key();
                check_policy(&cert)?;
                return self.store(KeyEntry::new(cert, Some(secret), PathBuf::new()));
            }
            Err(err) => err,
        };
        let public_error = match parse_public_key(bytes) {
            Ok(cert) => {
                cert.verify_bindings()
                    .context("public key self-signatures are invalid")?;
                check_policy(&cert)?;
                return self.store(KeyEntry::new(cert, None, PathBuf::new()));
            }
            Err(err) => err,
        };
        if let Ok(signature) = parse_detached_signature(bytes)
            && signature.signature.typ() == Some(SignatureType::KeyRevocation)
        {
            return self.import_revocation(signature.signature);
        }
        bail!(
            "input is not a post-quantum OpenPGP key or revocation certificate\n  \
             as secret key: {secret_error:#}\n  as public key: {public_error:#}"
        )
    }

    fn store(&self, mut new: KeyEntry) -> Result<Imported> {
        let existing = self
            .load()?
            .into_iter()
            .find(|key| key.fingerprint == new.fingerprint);
        let outcome = match existing {
            None => ImportOutcome::New,
            Some(mut old) => {
                let changed = merge_cert(&mut old, &new.cert);
                let gained_secret = old.secret.is_none() && new.secret.is_some();
                if gained_secret {
                    // Keep the new secret material, carrying over what we knew.
                    merge_cert(&mut new, &old.cert);
                    ImportOutcome::Updated
                } else {
                    if new.secret.is_some() {
                        eprintln!(
                            "pqp: note: secret key {} already present; kept the existing secret material",
                            old.fingerprint
                        );
                    }
                    new = old;
                    if changed {
                        ImportOutcome::Updated
                    } else {
                        ImportOutcome::Unchanged
                    }
                }
            }
        };
        if outcome != ImportOutcome::Unchanged {
            new.path = self.save(&new)?;
        }
        Ok(Imported {
            entry: new,
            outcome,
        })
    }

    fn import_revocation(&self, signature: Signature) -> Result<Imported> {
        let issuers: Vec<String> = signature
            .issuer_fingerprint()
            .iter()
            .map(|fp| fp.to_string().to_uppercase())
            .collect();
        let mut entry = self
            .load()?
            .into_iter()
            .find(|key| issuers.contains(&key.fingerprint))
            .context("revocation certificate for a key that is not in the keyring")?;
        signature
            .verify_key(&entry.cert.primary_key)
            .context("revocation certificate does not verify")?;
        let mut revoked = entry.cert.clone();
        revoked.details.revocation_signatures.push(signature);
        let outcome = if merge_cert(&mut entry, &revoked) {
            entry.path = self.save(&entry)?;
            ImportOutcome::Revoked
        } else {
            ImportOutcome::Unchanged
        };
        Ok(Imported { entry, outcome })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportOutcome {
    New,
    Updated,
    Revoked,
    Unchanged,
}

pub struct Imported {
    pub entry: KeyEntry,
    pub outcome: ImportOutcome,
}

/// Add the revocations, direct-key signatures and subkeys of `from` that
/// `into` does not have yet.  Returns whether anything changed.
pub fn merge_cert(into: &mut KeyEntry, from: &SignedPublicKey) -> bool {
    fn add(target: &mut Vec<Signature>, source: &[Signature]) -> bool {
        let mut changed = false;
        for sig in source {
            if !target.contains(sig) {
                target.push(sig.clone());
                changed = true;
            }
        }
        changed
    }

    let mut changed = false;
    if let Some(secret) = &mut into.secret {
        changed |= add(
            &mut secret.details.revocation_signatures,
            &from.details.revocation_signatures,
        );
        changed |= add(
            &mut secret.details.direct_signatures,
            &from.details.direct_signatures,
        );
        for subkey in &from.public_subkeys {
            if let Some(own) = secret
                .secret_subkeys
                .iter_mut()
                .find(|own| own.key.fingerprint() == subkey.key.fingerprint())
            {
                changed |= add(&mut own.signatures, &subkey.signatures);
            }
        }
        into.cert = secret.to_public_key();
    } else {
        let cert = &mut into.cert;
        changed |= add(
            &mut cert.details.revocation_signatures,
            &from.details.revocation_signatures,
        );
        changed |= add(
            &mut cert.details.direct_signatures,
            &from.details.direct_signatures,
        );
        for subkey in &from.public_subkeys {
            match cert
                .public_subkeys
                .iter_mut()
                .find(|own| own.key.fingerprint() == subkey.key.fingerprint())
            {
                Some(own) => changed |= add(&mut own.signatures, &subkey.signatures),
                None => {
                    cert.public_subkeys.push(subkey.clone());
                    changed = true;
                }
            }
        }
    }
    changed
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn fingerprint_hex(key: &impl KeyDetails) -> String {
    key.fingerprint().to_string().to_uppercase()
}

pub fn uids_of(cert: &SignedPublicKey) -> Vec<String> {
    cert.details
        .users
        .iter()
        .filter_map(|user| user.id.as_str().map(ToOwned::to_owned))
        .collect()
}

pub fn secret_key_encrypted(key: &SignedSecretKey) -> bool {
    key.primary_key.secret_params().is_encrypted()
        || key
            .secret_subkeys
            .iter()
            .any(|subkey| subkey.key.secret_params().is_encrypted())
}

fn read_key<K>(path: &Path, parse: fn(&[u8]) -> Result<K>) -> Result<K>
where
    K: CheckedKey,
{
    let bytes = fs::read(path)?;
    let key = parse(&bytes)?;
    key.check()?;
    Ok(key)
}

trait CheckedKey {
    fn check(&self) -> Result<()>;
}

impl CheckedKey for SignedPublicKey {
    fn check(&self) -> Result<()> {
        self.verify_bindings().context("invalid self-signatures")?;
        check_policy(self)
    }
}

impl CheckedKey for SignedSecretKey {
    fn check(&self) -> Result<()> {
        self.verify_bindings().context("invalid self-signatures")?;
        check_policy(&self.to_public_key())
    }
}

fn warn_ignored(path: &Path, err: &anyhow::Error) {
    eprintln!("pqp: warning: ignoring {}: {err:#}", path.display());
}

pub fn parse_public_key(bytes: &[u8]) -> Result<SignedPublicKey> {
    if util::looks_armored(bytes) {
        let (key, _) =
            SignedPublicKey::from_armor_single(bytes).context("parsing armored public key")?;
        Ok(key)
    } else {
        SignedPublicKey::from_bytes(bytes).context("parsing binary public key")
    }
}

pub fn parse_secret_key(bytes: &[u8]) -> Result<SignedSecretKey> {
    if util::looks_armored(bytes) {
        let (key, _) =
            SignedSecretKey::from_armor_single(bytes).context("parsing armored secret key")?;
        Ok(key)
    } else {
        SignedSecretKey::from_bytes(bytes).context("parsing binary secret key")
    }
}

pub fn parse_detached_signature(bytes: &[u8]) -> Result<DetachedSignature> {
    if util::looks_armored(bytes) {
        let (signature, _) =
            DetachedSignature::from_armor_single(bytes).context("parsing armored signature")?;
        Ok(signature)
    } else {
        DetachedSignature::from_bytes(bytes).context("parsing binary signature")
    }
}

fn key_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let is_key = path.extension().is_some_and(|ext| ext == "asc")
            && !entry.file_name().to_string_lossy().starts_with('.');
        if is_key && entry.file_type()?.is_file() {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

/// Create the directory with mode 0700, or check that an existing one is
/// not accessible to group or others.  Existing directories are never
/// chmod-ed: `--homedir ~` must not silently change the home directory.
fn ensure_private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(path)
            .with_context(|| format!("creating {}", path.display()))?;
        return Ok(());
    }
    let metadata = fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if !metadata.is_dir() {
        bail!("{} is not a directory", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!(
                "unsafe permissions on {}; run: chmod 700 '{}'",
                path.display(),
                path.display()
            );
        }
    }
    Ok(())
}
