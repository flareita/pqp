// Copyright 2026 flare
// SPDX-License-Identifier: MIT OR Apache-2.0

use anyhow::{Result, bail};
use pgp::{composed::KeyType, crypto::hash::HashAlgorithm};

/// RFC 9980 algorithm suites supported by this tool.
///
/// A suite bundles the composite signature algorithm with the composite KEM
/// used for the encryption subkey.  The hash is the one required for the
/// composite signature (SHA3 for ML-DSA; SHA3-512 for the 256-bit SLH-DSA
/// variant).
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    #[default]
    MlDsa65Ed25519,
    MlDsa87Ed448,
    SlhDsaShake128s,
    SlhDsaShake128f,
    SlhDsaShake256s,
}

impl Suite {
    /// Parse the ALGO argument of `--quick-generate-key`.
    pub fn parse(value: &str) -> Result<Self> {
        Ok(match value.to_ascii_lowercase().as_str() {
            "default" | "future-default" | "pqc" | "ml-dsa-65+ed25519" | "mldsa65" => {
                Self::MlDsa65Ed25519
            }
            "ml-dsa-87+ed448" | "mldsa87" => Self::MlDsa87Ed448,
            "slh-dsa-shake-128s" | "slhdsa128s" => Self::SlhDsaShake128s,
            "slh-dsa-shake-128f" | "slhdsa128f" => Self::SlhDsaShake128f,
            "slh-dsa-shake-256s" | "slhdsa256s" => Self::SlhDsaShake256s,
            other => bail!(
                "unsupported algorithm '{other}'; use ml-dsa-65+ed25519 (default), \
                 ml-dsa-87+ed448, slh-dsa-shake-128s, slh-dsa-shake-128f or slh-dsa-shake-256s"
            ),
        })
    }

    pub fn signing_key_type(self) -> KeyType {
        match self {
            Self::MlDsa65Ed25519 => KeyType::MlDsa65Ed25519,
            Self::MlDsa87Ed448 => KeyType::MlDsa87Ed448,
            Self::SlhDsaShake128s => KeyType::SlhDsaShake128s,
            Self::SlhDsaShake128f => KeyType::SlhDsaShake128f,
            Self::SlhDsaShake256s => KeyType::SlhDsaShake256s,
        }
    }

    pub fn encryption_key_type(self) -> KeyType {
        match self {
            Self::MlDsa65Ed25519 | Self::SlhDsaShake128s | Self::SlhDsaShake128f => {
                KeyType::MlKem768X25519
            }
            Self::MlDsa87Ed448 | Self::SlhDsaShake256s => KeyType::MlKem1024X448,
        }
    }

    pub fn hash(self) -> HashAlgorithm {
        match self {
            Self::MlDsa65Ed25519 | Self::SlhDsaShake128s | Self::SlhDsaShake128f => {
                HashAlgorithm::Sha3_256
            }
            Self::MlDsa87Ed448 | Self::SlhDsaShake256s => HashAlgorithm::Sha3_512,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa65Ed25519 => "ML-DSA-65+Ed25519 / ML-KEM-768+X25519",
            Self::MlDsa87Ed448 => "ML-DSA-87+Ed448 / ML-KEM-1024+X448",
            Self::SlhDsaShake128s => "SLH-DSA-SHAKE-128s / ML-KEM-768+X25519",
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f / ML-KEM-768+X25519",
            Self::SlhDsaShake256s => "SLH-DSA-SHAKE-256s / ML-KEM-1024+X448",
        }
    }
}
