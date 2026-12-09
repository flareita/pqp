// Copyright 2026 flare
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Message digests and HMACs with GnuPG's `--print-md` output format.

use anyhow::{Result, bail};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use std::{
    fs::File,
    io::{self, Read},
};

/// The algorithms pqp computes, all with at least 256-bit output. MD5, SHA-1,
/// RIPEMD-160 and SHA-224 are left out on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

impl Algo {
    /// The order of `--print-mds`, as in GnuPG, followed by SHA-3.
    pub const ALL: [Algo; 6] = [
        Algo::Sha256,
        Algo::Sha384,
        Algo::Sha512,
        Algo::Sha3_256,
        Algo::Sha3_384,
        Algo::Sha3_512,
    ];

    /// Accepts GnuPG's names (`SHA256`), dashed names (`SHA-256`,
    /// `SHA3-256`) and underscores, in any case.
    pub fn parse(name: &str) -> Result<Self> {
        let key: String = name
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .collect::<String>()
            .to_ascii_uppercase();
        Ok(match key.as_str() {
            "SHA256" => Self::Sha256,
            "SHA384" => Self::Sha384,
            "SHA512" => Self::Sha512,
            "SHA3256" => Self::Sha3_256,
            "SHA3384" => Self::Sha3_384,
            "SHA3512" => Self::Sha3_512,
            "MD5" | "SHA1" | "RIPEMD160" | "RMD160" => {
                bail!("{name} is not supported: it is a legacy algorithm")
            }
            "SHA224" => {
                bail!("{name} is not supported: pqp needs at least 256-bit digests")
            }
            _ => bail!(
                "unknown digest algorithm {name:?}, use SHA256, SHA384, SHA512, SHA3-256, \
                 SHA3-384 or SHA3-512"
            ),
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_384 => "SHA3-384",
            Self::Sha3_512 => "SHA3-512",
        }
    }

    pub fn output_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

    pub fn hasher(self) -> Box<dyn Hasher> {
        match self {
            Self::Sha256 => Box::new(Plain(Sha256::new())),
            Self::Sha384 => Box::new(Plain(Sha384::new())),
            Self::Sha512 => Box::new(Plain(Sha512::new())),
            Self::Sha3_256 => Box::new(Plain(Sha3_256::new())),
            Self::Sha3_384 => Box::new(Plain(Sha3_384::new())),
            Self::Sha3_512 => Box::new(Plain(Sha3_512::new())),
        }
    }

    /// HMAC (RFC 2104). Keys of any length are accepted: a key longer than
    /// the hash block is hashed first.
    pub fn hmac(self, key: &[u8]) -> Box<dyn Hasher> {
        fn keyed<M: Mac + hmac::digest::KeyInit + 'static>(key: &[u8]) -> Box<dyn Hasher> {
            Box::new(Keyed(
                <M as hmac::digest::KeyInit>::new_from_slice(key)
                    .expect("HMAC accepts keys of any length"),
            ))
        }
        match self {
            Self::Sha256 => keyed::<Hmac<Sha256>>(key),
            Self::Sha384 => keyed::<Hmac<Sha384>>(key),
            Self::Sha512 => keyed::<Hmac<Sha512>>(key),
            Self::Sha3_256 => keyed::<Hmac<Sha3_256>>(key),
            Self::Sha3_384 => keyed::<Hmac<Sha3_384>>(key),
            Self::Sha3_512 => keyed::<Hmac<Sha3_512>>(key),
        }
    }
}

pub trait Hasher {
    fn update(&mut self, data: &[u8]);
    fn finish(self: Box<Self>) -> Vec<u8>;
}

struct Plain<D>(D);

impl<D: Digest> Hasher for Plain<D> {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }
    fn finish(self: Box<Self>) -> Vec<u8> {
        self.0.finalize().to_vec()
    }
}

struct Keyed<M>(M);

impl<M: Mac> Hasher for Keyed<M> {
    fn update(&mut self, data: &[u8]) {
        Mac::update(&mut self.0, data);
    }
    fn finish(self: Box<Self>) -> Vec<u8> {
        self.0.finalize().into_bytes().to_vec()
    }
}

/// Streams `reader` through every hasher, without reading it whole.
pub fn digest_reader(mut reader: impl Read, hashers: &mut [Box<dyn Hasher>]) -> io::Result<()> {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        for hasher in hashers.iter_mut() {
            hasher.update(&buffer[..read]);
        }
    }
}

/// Opens FILE, or stdin for `-`.
pub fn open(file: &str) -> io::Result<Box<dyn Read>> {
    if file == "-" {
        Ok(Box::new(io::stdin().lock()))
    } else {
        Ok(Box::new(File::open(file)?))
    }
}

/// GnuPG's `print_hex`: `FILE: ` (nothing for stdin), then with `--print-mds`
/// the right-aligned algorithm name and ` = `, then upper-case hex in groups
/// of four bytes. A group goes on a new line, indented under the first group,
/// when it and its leading space would pass column 79.
pub fn format_gpg(file: Option<&str>, label: Option<&str>, bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut indent = 0;
    if let Some(file) = file {
        out.push_str(file);
        out.push_str(": ");
        indent = file.len() + 2;
    }
    if indent > 40 {
        out.push('\n');
        indent = 0;
    }
    if let Some(label) = label {
        let prefix = format!("{label:>6} = ");
        indent += prefix.len();
        out.push_str(&prefix);
    }
    let mut count = indent;
    for (i, byte) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            if count + 9 > 79 {
                out.push('\n');
                out.push_str(&" ".repeat(indent));
                count = indent;
            } else {
                out.push(' ');
                count += 1;
            }
        }
        out.push_str(&format!("{byte:02X}"));
        count += 2;
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn digest(algo: Algo, data: &[u8]) -> String {
        let mut hasher = algo.hasher();
        hasher.update(data);
        hex(&hasher.finish())
    }

    fn mac(algo: Algo, key: &[u8], data: &[u8]) -> String {
        let mut hasher = algo.hmac(key);
        hasher.update(data);
        hex(&hasher.finish())
    }

    #[test]
    fn names() {
        assert_eq!(Algo::parse("sha256").unwrap(), Algo::Sha256);
        assert_eq!(Algo::parse("SHA-512").unwrap(), Algo::Sha512);
        assert_eq!(Algo::parse("sha3_256").unwrap(), Algo::Sha3_256);
        assert_eq!(Algo::parse("SHA3-512").unwrap(), Algo::Sha3_512);
        assert!(Algo::parse("H8").is_err());
        assert!(Algo::parse("SHA1").is_err());
        assert!(Algo::parse("MD5").is_err());
        assert!(Algo::parse("SHA224").is_err());
        assert!(Algo::parse("BLAKE2").is_err());
    }

    // FIPS 180-4 and FIPS 202 example values for "abc".
    #[test]
    fn digests_of_abc() {
        assert_eq!(
            digest(Algo::Sha256, b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            digest(Algo::Sha384, b"abc"),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            digest(Algo::Sha512, b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            digest(Algo::Sha3_256, b"abc"),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            digest(Algo::Sha3_384, b"abc"),
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2\
             98d88cea927ac7f539f1edf228376d25"
        );
        assert_eq!(
            digest(Algo::Sha3_512, b"abc"),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
    }

    // RFC 4231 test cases 1 and 6 (key longer than the block).
    #[test]
    fn hmac_sha2_rfc4231() {
        let key = [0x0b; 20];
        assert_eq!(
            mac(Algo::Sha256, &key, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            mac(Algo::Sha512, &key, b"Hi There"),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        let long_key = [0xaa; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            mac(Algo::Sha256, &long_key, data),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    // NIST HMAC-SHA3 example values (HMAC_SHA3-256.pdf / HMAC_SHA3-512.pdf),
    // sample 1: key 00..1f, "Sample message for keylen<blocklen".
    #[test]
    fn hmac_sha3_nist() {
        let key: Vec<u8> = (0u8..32).collect();
        assert_eq!(
            mac(Algo::Sha3_256, &key, b"Sample message for keylen<blocklen"),
            "4fe8e202c4f058e8dddc23d8c34e467343e23555e24fc2f025d598f558f67205"
        );
        let key: Vec<u8> = (0u8..48).collect();
        assert_eq!(
            mac(Algo::Sha3_384, &key, b"Sample message for keylen<blocklen"),
            "d588a3c51f3f2d906e8298c1199aa8ff6296218127f6b38a90b6afe2c5617725\
             bc99987f79b22a557b6520db710b7f42"
        );
        let key: Vec<u8> = (0u8..64).collect();
        assert_eq!(
            mac(Algo::Sha3_512, &key, b"Sample message for keylen<blocklen"),
            "4efd629d6c71bf86162658f29943b1c308ce27cdfa6db0d9c3ce81763f9cbce5\
             f7ebe9868031db1a8f8eb7b6b95e5c5e3f657a8996c86a2f6527e307f0213196"
        );
    }

    #[test]
    fn gpg_layout() {
        let sha256 = Algo::Sha256.hasher().finish();
        assert_eq!(
            format_gpg(Some("empty"), None, &sha256),
            "empty: E3B0C442 98FC1C14 9AFBF4C8 996FB924 27AE41E4 649B934C A495991B 7852B855\n"
        );
        assert_eq!(
            format_gpg(None, None, &sha256),
            "E3B0C442 98FC1C14 9AFBF4C8 996FB924 27AE41E4 649B934C A495991B 7852B855\n"
        );
        let sha512 = Algo::Sha512.hasher().finish();
        assert_eq!(
            format_gpg(Some("empty"), Some("SHA512"), &sha512),
            "empty: SHA512 = CF83E135 7EEFB8BD F1542850 D66D8007 D620E405 0B5715DC 83F4A921\n\
             \x20               D36CE9CE 47D0D13C 5D85F2B0 FF8318D2 877EEC2F 63B931BD 47417A81\n\
             \x20               A538327A F927DA3E\n"
        );
    }
}
