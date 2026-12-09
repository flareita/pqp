// Copyright 2026 flare
// SPDX-License-Identifier: MIT OR Apache-2.0

use anyhow::{Context, Result, bail};
use pgp::types::Password;
use std::{
    fs::{self, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// Default validity of a new key (GnuPG-style period, see [`parse_expiry`]).
pub const DEFAULT_EXPIRY: &str = "2y";

const DAY: u64 = 86_400;

/// Read a file, or stdin when the path is `-`.
pub fn read_input(path: &Path) -> Result<Vec<u8>> {
    if path == Path::new("-") {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .context("reading standard input")?;
        Ok(buf)
    } else {
        fs::read(path).with_context(|| format!("reading {}", path.display()))
    }
}

/// Write to a file, or to stdout when the path is missing or `-`.
///
/// Files are created with mode 0600.  An existing file is replaced only with
/// `overwrite` (GPG `--yes`), and always atomically: data goes to a fresh
/// temporary file that is then renamed over the target, so a symlink at the
/// target is replaced rather than followed.
pub fn write_output(path: Option<&Path>, data: &[u8], overwrite: bool) -> Result<()> {
    let Some(path) = path.filter(|path| *path != Path::new("-")) else {
        let mut out = io::stdout().lock();
        out.write_all(data).context("writing standard output")?;
        return out.flush().context("flushing standard output");
    };
    if fs::symlink_metadata(path).is_ok() && !overwrite {
        bail!("{} already exists; use --yes to overwrite", path.display());
    }
    write_atomic(path, data)
}

/// Create `path` with mode 0600 through a temporary file and a rename.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = temp_path(path);
    let result = (|| {
        let mut file = create_private(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.with_context(|| format!("writing {}", path.display()))
}

fn temp_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let nonce: u64 = rand::random();
    path.with_file_name(format!(".{name}.{nonce:016x}.tmp"))
}

fn create_private(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Passphrase for a new key.  An explicitly empty passphrase creates an
/// unprotected key; nothing at all is an error unless we can prompt.
pub fn new_key_passphrase(given: Option<String>, can_prompt: bool) -> Result<Option<String>> {
    if let Some(passphrase) = given {
        return Ok((!passphrase.is_empty()).then_some(passphrase));
    }
    if !can_prompt {
        bail!(
            "a passphrase is required for the new key: use --passphrase, --passphrase-file \
             or PQP_PASSPHRASE (--passphrase '' creates an unprotected key)"
        );
    }
    let first = rpassword::prompt_password("New passphrase (empty for an unprotected key): ")
        .context("reading passphrase")?;
    let second = rpassword::prompt_password("Repeat passphrase: ").context("reading passphrase")?;
    if first != second {
        bail!("passphrases do not match");
    }
    if first.is_empty() {
        eprintln!("pqp: warning: the secret key will be stored unprotected");
    }
    Ok((!first.is_empty()).then_some(first))
}

/// Password for a new password-encrypted message (`-c`). It is asked twice
/// and it cannot be empty.
pub fn new_message_password(given: Option<&str>, can_prompt: bool) -> Result<Password> {
    let password = match given {
        Some(password) => password.to_string(),
        None => {
            if !can_prompt {
                bail!(
                    "--symmetric needs a password: use --passphrase-file, PQP_PASSPHRASE \
                     or --passphrase"
                );
            }
            let first = rpassword::prompt_password("Password for the message: ")
                .context("reading password")?;
            let second =
                rpassword::prompt_password("Repeat password: ").context("reading password")?;
            if first != second {
                bail!("passwords do not match");
            }
            first
        }
    };
    if password.is_empty() {
        bail!("the message password cannot be empty");
    }
    Ok(Password::from(password))
}

/// Password that opens an existing password-encrypted message.
pub fn message_password(given: Option<&str>, can_prompt: bool) -> Result<Password> {
    if let Some(password) = given {
        return Ok(Password::from(password));
    }
    if !can_prompt {
        bail!("the message is encrypted with a password: use --passphrase-file or PQP_PASSPHRASE");
    }
    let password =
        rpassword::prompt_password("Password for the message: ").context("reading password")?;
    Ok(Password::from(password))
}

/// Passphrase that unlocks existing secret key material.
pub fn unlock_passphrase(
    given: Option<&str>,
    encrypted: bool,
    can_prompt: bool,
    what: &str,
) -> Result<Password> {
    if let Some(passphrase) = given {
        return Ok(Password::from(passphrase));
    }
    if !encrypted {
        return Ok(Password::empty());
    }
    if !can_prompt {
        bail!("a passphrase is required for {what}; use --passphrase-file or PQP_PASSPHRASE");
    }
    let passphrase = rpassword::prompt_password(format!("Passphrase for {what}: "))
        .context("reading passphrase")?;
    Ok(Password::from(passphrase))
}

pub fn stdin_is_terminal() -> bool {
    io::stdin().is_terminal()
}

pub fn default_home() -> Result<PathBuf> {
    let home = dirs::home_dir().context("cannot determine home directory")?;
    Ok(home.join(".pqp"))
}

pub fn now() -> u32 {
    // Test hook to simulate the passing of time; compiled out of release builds.
    #[cfg(debug_assertions)]
    if let Some(secs) = std::env::var("PQP_TEST_NOW")
        .ok()
        .and_then(|value| value.parse().ok())
    {
        return secs;
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    u32::try_from(secs).unwrap_or(u32::MAX)
}

/// Parse a GnuPG-style expiry and return the absolute expiry time, or `None`
/// for a key that never expires.
///
/// Accepted: `never`/`none`/`0`, `-`/`default` (= [`DEFAULT_EXPIRY`]),
/// `N` (days), `Nd`, `Nw`, `Nm` (30 days), `Ny` (365 days), `YYYY-MM-DD`.
pub fn parse_expiry(value: &str, now: u32) -> Result<Option<u32>> {
    let value = value.trim().to_ascii_lowercase();
    let value = match value.as_str() {
        "never" | "none" | "0" => return Ok(None),
        "-" | "default" | "" => DEFAULT_EXPIRY.to_string(),
        _ => value,
    };

    let at = if let Some(date) = parse_date(&value) {
        date
    } else {
        let (number, unit) = match value.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
            Some((index, _)) => value.split_at(index),
            None => (value.as_str(), "d"),
        };
        let count: u64 = number
            .parse()
            .with_context(|| format!("invalid expiry '{value}'"))?;
        let unit = match unit {
            "d" => DAY,
            "w" => 7 * DAY,
            "m" => 30 * DAY,
            "y" => 365 * DAY,
            _ => bail!("invalid expiry '{value}'; use e.g. 1y, 6m, 90d, 2027-12-31 or never"),
        };
        if count == 0 {
            bail!("invalid expiry '{value}'");
        }
        u64::from(now).saturating_add(count.saturating_mul(unit))
    };

    if at <= u64::from(now) {
        bail!("expiry '{value}' is not in the future");
    }
    u32::try_from(at)
        .map(Some)
        .map_err(|_| anyhow::anyhow!("expiry '{value}' is too far in the future"))
}

fn parse_date(value: &str) -> Option<u64> {
    let mut parts = value.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if civil_from_days(days) != (year, month, day) {
        return None; // e.g. 2027-02-30
    }
    u64::try_from(days).ok().map(|days| days * DAY)
}

/// `YYYY-MM-DD` in UTC.
pub fn format_date(timestamp: u32) -> String {
    let (year, month, day) = civil_from_days(i64::from(timestamp) / DAY as i64);
    format!("{year:04}-{month:02}-{day:02}")
}

// Howard Hinnant's civil calendar algorithms.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let month = i64::from(month);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

pub fn looks_armored(input: &[u8]) -> bool {
    input
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .is_some_and(|i| input[i..].starts_with(b"-----BEGIN PGP"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        assert_eq!(format_date(0), "1970-01-01");
        let at = parse_date("2028-02-29").unwrap();
        assert_eq!(format_date(at as u32), "2028-02-29");
        assert!(parse_date("2027-02-29").is_none());
    }

    #[test]
    fn expiry_periods() {
        let now = 1_000_000_000;
        assert_eq!(parse_expiry("never", now).unwrap(), None);
        assert_eq!(parse_expiry("10", now).unwrap(), Some(now + 10 * 86_400));
        assert_eq!(parse_expiry("2w", now).unwrap(), Some(now + 14 * 86_400));
        assert_eq!(parse_expiry("1y", now).unwrap(), Some(now + 365 * 86_400));
        assert_eq!(parse_expiry("-", now).unwrap(), Some(now + 730 * 86_400));
        assert!(parse_expiry("2000-01-01", now).is_err());
        assert!(parse_expiry("3x", now).is_err());
    }
}
