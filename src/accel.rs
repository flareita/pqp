// Copyright 2026 flare
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reports the AES implementation in use.  The RustCrypto `aes` crate uses
//! the CPU AES instructions (ARMv8 Crypto Extensions, AES-NI) when present,
//! detected at runtime, and falls back to a constant-time software version.

cpufeatures::new!(aes_intrinsics, "aes");

pub fn aes_backend() -> &'static str {
    let hardware = aes_intrinsics::init().get();
    if cfg!(target_arch = "aarch64") && !cfg!(aes_armv8) {
        "software (build without aes_armv8; see .cargo/config.toml)"
    } else if hardware && cfg!(target_arch = "aarch64") {
        "hardware (ARMv8 Crypto Extensions)"
    } else if hardware && cfg!(any(target_arch = "x86", target_arch = "x86_64")) {
        "hardware (AES-NI)"
    } else {
        "software (constant-time; CPU has no AES instructions)"
    }
}
