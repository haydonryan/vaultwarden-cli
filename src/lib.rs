//! vaultwarden-cli library
//!

pub mod api;
pub mod commands;
pub mod config;
pub mod crypto;
pub mod models;
mod totp;

pub fn install_rustls_crypto_provider() {
    // rustls deprecated the ring provider (0.23.48+) because ring has no
    // post-quantum key exchange. aws-lc-rs is the supported default provider
    // and offers hybrid X25519MLKEM768.
    match rustls::crypto::aws_lc_rs::default_provider().install_default() {
        Ok(()) | Err(_) => {}
    }
}

#[cfg(test)]
pub(crate) static KEYRING_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
