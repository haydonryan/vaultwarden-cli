use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use anyhow::{Context, Result};
use assert_cmd::Command;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use cbc::Encryptor;
use hmac::{Hmac, KeyInit, Mac};
use keyring_core::api::CredentialStoreApi;
use sha2::Sha256;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use tempfile::TempDir;
use vaultwarden_cli::config::Config;
use vaultwarden_cli::crypto::{CryptoKeys, KdfIterations, MasterKey};

type Aes256CbcEnc = Encryptor<aes::Aes256>;

pub struct TestContext {
    temp_dir: TempDir,
}

static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

impl TestContext {
    /// Create a temporary directory for an isolated test context.
    ///
    /// # Errors
    ///
    /// Returns an error if the temporary directory cannot be created.
    pub fn new() -> Result<Self> {
        Ok(Self {
            temp_dir: TempDir::new().context("create temp dir")?,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        self.temp_dir.path()
    }

    #[must_use]
    pub fn home_dir(&self) -> PathBuf {
        self.root().join("home")
    }

    #[must_use]
    pub fn config_root(&self) -> PathBuf {
        self.root().join("config-root")
    }

    /// Point this process at the context's config directory.
    ///
    /// Prefer `Config::load_from_dir`, `TestContext::scoped_config`, or
    /// `TestContext::binary`, which avoid process-global mutation. This helper
    /// remains only for tests that must exercise environment-based discovery;
    /// callers must hold `env_lock()` for the full mutation window.
    ///
    /// # Errors
    ///
    /// Returns an error if the home or config directories cannot be created.
    #[allow(
        unsafe_code,
        reason = "test helper mutates process env under the caller-held env_lock"
    )]
    pub fn set_process_env(&self) -> Result<()> {
        fs::create_dir_all(self.home_dir()).context("create home dir")?;
        fs::create_dir_all(self.config_root()).context("create config root")?;
        // SAFETY: callers must hold `env_lock()` for the full mutation window,
        // so no concurrent thread mutates process environment variables.
        unsafe {
            std::env::set_var("HOME", self.home_dir());
            std::env::set_var("XDG_CONFIG_HOME", self.config_root());
        }
        Ok(())
    }

    #[must_use]
    pub fn config_dir(&self) -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            return self
                .home_dir()
                .join("Library")
                .join("Application Support")
                .join("com.vaultwarden.vaultwarden-cli");
        }

        #[cfg(not(target_os = "macos"))]
        {
            self.config_root().join("vaultwarden-cli")
        }
    }

    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        Config::config_path_in(self.config_dir())
    }

    #[must_use]
    pub fn keys_path(&self) -> PathBuf {
        Config::keys_path_in(self.config_dir())
    }

    #[must_use]
    pub fn tokens_path(&self) -> PathBuf {
        Config::tokens_path_in(self.config_dir())
    }

    #[must_use]
    pub fn scoped_config(&self, config: Config) -> Config {
        config.with_config_dir(self.config_dir())
    }

    /// Load the configuration from this context's config directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the config file is missing, unreadable, or invalid.
    pub fn load_config(&self) -> Result<Config> {
        Config::load_from_dir(self.config_dir())
    }

    /// Write a configuration file (and tokens file when present) for this context.
    ///
    /// # Errors
    ///
    /// Returns an error if the directories or files cannot be written.
    pub fn write_config(&self, config: &Config) -> Result<()> {
        if let Some(parent) = self.config_path().parent() {
            fs::create_dir_all(parent)?;
        }
        let content = serde_json::to_string_pretty(config)?;
        fs::write(self.config_path(), content)?;

        // Tokens are excluded from config.json during serialization via
        // #[serde(skip_serializing, default)], though legacy configs may still
        // deserialize token fields, so tests must write tokens.json separately
        // for the binary to find them.
        if let Some(access_token) = &config.access_token {
            let saved = serde_json::json!({
                "access_token": access_token,
                "refresh_token": config.refresh_token,
                "token_expiry": config.token_expiry,
            });
            fs::write(self.tokens_path(), serde_json::to_string(&saved)?)?;
        }

        Ok(())
    }

    /// Create the config directory without writing any files.
    /// Useful when a test needs the directory to exist for a file-fallback path
    /// succeed, but does not want to write a config file itself.
    ///
    /// # Errors
    ///
    /// Returns an error if the config directory cannot be created.
    pub fn create_config_dir(&self) -> Result<()> {
        fs::create_dir_all(self.config_dir()).context("create config dir")?;
        Ok(())
    }

    /// Write arbitrary raw content to the config file.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory or file cannot be written.
    pub fn write_raw_config(&self, content: &str) -> Result<()> {
        if let Some(parent) = self.config_path().parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(self.config_path(), content)?;
        Ok(())
    }

    /// Write arbitrary raw content to the keys file.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory or file cannot be written.
    pub fn write_raw_keys(&self, content: &str) -> Result<()> {
        if let Some(parent) = self.keys_path().parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(self.keys_path(), content)?;
        Ok(())
    }

    /// Write saved user keys to the legacy keys file.
    ///
    /// # Errors
    ///
    /// Returns an error if the keys file cannot be written.
    pub fn write_saved_user_keys(&self, keys: &CryptoKeys) -> Result<()> {
        self.write_saved_keys(keys, &[])
    }

    /// Write saved user and organization keys to the legacy keys file.
    ///
    /// # Errors
    ///
    /// Returns an error if the keys file cannot be written.
    pub fn write_saved_keys(
        &self,
        user_keys: &CryptoKeys,
        org_keys: &[(&str, &CryptoKeys)],
    ) -> Result<()> {
        let org_keys = org_keys
            .iter()
            .map(|(id, keys)| {
                (
                    (*id).to_string(),
                    serde_json::json!({
                        "enc_key": BASE64.encode(keys.enc_key_bytes()),
                        "mac_key": BASE64.encode(keys.mac_key_bytes())
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();

        self.write_raw_keys(&format!(
            r#"{{
                "user_keys": {{
                    "enc_key": "{}",
                    "mac_key": "{}"
                }},
                "org_keys": {}
            }}"#,
            BASE64.encode(user_keys.enc_key_bytes()),
            BASE64.encode(user_keys.mac_key_bytes()),
            serde_json::Value::Object(org_keys)
        ))
    }

    /// Read and parse the config file as JSON.
    ///
    /// # Errors
    ///
    /// Returns an error if the config file cannot be read or parsed.
    pub fn read_config_json(&self) -> Result<serde_json::Value> {
        let content = fs::read_to_string(self.config_path())?;
        serde_json::from_str(&content).context("parse config json")
    }

    #[must_use]
    pub fn binary(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vaultwarden-cli"));
        cmd.env("HOME", self.home_dir());
        cmd.env("XDG_CONFIG_HOME", self.config_root());
        cmd.env("VAULTWARDEN_ALLOW_PLAINTEXT_JSON", "true");
        cmd.env("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE", "true");
        cmd
    }
}

pub fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub struct ScopedEnvVar {
    name: &'static str,
    previous: Option<String>,
}

impl ScopedEnvVar {
    #[must_use]
    #[allow(
        unsafe_code,
        reason = "test helper mutates process env under the caller-held env_lock"
    )]
    pub fn set(name: &'static str, value: &str) -> Self {
        let previous = std::env::var(name).ok();
        // SAFETY: callers must hold `env_lock()` for the full mutation window,
        // so no concurrent thread mutates process environment variables.
        unsafe { std::env::set_var(name, value) };
        Self { name, previous }
    }
}

impl Drop for ScopedEnvVar {
    #[allow(
        unsafe_code,
        reason = "test helper restores process env under the caller-held env_lock"
    )]
    fn drop(&mut self) {
        // SAFETY: callers must hold `env_lock()` for the full mutation window,
        // so no concurrent thread mutates process environment variables.
        unsafe {
            if let Some(value) = &self.previous {
                std::env::set_var(self.name, value);
            } else {
                std::env::remove_var(self.name);
            }
        }
    }
}

#[must_use]
pub fn allow_insecure_key_file_fallback() -> ScopedEnvVar {
    ScopedEnvVar::set("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE", "true")
}

pub struct MockKeyring {
    previous: Option<Arc<keyring_core::CredentialStore>>,
}

impl Drop for MockKeyring {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            keyring_core::set_default_store(previous);
        } else {
            keyring_core::unset_default_store();
        }
    }
}

/// Install a mock keyring store for the duration of the returned guard.
///
/// # Errors
///
/// Returns an error if the mock keyring store cannot be created.
pub fn mock_keyring() -> Result<MockKeyring> {
    let previous = keyring_core::unset_default_store();
    keyring_core::set_default_store(keyring_core::mock::Store::new()?);
    Ok(MockKeyring { previous })
}

#[derive(Debug)]
struct UnavailableKeyringStore;

impl CredentialStoreApi for UnavailableKeyringStore {
    fn vendor(&self) -> String {
        "vaultwarden-cli-test".to_string()
    }

    fn id(&self) -> String {
        "unavailable".to_string()
    }

    fn build(
        &self,
        _service: &str,
        _user: &str,
        _modifiers: Option<&HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        Err(keyring_core::Error::NoDefaultStore)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[must_use]
pub fn unavailable_keyring() -> MockKeyring {
    let previous = keyring_core::unset_default_store();
    keyring_core::set_default_store(Arc::new(UnavailableKeyringStore));
    MockKeyring { previous }
}

#[must_use]
pub const fn test_crypto_keys() -> CryptoKeys {
    CryptoKeys::from_key_bytes(
        [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ],
        [
            32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53,
            54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
        ],
    )
}

/// Derive and encrypt the user key for tests.
///
/// # Errors
///
/// Returns an error if the iteration count is zero or key stretching fails.
pub fn encrypted_user_key(
    password: &str,
    email: &str,
    iterations: u32,
    keys: &CryptoKeys,
) -> Result<String> {
    let master_key = MasterKey::derive(
        password,
        email,
        KdfIterations::new(iterations).context("non-zero iterations")?,
    );
    let stretched = master_key.stretch().context("stretch master key")?;

    let mut symmetric_key = Vec::with_capacity(64);
    symmetric_key.extend_from_slice(keys.enc_key_bytes());
    symmetric_key.extend_from_slice(keys.mac_key_bytes());

    Ok(encrypt_bytes_for_test(
        &symmetric_key,
        stretched.enc_key(),
        stretched.mac_key(),
    ))
}

#[must_use]
pub fn encrypt_string_for_test(plaintext: &str, keys: &CryptoKeys) -> String {
    encrypt_bytes_for_test(
        plaintext.as_bytes(),
        keys.enc_key_bytes(),
        keys.mac_key_bytes(),
    )
}

#[must_use]
pub fn encrypt_bytes_for_test(plaintext: &[u8], enc_key: &[u8; 32], mac_key: &[u8; 32]) -> String {
    let iv = [
        64u8, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
    ];
    let ciphertext =
        Aes256CbcEnc::new(&(*enc_key).into(), &iv.into()).encrypt_padded_vec::<Pkcs7>(plaintext);

    let mut key_block = [0u8; 64];
    key_block[..32].copy_from_slice(mac_key);
    let mut hmac = Hmac::<Sha256>::new(&key_block.into());
    hmac.update(&iv);
    hmac.update(&ciphertext);
    let mac = hmac.finalize().into_bytes();

    format!(
        "2.{}|{}|{}",
        BASE64.encode(iv),
        BASE64.encode(ciphertext),
        BASE64.encode(mac)
    )
}
